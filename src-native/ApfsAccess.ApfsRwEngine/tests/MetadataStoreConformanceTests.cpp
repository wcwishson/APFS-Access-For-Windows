#include "FreshTestVolume.h"
#include "MetadataStore.h"
#include "ApfsNameCodec.h"
#include "TransactionManager.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <crtdbg.h>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <windows.h>

namespace
{
constexpr std::size_t kContainerBytes = 64 * 1024 * 1024;
constexpr std::uint32_t kBlockSize = 4096;
constexpr std::uint64_t kTotalBlocks = 16384;
constexpr std::uint64_t kInitialCheckpointXid = 1;
constexpr std::uint64_t kSomeTime = 133'500'000'000'000'000ull; // a FILETIME in 2024
constexpr std::uint64_t kSpacemanObjectId = 0x2A;
constexpr std::uint64_t kVolumeRootObject = 0x54;
constexpr std::uint32_t kNxsbMagic = 0x4253584E; // NXSB
constexpr std::uint32_t kChecksumSeed = 2166136261u;
constexpr std::uint32_t kChecksumPrime = 16777619u;

bool CreateSyntheticContainerWithSize(const std::filesystem::path& image_path, std::size_t container_bytes)
{
    return apfsaccess::rw::fresh_test::Create(image_path, container_bytes);
}

bool CreateSyntheticContainer(const std::filesystem::path& image_path)
{
    return CreateSyntheticContainerWithSize(image_path, kContainerBytes);
}

bool ReadBytesFromImage(
    const std::filesystem::path& image_path,
    std::uint64_t offset_bytes,
    std::size_t size_bytes,
    std::vector<std::byte>& out)
{
    out.assign(size_bytes, std::byte{0});
    if (size_bytes == 0)
    {
        return true;
    }

    std::ifstream input(image_path, std::ios::binary);
    if (!input.good())
    {
        out.clear();
        return false;
    }

    input.seekg(static_cast<std::streamoff>(offset_bytes), std::ios::beg);
    if (!input.good())
    {
        out.clear();
        return false;
    }

    input.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(size_bytes));
    if (static_cast<std::size_t>(input.gcount()) != size_bytes)
    {
        out.clear();
        return false;
    }

    return true;
}

bool WriteBytesToImage(
    const std::filesystem::path& image_path,
    std::uint64_t offset_bytes,
    const std::vector<std::byte>& bytes)
{
    if (bytes.empty())
    {
        return true;
    }

    std::fstream io(image_path, std::ios::binary | std::ios::in | std::ios::out);
    if (!io.good())
    {
        return false;
    }

    io.seekp(static_cast<std::streamoff>(offset_bytes), std::ios::beg);
    if (!io.good())
    {
        return false;
    }

    io.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return io.good();
}

std::vector<std::byte> BuildPatternPayload(std::size_t bytes, unsigned char seed)
{
    std::vector<std::byte> payload(bytes, std::byte{0});
    for (std::size_t i = 0; i < payload.size(); ++i)
    {
        payload[i] = static_cast<std::byte>((seed + static_cast<unsigned char>(i & 0xffu)) & 0xffu);
    }
    return payload;
}

bool Require(bool condition, const std::string& message)
{
    if (!condition)
    {
        std::cerr << "[FAIL] " << message << std::endl;
        return false;
    }
    return true;
}

std::optional<std::uint64_t> ExtractPerfCounterCount(const std::string& json, const std::string& counter_name)
{
    const auto key = "\"" + counter_name + "\":{\"count\":";
    auto pos = json.find(key);
    if (pos == std::string::npos)
    {
        return std::nullopt;
    }

    pos += key.size();
    auto end = pos;
    while (end < json.size() && json[end] >= '0' && json[end] <= '9')
    {
        ++end;
    }
    if (end == pos)
    {
        return std::nullopt;
    }

    return std::stoull(json.substr(pos, end - pos));
}

std::optional<std::uint64_t> ExtractNestedPerfCounterCount(
    const std::string& json,
    const std::string& object_name,
    const std::string& counter_name)
{
    const auto object_key = "\"" + object_name + "\":{";
    auto object_pos = json.find(object_key);
    if (object_pos == std::string::npos)
    {
        return std::nullopt;
    }

    const auto key = "\"" + counter_name + "\":{\"count\":";
    auto pos = json.find(key, object_pos + object_key.size());
    if (pos == std::string::npos)
    {
        return std::nullopt;
    }

    pos += key.size();
    auto end = pos;
    while (end < json.size() && json[end] >= '0' && json[end] <= '9')
    {
        ++end;
    }
    if (end == pos)
    {
        return std::nullopt;
    }

    return std::stoull(json.substr(pos, end - pos));
}

std::optional<std::uint64_t> ExtractNestedUnsignedValue(
    const std::string& json,
    const std::string& object_name,
    const std::string& value_name)
{
    const auto object_key = "\"" + object_name + "\":{";
    auto object_pos = json.find(object_key);
    if (object_pos == std::string::npos)
    {
        return std::nullopt;
    }

    const auto key = "\"" + value_name + "\":";
    auto pos = json.find(key, object_pos + object_key.size());
    if (pos == std::string::npos)
    {
        return std::nullopt;
    }

    pos += key.size();
    auto end = pos;
    while (end < json.size() && json[end] >= '0' && json[end] <= '9')
    {
        ++end;
    }
    if (end == pos)
    {
        return std::nullopt;
    }

    return std::stoull(json.substr(pos, end - pos));
}

class ScopedEnvironmentVariable
{
public:
    ScopedEnvironmentVariable(const wchar_t* name, const wchar_t* value)
        : name_(name == nullptr ? L"" : name)
    {
        if (name_.empty())
        {
            return;
        }

        const auto required_chars = GetEnvironmentVariableW(name_.c_str(), nullptr, 0);
        if (required_chars > 0)
        {
            previous_value_.resize(required_chars);
            const auto copied_chars = GetEnvironmentVariableW(
                name_.c_str(),
                previous_value_.data(),
                required_chars);
            if (copied_chars > 0 && copied_chars < required_chars)
            {
                previous_value_.resize(copied_chars);
                had_previous_value_ = true;
            }
            else
            {
                previous_value_.clear();
            }
        }

        (void)_wputenv_s(name_.c_str(), value == nullptr ? L"" : value);
    }

    ~ScopedEnvironmentVariable()
    {
        if (name_.empty())
        {
            return;
        }

        if (had_previous_value_)
        {
            (void)_wputenv_s(name_.c_str(), previous_value_.c_str());
        }
        else
        {
            (void)_wputenv_s(name_.c_str(), L"");
        }
    }

    ScopedEnvironmentVariable(const ScopedEnvironmentVariable&) = delete;
    ScopedEnvironmentVariable& operator=(const ScopedEnvironmentVariable&) = delete;

private:
    std::wstring name_;
    std::wstring previous_value_;
    bool had_previous_value_ = false;
};

const char* MutationStatusToString(apfsaccess::rw::MetadataStore::MutationStatus status)
{
    using MutationStatus = apfsaccess::rw::MetadataStore::MutationStatus;
    switch (status)
    {
    case MutationStatus::Applied:
        return "Applied";
    case MutationStatus::NotReady:
        return "NotReady";
    case MutationStatus::InvalidRequest:
        return "InvalidRequest";
    case MutationStatus::AllocationFailed:
        return "AllocationFailed";
    case MutationStatus::UnsupportedOperation:
        return "UnsupportedOperation";
    default:
        return "Unknown";
    }
}

const char* CommitStatusToString(apfsaccess::rw::MetadataStore::CommitStatus status)
{
    using CommitStatus = apfsaccess::rw::MetadataStore::CommitStatus;
    switch (status)
    {
    case CommitStatus::Committed:
        return "Committed";
    case CommitStatus::NothingToCommit:
        return "NothingToCommit";
    case CommitStatus::NotReady:
        return "NotReady";
    case CommitStatus::NotWritable:
        return "NotWritable";
    case CommitStatus::AllocationFailed:
        return "AllocationFailed";
    case CommitStatus::InvariantFailed:
        return "InvariantFailed";
    case CommitStatus::PersistFailed:
        return "PersistFailed";
    case CommitStatus::FlushFailed:
        return "FlushFailed";
    default:
        return "Unknown";
    }
}

bool ExpectMutationStatus(
    apfsaccess::rw::MetadataStore& store,
    const apfsaccess::rw::MetadataStore::MutationRequest& request,
    apfsaccess::rw::MetadataStore::MutationStatus expected,
    const std::string& message)
{
    const auto status = store.ApplyMutation(request);
    if (status != expected)
    {
        std::cerr << "[DEBUG] mutation status for '" << message << "': "
                  << MutationStatusToString(status) << std::endl;
        return Require(false, message);
    }
    return true;
}

bool ExpectCommitStatus(
    apfsaccess::rw::MetadataStore& store,
    apfsaccess::rw::MetadataStore::CommitStatus expected,
    const std::string& message)
{
    const auto status = store.CommitPendingMutations();
    if (status != expected)
    {
        std::cerr << "[DEBUG] commit status for '" << message << "': "
                  << CommitStatusToString(status) << std::endl;
        std::cerr << "[DEBUG] commit stage for '" << message << "': "
                  << store.LastCommitStage() << std::endl;
        const auto commit_failure_reason = store.LastCommitFailureReason();
        if (!commit_failure_reason.empty())
        {
            std::wcerr << L"[DEBUG] commit failure reason: " << commit_failure_reason << std::endl;
        }
        if (const auto commit_failure_object_id = store.LastCommitFailureObjectId();
            commit_failure_object_id.has_value())
        {
            std::cerr << "[DEBUG] commit failure object id: "
                      << commit_failure_object_id.value() << std::endl;
        }
        const auto recovery_reason = store.RecoveryReason();
        if (!recovery_reason.empty())
        {
            std::wcerr << L"[DEBUG] recovery reason: " << recovery_reason << std::endl;
        }
        return Require(false, message);
    }
    return true;
}

void ConfigurePayloadProvider(
    apfsaccess::rw::MetadataStore& store,
    std::unordered_map<std::wstring, std::vector<std::byte>>& staged_payloads)
{
    store.SetFilePayloadProvider(
        [&staged_payloads](const std::wstring& path, std::uint64_t logical_size) -> std::optional<std::vector<std::byte>>
        {
            auto pending = staged_payloads.find(path);
            if (pending == staged_payloads.end())
            {
                return std::nullopt;
            }

            auto payload = pending->second;
            if (logical_size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()))
            {
                return std::nullopt;
            }

            const auto target_size = static_cast<std::size_t>(logical_size);
            if (payload.size() < target_size)
            {
                payload.resize(target_size, std::byte{0});
            }
            else if (payload.size() > target_size)
            {
                payload.resize(target_size);
            }

            return payload;
        });
}

bool CreateAndCommitFile(
    apfsaccess::rw::MetadataStore& store,
    std::unordered_map<std::wstring, std::vector<std::byte>>& staged_payloads,
    const std::wstring& path,
    std::size_t payload_bytes,
    unsigned char payload_seed,
    const std::string& label)
{
    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = path;
    if (!ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            label + ": create file should apply"))
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = path;
    write_file.length = static_cast<std::uint64_t>(payload_bytes);
    if (!ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            label + ": write file should apply"))
    {
        return false;
    }

    staged_payloads[path] = BuildPatternPayload(payload_bytes, payload_seed);
    return ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        label + ": commit should succeed");
}

bool InstallFragmentedReadExtents(
    apfsaccess::rw::MetadataStore& store,
    const std::wstring& path,
    std::uint64_t first_extent_address,
    const std::string& label)
{
    auto inode = store.LookupCommittedInodeByPath(path);
    if (!Require(inode.has_value(), label + ": committed inode should exist"))
    {
        return false;
    }

    return Require(
        store.SetCommittedReadExtents(
            inode->object_id,
            {
                { 0, first_extent_address, 4096 },
                { 4096, first_extent_address + (2ull * kBlockSize), 4096 },
                { 8192, first_extent_address + (4ull * kBlockSize), 4096 },
            }),
        label + ": committed read extents should be installed");
}

bool TestRenameReplaceConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "rename_replace.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestRenameReplaceConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"RenameReplace",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "RenameReplace: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "RenameReplace: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "RenameReplace: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "RenameReplace: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    store.SetFilePayloadProvider(
        [&staged_payloads](const std::wstring& path, std::uint64_t logical_size) -> std::optional<std::vector<std::byte>>
        {
            auto pending = staged_payloads.find(path);
            if (pending == staged_payloads.end())
            {
                return std::nullopt;
            }

            auto payload = pending->second;
            if (logical_size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()))
            {
                return std::nullopt;
            }

            const auto target_size = static_cast<std::size_t>(logical_size);
            if (payload.size() < target_size)
            {
                payload.resize(target_size, std::byte{0});
            }
            else if (payload.size() > target_size)
            {
                payload.resize(target_size);
            }

            return payload;
        });

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\docs";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplace: CreateDirectory docs should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_source{};
    create_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_source.path = L"\\docs\\source.txt";
    ok &= ExpectMutationStatus(
        store,
        create_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplace: CreateFile source should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_source{};
    write_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_source.path = L"\\docs\\source.txt";
    write_source.offset = 0;
    write_source.length = 2048;
    ok &= ExpectMutationStatus(
        store,
        write_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplace: Write source should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_target{};
    create_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_target.path = L"\\docs\\target.txt";
    ok &= ExpectMutationStatus(
        store,
        create_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplace: CreateFile target should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_target{};
    write_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_target.path = L"\\docs\\target.txt";
    write_target.offset = 0;
    write_target.length = 1024;
    ok &= ExpectMutationStatus(
        store,
        write_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplace: Write target should apply");

    const auto source_payload = BuildPatternPayload(2048, 0x31);
    const auto target_payload = BuildPatternPayload(1024, 0x89);
    staged_payloads[L"\\docs\\source.txt"] = source_payload;
    staged_payloads[L"\\docs\\target.txt"] = target_payload;

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "RenameReplace: first commit should succeed");

    const auto source_before = store.LookupCommittedInodeByPath(L"\\docs\\source.txt");
    const auto target_before = store.LookupCommittedInodeByPath(L"\\docs\\target.txt");
    ok &= Require(source_before.has_value(), "RenameReplace: source inode should exist after first commit");
    ok &= Require(target_before.has_value(), "RenameReplace: target inode should exist after first commit");
    if (!source_before.has_value() || !target_before.has_value())
    {
        return false;
    }
    const auto source_before_object_id = source_before->object_id;
    const auto target_before_object_id = target_before->object_id;

    apfsaccess::rw::MetadataStore::MutationRequest rename_without_replace{};
    rename_without_replace.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_without_replace.path = L"\\docs\\source.txt";
    rename_without_replace.secondary_path = L"\\docs\\target.txt";
    rename_without_replace.replace_if_exists = false;
    ok &= ExpectMutationStatus(
        store,
        rename_without_replace,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "RenameReplace: rename collision without replace should fail");

    apfsaccess::rw::MetadataStore::MutationRequest rename_with_replace = rename_without_replace;
    rename_with_replace.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        rename_with_replace,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplace: rename collision with replace should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "RenameReplace: second commit should succeed");

    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\docs\\source.txt").has_value(),
        "RenameReplace: source path should be absent after replacement rename");

    const auto target_after = store.LookupCommittedInodeByPath(L"\\docs\\target.txt");
    ok &= Require(target_after.has_value(), "RenameReplace: target path should exist after replacement rename");
    if (!target_after.has_value())
    {
        return false;
    }

    ok &= Require(
        target_after->object_id == source_before_object_id,
        "RenameReplace: target path should now reference the source inode object");
    ok &= Require(
        target_after->object_id != target_before_object_id,
        "RenameReplace: original target inode object should be replaced");
    ok &= Require(
        target_after->logical_size == static_cast<std::uint64_t>(source_payload.size()),
        "RenameReplace: replacement target logical size should match source payload");
    ok &= Require(
        store.CommittedFreeExtentCount() > 0,
        "RenameReplace: replacing target should free at least one previously allocated extent");

    std::vector<std::byte> persisted_payload;
    ok &= Require(
        ReadBytesFromImage(
            image_path,
            target_after->data_physical_address,
            source_payload.size(),
            persisted_payload),
        "RenameReplace: replacement target payload should be readable");
    ok &= Require(
        persisted_payload == source_payload,
        "RenameReplace: replacement target payload should match source payload bytes");

    return ok;
}

bool TestApfsNamePolicyConformance(const std::filesystem::path& run_root)
{
    using apfsaccess::rw::ApfsNameCodec;
    using apfsaccess::rw::ApfsNamePolicy;
    using apfsaccess::rw::MetadataStore;

    bool ok = true;
    const auto open_store = [&](const std::filesystem::path& image_path,
                                std::uint64_t incompatible_features,
                                bool create_image = true)
        -> std::unique_ptr<MetadataStore>
    {
        if (create_image && !apfsaccess::rw::fresh_test::Create(image_path, kContainerBytes, (incompatible_features & apfsaccess::catalog::kIncompatCaseInsensitive) == 0))
        {
            return nullptr;
        }
        apfsaccess::rw::fresh_test::Context context(image_path.wstring(), L"NamePolicy");
        auto store = std::make_unique<MetadataStore>(context);
        if (!store->LoadContainerSuperblocks() ||
            !store->LoadObjectMap() ||
            !store->LoadSpacemanState() ||
            !store->PrepareNativeWritePath())
        {
            return nullptr;
        }
        return store;
    };
    const auto create = [&](MetadataStore& store, const std::wstring& path)
    {
        MetadataStore::MutationRequest request{};
        request.operation = MetadataStore::MutationOperation::CreateFile;
        request.path = path;
        return store.ApplyMutation(request);
    };

    const auto exact_path = run_root / "apfs_name_exact.apfs.img";
    auto exact = open_store(exact_path, 0);
    if (!Require(exact != nullptr, "NamePolicy: case-sensitive store opens"))
    {
        return false;
    }
    ok &= Require(
        create(*exact, L"\\File") == MetadataStore::MutationStatus::Applied &&
            create(*exact, L"\\file") == MetadataStore::MutationStatus::Applied,
        "NamePolicy: case-only siblings coexist in exact mode");
    const auto upper = exact->DebugLookupWorkingInodeByPath(L"\\File");
    const auto lower = exact->DebugLookupWorkingInodeByPath(L"\\file");
    ok &= Require(upper.has_value() && lower.has_value() &&
                      upper->object_id != lower->object_id,
                  "NamePolicy: case-sensitive lookups preserve case identity");
    ok &= Require(
        create(*exact, L"\\caf\u00e9") == MetadataStore::MutationStatus::Applied &&
            create(*exact, L"\\cafe\u0301") == MetadataStore::MutationStatus::InvalidRequest,
        "NamePolicy: two ways to store an accent are one name");
    ok &= Require(
        create(*exact, L"\\CON") == MetadataStore::MutationStatus::InvalidRequest,
        "NamePolicy: unsafe literal Windows name is rejected before staging");

    const std::string raw_unsafe = "CON";
    const auto raw_span = std::span(
        reinterpret_cast<const std::byte*>(raw_unsafe.data()),
        raw_unsafe.size());
    const auto projected = ApfsNameCodec::Decode(
        raw_span, ApfsNamePolicy::FromIncompatibleFeatures(apfsaccess::catalog::kIncompatNormalizationInsensitive));
    ok &= Require(projected.ok(), "NamePolicy: unsafe APFS name projects");
    if (projected.ok())
    {
        const auto projected_path = L"\\" + projected.value->windows_display;
        ok &= Require(
            create(*exact, projected_path) == MetadataStore::MutationStatus::Applied,
            "NamePolicy: canonical projected Windows name stages");
        const auto projected_inode =
            exact->DebugLookupWorkingInodeByPath(projected_path);
        ok &= Require(projected_inode.has_value() &&
                          projected_inode->name_utf8 == raw_unsafe,
                      "NamePolicy: projected create retains original APFS bytes");
        ok &= Require(
            exact->CommitPendingMutations() == MetadataStore::CommitStatus::Committed,
            "NamePolicy: projected names commit");

        auto remounted = open_store(exact_path, 0, false);
        ok &= Require(remounted != nullptr,
                      "NamePolicy: projected-name checkpoint remounts");
        if (remounted)
        {
            const auto persisted =
                remounted->LookupCommittedInodeByPath(projected_path);
            if (persisted.has_value() && persisted->name_utf8 != raw_unsafe)
            {
                std::cerr << "[DETAIL] projected remount name bytes="
                          << persisted->name_utf8 << " displayUnits="
                          << persisted->name.size() << std::endl;
            }
            ok &= Require(persisted.has_value() &&
                              persisted->name_utf8 == raw_unsafe,
                          "NamePolicy: projected name bytes survive remount");
        }
    }

    auto folded = open_store(
        run_root / "apfs_name_folded.apfs.img", 0x1);
    if (!Require(folded != nullptr, "NamePolicy: folded store opens"))
    {
        return false;
    }
    ok &= Require(
        create(*folded, L"\\File") == MetadataStore::MutationStatus::Applied,
        "NamePolicy: folded first spelling stages");
    ok &= Require(
        create(*folded, L"\\file") == MetadataStore::MutationStatus::InvalidRequest,
        "NamePolicy: folded case collision is rejected");
    const auto folded_lookup = folded->DebugLookupWorkingInodeByPath(L"\\FILE");
    ok &= Require(folded_lookup.has_value() && folded_lookup->name == L"File",
                  "NamePolicy: folded lookup preserves stored spelling");
    ok &= Require(
        create(*folded, L"\\caf\u00e9") == MetadataStore::MutationStatus::Applied &&
            create(*folded, L"\\cafe\u0301") == MetadataStore::MutationStatus::InvalidRequest,
        "NamePolicy: folded normalization collision is rejected");

    return ok;
}

bool TestDirectoryAndDeleteConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_delete.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestDirectoryAndDeleteConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"DirectoryDelete",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "DirectoryDelete: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "DirectoryDelete: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "DirectoryDelete: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "DirectoryDelete: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_tree{};
    create_tree.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_tree.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        create_tree,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryDelete: CreateDirectory tree should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_leaf = create_tree;
    create_leaf.path = L"\\tree\\leaf";
    ok &= ExpectMutationStatus(
        store,
        create_leaf,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryDelete: CreateDirectory tree\\leaf should apply");

    apfsaccess::rw::MetadataStore::MutationRequest delete_non_empty{};
    delete_non_empty.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_non_empty.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        delete_non_empty,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "DirectoryDelete: deleting non-empty directory should fail");

    apfsaccess::rw::MetadataStore::MutationRequest rename_cycle{};
    rename_cycle.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_cycle.path = L"\\tree";
    rename_cycle.secondary_path = L"\\tree\\leaf\\tree";
    ok &= ExpectMutationStatus(
        store,
        rename_cycle,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "DirectoryDelete: renaming directory into descendant should fail");

    apfsaccess::rw::MetadataStore::MutationRequest create_empty_a = create_tree;
    create_empty_a.path = L"\\emptyA";
    ok &= ExpectMutationStatus(
        store,
        create_empty_a,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryDelete: CreateDirectory emptyA should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_empty_b = create_tree;
    create_empty_b.path = L"\\emptyB";
    ok &= ExpectMutationStatus(
        store,
        create_empty_b,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryDelete: CreateDirectory emptyB should apply");

    apfsaccess::rw::MetadataStore::MutationRequest rename_collision{};
    rename_collision.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_collision.path = L"\\emptyA";
    rename_collision.secondary_path = L"\\emptyB";
    rename_collision.replace_if_exists = false;
    ok &= ExpectMutationStatus(
        store,
        rename_collision,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "DirectoryDelete: rename collision without replace should fail");

    rename_collision.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        rename_collision,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryDelete: rename collision with replace should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DirectoryDelete: commit should succeed");

    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\emptyA").has_value(),
        "DirectoryDelete: emptyA should be absent after replacement rename");
    const auto empty_b = store.LookupCommittedInodeByPath(L"\\emptyB");
    ok &= Require(empty_b.has_value(), "DirectoryDelete: emptyB should exist after replacement rename");
    if (empty_b.has_value())
    {
        ok &= Require(empty_b->is_directory, "DirectoryDelete: emptyB should remain a directory");
    }

    return ok;
}

bool TestWorkingDirectoryIndexConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_index.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestWorkingDirectoryIndexConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"DirectoryIndex",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "DirectoryIndex: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "DirectoryIndex: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "DirectoryIndex: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "DirectoryIndex: PrepareNativeWritePath should succeed");

    const auto root = store.LookupCommittedInodeByPath(L"\\");
    if (!Require(root.has_value(), "DirectoryIndex: root inode should exist"))
    {
        return false;
    }
    ok &= Require(store.DebugWorkingDirectoryChildCount(root->object_id) == 0, "DirectoryIndex: root should start with no children");

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\Parent";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryIndex: create parent should apply");

    const auto parent = store.LookupCommittedInodeByPath(L"\\Parent");
    ok &= Require(!parent.has_value(), "DirectoryIndex: uncommitted parent should not appear in committed view");
    ok &= Require(store.DebugWorkingDirectoryChildCount(root->object_id) == 1, "DirectoryIndex: root child count should include staged parent");

    apfsaccess::rw::MetadataStore::MutationRequest create_child = create_dir;
    create_child.path = L"\\Parent\\Child";
    ok &= ExpectMutationStatus(
        store,
        create_child,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryIndex: create child should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DirectoryIndex: initial commit should succeed");

    const auto committed_parent = store.LookupCommittedInodeByPath(L"\\Parent");
    if (!Require(committed_parent.has_value(), "DirectoryIndex: committed parent should exist"))
    {
        return false;
    }
    ok &= Require(store.DebugWorkingDirectoryChildCount(root->object_id) == 1, "DirectoryIndex: root count should survive commit sync");
    ok &= Require(store.DebugWorkingDirectoryChildCount(committed_parent->object_id) == 1, "DirectoryIndex: parent count should survive commit sync");

    apfsaccess::rw::MetadataStore::MutationRequest replace_parent{};
    replace_parent.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    replace_parent.path = L"\\Parent";
    replace_parent.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        replace_parent,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "DirectoryIndex: replacing non-empty parent should fail");
    ok &= Require(store.DebugWorkingDirectoryChildCount(committed_parent->object_id) == 1, "DirectoryIndex: failed replace should preserve parent count");

    apfsaccess::rw::MetadataStore::MutationRequest delete_child{};
    delete_child.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_child.path = L"\\Parent\\Child";
    ok &= ExpectMutationStatus(
        store,
        delete_child,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryIndex: delete child should apply");
    ok &= Require(store.DebugWorkingDirectoryChildCount(committed_parent->object_id) == 0, "DirectoryIndex: parent count should drop after child delete");

    ok &= ExpectMutationStatus(
        store,
        replace_parent,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryIndex: replacing empty parent should apply");
    ok &= Require(store.DebugWorkingDirectoryChildCount(root->object_id) == 1, "DirectoryIndex: root count should remain stable after replace");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DirectoryIndex: final commit should succeed");

    const auto remounted_parent = store.LookupCommittedInodeByPath(L"\\Parent");
    if (remounted_parent.has_value())
    {
        ok &= Require(store.DebugWorkingDirectoryChildCount(remounted_parent->object_id) == 0, "DirectoryIndex: committed replacement parent should be empty");
    }
    return ok;
}

bool TestWorkingDirectoryChildIndexAvoidsSiblingScansConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_child_index_siblings.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "DirectoryChildIndexScans: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"DirectoryChildIndexScans",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "DirectoryChildIndexScans: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "DirectoryChildIndexScans: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "DirectoryChildIndexScans: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "DirectoryChildIndexScans: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\Bulk";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectoryChildIndexScans: create bulk directory should apply");

    constexpr int kSiblingCount = 128;
    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    for (int index = 0; index < kSiblingCount; ++index)
    {
        create_file.path = L"\\Bulk\\file" + std::to_wstring(index) + L".bin";
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "DirectoryChildIndexScans: sibling file create should apply");
    }

    const auto bulk_before_delete = store.DebugLookupWorkingInodeByPath(L"\\Bulk");
    if (!Require(bulk_before_delete.has_value(), "DirectoryChildIndexScans: working bulk directory should exist"))
    {
        return false;
    }
    ok &= Require(
        store.DebugWorkingDirectoryChildCount(bulk_before_delete->object_id) == static_cast<std::size_t>(kSiblingCount),
        "DirectoryChildIndexScans: child index should track all siblings before delete");

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    for (int index = 0; index < kSiblingCount; ++index)
    {
        delete_file.path = L"\\Bulk\\file" + std::to_wstring(index) + L".bin";
        ok &= ExpectMutationStatus(
            store,
            delete_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "DirectoryChildIndexScans: sibling file delete should apply");
    }

    ok &= Require(
        store.DebugWorkingDirectoryChildCount(bulk_before_delete->object_id) == 0,
        "DirectoryChildIndexScans: child index should drop all siblings after delete");
    ok &= Require(
        store.DebugWorkingDirectoryChildLinearScanCount() == 0,
        "DirectoryChildIndexScans: sibling create/delete should not use linear child scans");

    return ok;
}

bool TestDirectorySubtreeDeleteConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_subtree_delete.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestDirectorySubtreeDeleteConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"DirectorySubtreeDelete",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "DirectorySubtreeDelete: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "DirectorySubtreeDelete: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "DirectorySubtreeDelete: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "DirectorySubtreeDelete: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeDelete: create tree should apply");

    create_directory.path = L"\\tree\\child";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeDelete: create child directory should apply");

    const auto payload = BuildPatternPayload(2048, 0x52);
    if (!CreateAndCommitFile(
            store,
            staged_payloads,
            L"\\tree\\child\\payload.bin",
            payload.size(),
            0x52,
            "DirectorySubtreeDelete"))
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest delete_tree_first{};
    delete_tree_first.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_tree_first.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        delete_tree_first,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "DirectorySubtreeDelete: deleting parent before children should fail");

    apfsaccess::rw::MetadataStore::MutationRequest delete_payload{};
    delete_payload.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_payload.path = L"\\tree\\child\\payload.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_payload,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeDelete: child payload delete should apply");
    staged_payloads.erase(L"\\tree\\child\\payload.bin");

    apfsaccess::rw::MetadataStore::MutationRequest delete_child{};
    delete_child.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_child.path = L"\\tree\\child";
    ok &= ExpectMutationStatus(
        store,
        delete_child,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeDelete: child directory delete after payload should apply");

    apfsaccess::rw::MetadataStore::MutationRequest delete_tree{};
    delete_tree.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_tree.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        delete_tree,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeDelete: parent directory delete after children should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DirectorySubtreeDelete: bottom-up subtree delete commit should succeed");

    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\tree").has_value() &&
        !store.LookupCommittedInodeByPath(L"\\tree\\child").has_value() &&
        !store.LookupCommittedInodeByPath(L"\\tree\\child\\payload.bin").has_value(),
        "DirectorySubtreeDelete: committed view should remove the whole subtree");

    return ok;
}

bool TestTruncateConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "truncate.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestTruncateConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"Truncate",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "Truncate: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "Truncate: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "Truncate: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "Truncate: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    store.SetFilePayloadProvider(
        [&staged_payloads](const std::wstring& path, std::uint64_t logical_size) -> std::optional<std::vector<std::byte>>
        {
            auto pending = staged_payloads.find(path);
            if (pending == staged_payloads.end())
            {
                return std::nullopt;
            }

            auto payload = pending->second;
            if (logical_size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()))
            {
                return std::nullopt;
            }

            const auto target_size = static_cast<std::size_t>(logical_size);
            if (payload.size() < target_size)
            {
                payload.resize(target_size, std::byte{0});
            }
            else if (payload.size() > target_size)
            {
                payload.resize(target_size);
            }
            return payload;
        });

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\truncate.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "Truncate: CreateFile truncate.bin should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\truncate.bin";
    write_file.offset = 0;
    write_file.length = 3072;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "Truncate: Write truncate.bin should apply");

    const auto initial_payload = BuildPatternPayload(3072, 0x4D);
    staged_payloads[L"\\truncate.bin"] = initial_payload;
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "Truncate: initial commit should succeed");

    const auto truncate_before = store.LookupCommittedInodeByPath(L"\\truncate.bin");
    ok &= Require(truncate_before.has_value(), "Truncate: truncate.bin should exist after initial commit");
    if (!truncate_before.has_value())
    {
        return false;
    }
    ok &= Require(
        truncate_before->logical_size == static_cast<std::uint64_t>(initial_payload.size()),
        "Truncate: logical size should match initial payload");

    apfsaccess::rw::MetadataStore::MutationRequest truncate_file{};
    truncate_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    truncate_file.path = L"\\truncate.bin";
    truncate_file.length = 0;
    ok &= ExpectMutationStatus(
        store,
        truncate_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "Truncate: SetFileSize to zero should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "Truncate: truncate commit should succeed");

    const auto truncate_after = store.LookupCommittedInodeByPath(L"\\truncate.bin");
    ok &= Require(truncate_after.has_value(), "Truncate: truncate.bin should persist after truncate");
    if (truncate_after.has_value())
    {
        ok &= Require(truncate_after->logical_size == 0, "Truncate: logical size should be zero after truncate");
        ok &= Require(truncate_after->data_physical_address == 0, "Truncate: physical extent should clear after truncate");
    }

    return ok;
}

bool TestDirectorySubtreeRenameObjectMapConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_subtree_rename.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestDirectorySubtreeRenameObjectMapConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"DirectorySubtreeRename",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "DirectorySubtreeRename: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "DirectorySubtreeRename: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "DirectorySubtreeRename: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "DirectorySubtreeRename: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\A";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeRename: create \\A should apply");

    create_directory.path = L"\\A\\B";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeRename: create \\A\\B should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_leaf{};
    create_leaf.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_leaf.path = L"\\A\\B\\leaf.bin";
    ok &= ExpectMutationStatus(
        store,
        create_leaf,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeRename: create leaf should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_leaf{};
    write_leaf.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_leaf.path = L"\\A\\B\\leaf.bin";
    write_leaf.length = 1536;
    ok &= ExpectMutationStatus(
        store,
        write_leaf,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeRename: write leaf should apply");

    const auto leaf_payload = BuildPatternPayload(1536, 0x6B);
    staged_payloads[L"\\A\\B\\leaf.bin"] = leaf_payload;

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DirectorySubtreeRename: baseline commit should succeed");

    const auto baseline_xid = store.LastCommittedXid().value_or(0);
    ok &= Require(
        baseline_xid == (kInitialCheckpointXid + 1),
        "DirectorySubtreeRename: baseline commit should advance xid");

    const auto a_before = store.LookupCommittedInodeByPath(L"\\A");
    const auto b_before = store.LookupCommittedInodeByPath(L"\\A\\B");
    const auto leaf_before = store.LookupCommittedInodeByPath(L"\\A\\B\\leaf.bin");
    ok &= Require(a_before.has_value(), "DirectorySubtreeRename: \\A inode should exist after baseline commit");
    ok &= Require(b_before.has_value(), "DirectorySubtreeRename: \\A\\B inode should exist after baseline commit");
    ok &= Require(leaf_before.has_value(), "DirectorySubtreeRename: leaf inode should exist after baseline commit");
    if (!a_before.has_value() || !b_before.has_value() || !leaf_before.has_value())
    {
        return false;
    }


    apfsaccess::rw::MetadataStore::MutationRequest rename_subtree{};
    rename_subtree.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_subtree.path = L"\\A";
    rename_subtree.secondary_path = L"\\RenamedA";
    ok &= ExpectMutationStatus(
        store,
        rename_subtree,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DirectorySubtreeRename: subtree rename should apply");

    staged_payloads[L"\\RenamedA\\B\\leaf.bin"] = leaf_payload;
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DirectorySubtreeRename: subtree rename commit should succeed");

    const auto rename_xid = store.LastCommittedXid().value_or(0);
    ok &= Require(
        rename_xid == (baseline_xid + 1),
        "DirectorySubtreeRename: rename commit should advance xid");

    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\A").has_value() &&
            !store.LookupCommittedInodeByPath(L"\\A\\B").has_value() &&
            !store.LookupCommittedInodeByPath(L"\\A\\B\\leaf.bin").has_value(),
        "DirectorySubtreeRename: old subtree paths should be absent after rename");

    const auto a_after = store.LookupCommittedInodeByPath(L"\\RenamedA");
    const auto b_after = store.LookupCommittedInodeByPath(L"\\RenamedA\\B");
    const auto leaf_after = store.LookupCommittedInodeByPath(L"\\RenamedA\\B\\leaf.bin");
    ok &= Require(a_after.has_value(), "DirectorySubtreeRename: renamed root inode should exist");
    ok &= Require(b_after.has_value(), "DirectorySubtreeRename: renamed child directory inode should exist");
    ok &= Require(leaf_after.has_value(), "DirectorySubtreeRename: renamed leaf inode should exist");
    if (!a_after.has_value() || !b_after.has_value() || !leaf_after.has_value())
    {
        return false;
    }

    ok &= Require(
        a_after->object_id == a_before->object_id &&
            b_after->object_id == b_before->object_id &&
            leaf_after->object_id == leaf_before->object_id,
        "DirectorySubtreeRename: subtree rename should preserve inode object ids");


    std::vector<std::byte> persisted_leaf_payload;
    ok &= Require(
        store.ReadCommittedFileRange(
            L"\\RenamedA\\B\\leaf.bin",
            0,
            leaf_payload.size(),
            persisted_leaf_payload),
        "DirectorySubtreeRename: renamed leaf payload should be readable");
    ok &= Require(
        persisted_leaf_payload == leaf_payload,
        "DirectorySubtreeRename: renamed leaf payload should remain unchanged");

    return ok;
}

bool TestDirectorySubtreeRenameChildIndexConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_subtree_rename_child_index.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "SubtreeRenameChildIndex: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"SubtreeRenameChildIndex",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "SubtreeRenameChildIndex: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "SubtreeRenameChildIndex: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "SubtreeRenameChildIndex: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "SubtreeRenameChildIndex: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\IndexedRoot";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SubtreeRenameChildIndex: create root should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    constexpr int kBranchCount = 6;
    for (int branch = 0; branch < kBranchCount; ++branch)
    {
        const auto branch_name = L"Dir" + std::to_wstring(branch);
        create_directory.path = L"\\IndexedRoot\\" + branch_name;
        ok &= ExpectMutationStatus(
            store,
            create_directory,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "SubtreeRenameChildIndex: create branch should apply");

        create_directory.path = L"\\IndexedRoot\\" + branch_name + L"\\Nested";
        ok &= ExpectMutationStatus(
            store,
            create_directory,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "SubtreeRenameChildIndex: create nested branch should apply");

        create_file.path = L"\\IndexedRoot\\" + branch_name + L"\\Nested\\leaf" + std::to_wstring(branch) + L".txt";
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "SubtreeRenameChildIndex: create leaf should apply");
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "SubtreeRenameChildIndex: baseline commit should succeed");

    const auto root_before = store.LookupCommittedInodeByPath(L"\\IndexedRoot");
    if (!Require(root_before.has_value(), "SubtreeRenameChildIndex: committed root should exist"))
    {
        return false;
    }

    constexpr std::size_t kExpectedDescendants = static_cast<std::size_t>(kBranchCount * 3);
    ok &= Require(
        store.DebugWorkingDirectoryChildCount(root_before->object_id) == static_cast<std::size_t>(kBranchCount),
        "SubtreeRenameChildIndex: root child index should track direct branches");
    ok &= Require(
        store.DebugWorkingDirectoryDescendantCount(root_before->object_id) == kExpectedDescendants,
        "SubtreeRenameChildIndex: root descendant index should track the whole subtree");

    apfsaccess::rw::MetadataStore::MutationRequest rename_subtree{};
    rename_subtree.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_subtree.path = L"\\IndexedRoot";
    rename_subtree.secondary_path = L"\\IndexedRenamed";
    ok &= ExpectMutationStatus(
        store,
        rename_subtree,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SubtreeRenameChildIndex: indexed subtree rename should apply");

    const auto root_after_stage = store.DebugLookupWorkingInodeByPath(L"\\IndexedRenamed");
    if (!Require(root_after_stage.has_value(), "SubtreeRenameChildIndex: staged renamed root should exist"))
    {
        return false;
    }
    ok &= Require(
        store.DebugWorkingDirectoryChildCount(root_after_stage->object_id) == static_cast<std::size_t>(kBranchCount),
        "SubtreeRenameChildIndex: renamed root child index should retain direct branches");
    ok &= Require(
        store.DebugWorkingDirectoryDescendantCount(root_after_stage->object_id) == kExpectedDescendants,
        "SubtreeRenameChildIndex: renamed root descendant index should retain the whole subtree");
    ok &= Require(
        !store.DebugLookupWorkingInodeByPath(L"\\IndexedRoot\\Dir0\\Nested\\leaf0.txt").has_value(),
        "SubtreeRenameChildIndex: old staged descendant path should be absent");
    ok &= Require(
        store.DebugLookupWorkingInodeByPath(L"\\IndexedRenamed\\Dir0\\Nested\\leaf0.txt").has_value(),
        "SubtreeRenameChildIndex: new staged descendant path should exist");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "SubtreeRenameChildIndex: rename commit should succeed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\IndexedRoot\\Dir5\\Nested\\leaf5.txt").has_value(),
        "SubtreeRenameChildIndex: old committed descendant path should be absent");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\IndexedRenamed\\Dir5\\Nested\\leaf5.txt").has_value(),
        "SubtreeRenameChildIndex: new committed descendant path should exist");

    return ok;
}

bool TestDirectorySubtreeRenameMatchesSourceCaseInsensitivelyConformance(
    const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "directory_subtree_rename_source_case.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "SubtreeRenameSourceCase: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"SubtreeRenameSourceCase",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "SubtreeRenameSourceCase: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "SubtreeRenameSourceCase: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "SubtreeRenameSourceCase: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "SubtreeRenameSourceCase: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\CaseSource";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SubtreeRenameSourceCase: create source should apply");

    create_directory.path = L"\\CaseSource\\Child";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SubtreeRenameSourceCase: create child should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "SubtreeRenameSourceCase: baseline commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest rename_directory{};
    rename_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_directory.path = L"\\CASESOURCE";
    rename_directory.secondary_path = L"\\Moved";
    ok &= ExpectMutationStatus(
        store,
        rename_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SubtreeRenameSourceCase: mixed-case source rename should apply");

    const auto staged_child = store.DebugLookupWorkingInodeByPath(L"\\Moved\\Child");
    ok &= Require(
        staged_child.has_value() && staged_child->full_path == L"\\Moved\\Child",
        "SubtreeRenameSourceCase: staged child should follow the renamed directory with preserved child casing");
    ok &= Require(
        !store.DebugLookupWorkingInodeByPath(L"\\CaseSource\\Child").has_value(),
        "SubtreeRenameSourceCase: old staged child path should be absent");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "SubtreeRenameSourceCase: mixed-case source rename commit should succeed");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\Moved\\Child").has_value(),
        "SubtreeRenameSourceCase: renamed child should persist");

    return ok;
}

bool TestPendingWriteDirectoryRenamePersistenceConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_write_directory_rename.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingWriteDirectoryRename: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingWriteDirectoryRename",
    };
    bool ok = true;
    const auto baseline_payload = BuildPatternPayload(1024, 0x34);
    const auto renamed_payload = BuildPatternPayload(2048, 0x9A);

    {
        apfsaccess::rw::MetadataStore store(context);
        ok &= Require(store.LoadContainerSuperblocks(), "PendingWriteDirectoryRename: LoadContainerSuperblocks should succeed");
        ok &= Require(store.LoadObjectMap(), "PendingWriteDirectoryRename: LoadObjectMap should succeed");
        ok &= Require(store.LoadSpacemanState(), "PendingWriteDirectoryRename: LoadSpacemanState should succeed");
        ok &= Require(store.PrepareNativeWritePath(), "PendingWriteDirectoryRename: PrepareNativeWritePath should succeed");

        std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
        ConfigurePayloadProvider(store, staged_payloads);

        apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
        create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
        create_directory.path = L"\\Source";
        ok &= ExpectMutationStatus(
            store,
            create_directory,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingWriteDirectoryRename: create \\Source should apply");

        create_directory.path = L"\\Source\\Nested";
        ok &= ExpectMutationStatus(
            store,
            create_directory,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingWriteDirectoryRename: create nested directory should apply");

        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = L"\\Source\\Nested\\dirty.bin";
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingWriteDirectoryRename: create dirty file should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = L"\\Source\\Nested\\dirty.bin";
        write_file.length = baseline_payload.size();
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingWriteDirectoryRename: initial write should apply");
        staged_payloads[L"\\Source\\Nested\\dirty.bin"] = baseline_payload;

        ok &= ExpectCommitStatus(
            store,
            apfsaccess::rw::MetadataStore::CommitStatus::Committed,
            "PendingWriteDirectoryRename: baseline commit should succeed");

        staged_payloads.clear();
        write_file.length = renamed_payload.size();
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingWriteDirectoryRename: overwrite before rename should apply");
        staged_payloads[L"\\Source\\Nested\\dirty.bin"] = renamed_payload;

        apfsaccess::rw::MetadataStore::MutationRequest rename_directory{};
        rename_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
        rename_directory.path = L"\\Source";
        rename_directory.secondary_path = L"\\Moved";
        ok &= ExpectMutationStatus(
            store,
            rename_directory,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingWriteDirectoryRename: directory rename should apply");

        staged_payloads[L"\\Moved\\Nested\\dirty.bin"] = renamed_payload;
        staged_payloads.erase(L"\\Source\\Nested\\dirty.bin");

        ok &= ExpectCommitStatus(
            store,
            apfsaccess::rw::MetadataStore::CommitStatus::Committed,
            "PendingWriteDirectoryRename: rename commit should succeed");

        ok &= Require(
            !store.LookupCommittedInodeByPath(L"\\Source\\Nested\\dirty.bin").has_value(),
            "PendingWriteDirectoryRename: old path should be absent after rename commit");
        auto renamed_inode = store.LookupCommittedInodeByPath(L"\\Moved\\Nested\\dirty.bin");
        ok &= Require(renamed_inode.has_value(), "PendingWriteDirectoryRename: renamed file should exist after commit");
        if (renamed_inode.has_value())
        {
            ok &= Require(
                renamed_inode->logical_size == renamed_payload.size(),
                "PendingWriteDirectoryRename: renamed file logical size should match overwrite");
        }

        std::vector<std::byte> committed_payload;
        ok &= Require(
            store.ReadCommittedFileRange(
                L"\\Moved\\Nested\\dirty.bin",
                0,
                renamed_payload.size(),
                committed_payload),
            "PendingWriteDirectoryRename: committed payload should be readable after rename");
        ok &= Require(
            committed_payload == renamed_payload,
            "PendingWriteDirectoryRename: committed payload should follow renamed descendant");
    }

    {
        apfsaccess::rw::MetadataStore remounted(context);
        ok &= Require(remounted.LoadContainerSuperblocks(), "PendingWriteDirectoryRename: remount LoadContainerSuperblocks should succeed");
        ok &= Require(remounted.PrepareNativeWritePath(), "PendingWriteDirectoryRename: remount PrepareNativeWritePath should succeed");
        ok &= Require(!remounted.IsRecoveryRequired(), "PendingWriteDirectoryRename: remount should not require recovery");
        ok &= Require(remounted.IsCommitPathReady(), "PendingWriteDirectoryRename: remount commit path should remain ready");
        ok &= Require(
            !remounted.LookupCommittedInodeByPath(L"\\Source\\Nested\\dirty.bin").has_value(),
            "PendingWriteDirectoryRename: remount old path should stay absent");
        auto remounted_inode = remounted.LookupCommittedInodeByPath(L"\\Moved\\Nested\\dirty.bin");
        ok &= Require(remounted_inode.has_value(), "PendingWriteDirectoryRename: remount renamed file should exist");
        if (remounted_inode.has_value())
        {
            ok &= Require(
                remounted_inode->logical_size == renamed_payload.size(),
                "PendingWriteDirectoryRename: remount logical size should match overwrite");
        }

        std::vector<std::byte> remounted_payload;
        ok &= Require(
            remounted.ReadCommittedFileRange(
                L"\\Moved\\Nested\\dirty.bin",
                0,
                renamed_payload.size(),
                remounted_payload),
            "PendingWriteDirectoryRename: remount payload should be readable");
        ok &= Require(
            remounted_payload == renamed_payload,
            "PendingWriteDirectoryRename: remount payload should preserve renamed descendant bytes");
    }

    return ok;
}

bool TestInterleavedRenameChainsCoalescePendingMutationsConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "interleaved_rename_chain_coalesce.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "InterleavedRenameChainCoalesce: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"InterleavedRenameChainCoalesce",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "InterleavedRenameChainCoalesce: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "InterleavedRenameChainCoalesce: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "InterleavedRenameChainCoalesce: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "InterleavedRenameChainCoalesce: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        L"\\alpha.bin",
        4096,
        0x41,
        "InterleavedRenameChainCoalesce alpha");
    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        L"\\bravo.bin",
        4096,
        0x42,
        "InterleavedRenameChainCoalesce bravo");

    const auto alpha_payload = staged_payloads[L"\\alpha.bin"];
    const auto bravo_payload = staged_payloads[L"\\bravo.bin"];

    apfsaccess::rw::MetadataStore::MutationRequest alpha_first{};
    alpha_first.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    alpha_first.path = L"\\alpha.bin";
    alpha_first.secondary_path = L"\\alpha.tmp";
    ok &= ExpectMutationStatus(
        store,
        alpha_first,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedRenameChainCoalesce: first alpha rename should apply");
    const auto pending_after_alpha_first = store.PendingMutationCount();

    apfsaccess::rw::MetadataStore::MutationRequest bravo_rename{};
    bravo_rename.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    bravo_rename.path = L"\\bravo.bin";
    bravo_rename.secondary_path = L"\\bravo.final";
    ok &= ExpectMutationStatus(
        store,
        bravo_rename,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedRenameChainCoalesce: interleaved bravo rename should apply");
    const auto close_delay_rebuilds_before_alpha_second = store.PendingCloseDelaySummaryRebuildCount();

    apfsaccess::rw::MetadataStore::MutationRequest alpha_second{};
    alpha_second.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    alpha_second.path = L"\\alpha.tmp";
    alpha_second.secondary_path = L"\\alpha.final";
    ok &= ExpectMutationStatus(
        store,
        alpha_second,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedRenameChainCoalesce: second alpha rename should apply");
    ok &= Require(
        store.PendingMutationCount() == pending_after_alpha_first + 1,
        "InterleavedRenameChainCoalesce: interleaved rename chains should retain one pending rename per source object");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == close_delay_rebuilds_before_alpha_second,
        "InterleavedRenameChainCoalesce: rename-chain coalescing should not rebuild the close-delay summary");

    apfsaccess::rw::MetadataStore::MutationRequest bravo_second{};
    bravo_second.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    bravo_second.path = L"\\bravo.final";
    bravo_second.secondary_path = L"\\bravo.done";
    ok &= ExpectMutationStatus(
        store,
        bravo_second,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedRenameChainCoalesce: second bravo rename should apply");
    ok &= Require(
        store.PendingMutationCount() == pending_after_alpha_first + 1,
        "InterleavedRenameChainCoalesce: second interleaved rename should keep one pending rename per source object");

    staged_payloads.erase(L"\\alpha.bin");
    staged_payloads.erase(L"\\bravo.bin");
    staged_payloads[L"\\alpha.final"] = alpha_payload;
    staged_payloads[L"\\bravo.done"] = bravo_payload;

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "InterleavedRenameChainCoalesce: compacted rename batch commit should succeed");

    std::vector<std::byte> alpha_committed;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\alpha.final", 0, alpha_payload.size(), alpha_committed),
        "InterleavedRenameChainCoalesce: alpha payload should be readable at final path");
    ok &= Require(
        alpha_committed == alpha_payload,
        "InterleavedRenameChainCoalesce: alpha payload should survive compacted rename chain");
    std::vector<std::byte> bravo_committed;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\bravo.done", 0, bravo_payload.size(), bravo_committed),
        "InterleavedRenameChainCoalesce: bravo payload should be readable at final path");
    ok &= Require(
        bravo_committed == bravo_payload,
        "InterleavedRenameChainCoalesce: bravo payload should survive interleaved rename");

    return ok;
}

bool TestPendingPayloadByteEstimateTracksFinalSetFileSizeConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_estimate.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadEstimate: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadEstimate",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadEstimate: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadEstimate: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadEstimate: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadEstimate: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\installer.exe";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadEstimate: create file should apply");

    constexpr std::uint64_t payload_bytes = 512ull * 1024ull;
    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\installer.exe";
    set_size.length = payload_bytes;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadEstimate: SetFileSize should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadEstimate: pending payload estimate should include final logical file size");

    apfsaccess::rw::MetadataStore::MutationRequest truncate_zero{};
    truncate_zero.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    truncate_zero.path = L"\\installer.exe";
    truncate_zero.length = 0;
    ok &= ExpectMutationStatus(
        store,
        truncate_zero,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadEstimate: zero-length SetFileSize should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 0,
        "PendingPayloadEstimate: pending payload estimate should drop files truncated to zero");

    return ok;
}

bool TestPendingPayloadByteEstimateTracksRepeatedSizeGrowthConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_repeated_growth.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadRepeatedGrowth: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadRepeatedGrowth",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadRepeatedGrowth: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadRepeatedGrowth: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadRepeatedGrowth: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadRepeatedGrowth: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\grow.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadRepeatedGrowth: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\grow.bin";

    set_size.length = 64ull * 1024ull;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadRepeatedGrowth: first SetFileSize should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == set_size.length,
        "PendingPayloadRepeatedGrowth: first size should update cached estimate");
    const auto pending_count_after_first_size = store.PendingMutationCount();

    const auto path_fallbacks_before_second_size =
        store.PendingSetFileSizeCoalescePathFallbackCount();
    set_size.length = 256ull * 1024ull;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadRepeatedGrowth: second SetFileSize should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == set_size.length,
        "PendingPayloadRepeatedGrowth: second size should replace cached estimate");
    ok &= Require(
        store.PendingMutationCount() == pending_count_after_first_size,
        "PendingPayloadRepeatedGrowth: consecutive SetFileSize should replace the older pending size mutation");
    ok &= Require(
        store.PendingSetFileSizeCoalescePathFallbackCount() == path_fallbacks_before_second_size,
        "PendingPayloadRepeatedGrowth: consecutive SetFileSize should reuse the staged canonical path key");

    const auto path_fallbacks_before_shrink =
        store.PendingSetFileSizeCoalescePathFallbackCount();
    set_size.length = 32ull * 1024ull;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadRepeatedGrowth: shrinking SetFileSize should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == set_size.length,
        "PendingPayloadRepeatedGrowth: shrinking size should replace cached estimate");
    ok &= Require(
        store.PendingMutationCount() == pending_count_after_first_size,
        "PendingPayloadRepeatedGrowth: shrinking consecutive SetFileSize should keep one pending size mutation");
    ok &= Require(
        store.PendingSetFileSizeCoalescePathFallbackCount() == path_fallbacks_before_shrink,
        "PendingPayloadRepeatedGrowth: shrinking SetFileSize should reuse the staged canonical path key");

    return ok;
}

bool TestRepeatedSetFileSizeReusesPendingExtentConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "repeated_set_file_size_reuses_pending_extent.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "RepeatedSetFileSizeReuse: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"RepeatedSetFileSizeReuse",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "RepeatedSetFileSizeReuse: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "RepeatedSetFileSizeReuse: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "RepeatedSetFileSizeReuse: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "RepeatedSetFileSizeReuse: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\resize-burst.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RepeatedSetFileSizeReuse: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\resize-burst.bin";
    set_size.length = 256ull * 1024ull;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RepeatedSetFileSizeReuse: first SetFileSize should preallocate");

    const auto inode_after_first = store.DebugLookupWorkingInodeByPath(L"\\resize-burst.bin");
    ok &= Require(
        inode_after_first.has_value() && inode_after_first->data_physical_address != 0,
        "RepeatedSetFileSizeReuse: first preallocation should assign physical storage");
    const auto first_physical = inode_after_first.value().data_physical_address;
    const auto allocations_after_first = store.PendingAllocationCount();
    const auto deallocations_after_first = store.PendingDeallocationCount();
    const auto allocation_index_after_first = store.PendingSpacemanAllocationIndexCount();

    set_size.length = 128ull * 1024ull;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RepeatedSetFileSizeReuse: smaller SetFileSize should reuse pending allocation");

    const auto inode_after_second = store.DebugLookupWorkingInodeByPath(L"\\resize-burst.bin");
    ok &= Require(
        inode_after_second.has_value(),
        "RepeatedSetFileSizeReuse: inode should remain visible after second SetFileSize");
    ok &= Require(
        inode_after_second->data_physical_address == first_physical,
        "RepeatedSetFileSizeReuse: second SetFileSize should keep the existing physical allocation");
    ok &= Require(
        store.PendingAllocationCount() == allocations_after_first,
        "RepeatedSetFileSizeReuse: second SetFileSize should not add pending allocations");
    ok &= Require(
        store.PendingDeallocationCount() == deallocations_after_first,
        "RepeatedSetFileSizeReuse: second SetFileSize should not add pending deallocations");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == allocation_index_after_first,
        "RepeatedSetFileSizeReuse: pending allocation index should stay stable");
    ok &= Require(
        store.PendingPayloadByteEstimate() == set_size.length,
        "RepeatedSetFileSizeReuse: pending payload estimate should reflect the final logical size");

    return ok;
}

bool TestCommittedSameSizeResizePreservesExtentsConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "committed_same_size_resize_preserves_extents.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "CommittedSameSizeResize: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"CommittedSameSizeResize",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "CommittedSameSizeResize: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "CommittedSameSizeResize: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "CommittedSameSizeResize: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "CommittedSameSizeResize: PrepareNativeWritePath should succeed");

    const std::wstring path = L"\\same-size.bin";
    const auto payload = BuildPatternPayload(64 * 1024, 0x67);
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);
    if (!CreateAndCommitFile(
            store,
            staged_payloads,
            path,
            payload.size(),
            0x67,
            "CommittedSameSizeResize: seed file"))
    {
        return false;
    }

    const auto committed_before = store.LookupCommittedInodeByPath(path);
    ok &= Require(
        committed_before.has_value() && committed_before->logical_size == payload.size(),
        "CommittedSameSizeResize: seeded file should be committed at the expected size");
    if (!committed_before.has_value())
    {
        return false;
    }

    std::uint64_t provider_calls = 0;
    std::uint64_t provider_bytes = 0;
    store.SetFilePayloadProvider(
        [&staged_payloads, &provider_calls, &provider_bytes](
            const std::wstring& requested_path,
            std::uint64_t logical_size) -> std::optional<std::vector<std::byte>>
        {
            ++provider_calls;
            provider_bytes += logical_size;
            auto payload_it = staged_payloads.find(requested_path);
            if (payload_it == staged_payloads.end())
            {
                return std::nullopt;
            }
            return payload_it->second;
        });

    const auto before_json = store.PerformanceJson();
    const auto before_payload_writes = ExtractNestedPerfCounterCount(before_json, "blockDevice", "write");
    const auto before_pending_allocations = store.PendingAllocationCount();
    const auto before_pending_deallocations = store.PendingDeallocationCount();

    apfsaccess::rw::MetadataStore::MutationRequest same_size{};
    same_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    same_size.path = path;
    same_size.length = payload.size();
    ok &= ExpectMutationStatus(
        store,
        same_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedSameSizeResize: same-size SetFileSize should apply");

    const auto working_after = store.DebugLookupWorkingInodeByPath(path);
    ok &= Require(
        working_after.has_value() &&
            working_after->data_physical_address == committed_before->data_physical_address,
        "CommittedSameSizeResize: same-size SetFileSize should preserve the physical extent before commit");
    ok &= Require(
        store.PendingAllocationCount() == before_pending_allocations &&
            store.PendingDeallocationCount() == before_pending_deallocations,
        "CommittedSameSizeResize: same-size SetFileSize should not churn pending allocations");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedSameSizeResize: same-size commit should succeed");

    const auto committed_after = store.LookupCommittedInodeByPath(path);
    ok &= Require(
        committed_after.has_value() &&
            committed_after->data_physical_address == committed_before->data_physical_address &&
            committed_after->logical_size == committed_before->logical_size &&
            committed_after->xid > committed_before->xid,
        "CommittedSameSizeResize: commit should preserve extent and size while advancing inode XID");
    ok &= Require(
        provider_calls == 0 && provider_bytes == 0,
        "CommittedSameSizeResize: same-size commit should not materialize the existing payload");

    if (before_payload_writes.has_value())
    {
        const auto after_payload_writes = ExtractNestedPerfCounterCount(store.PerformanceJson(), "blockDevice", "write");
        ok &= Require(
            after_payload_writes.has_value() && after_payload_writes.value() >= before_payload_writes.value(),
            "CommittedSameSizeResize: block-device write counter should remain readable");
    }

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(path, 0, payload.size(), committed_payload),
        "CommittedSameSizeResize: committed payload should remain readable");
    ok &= Require(
        committed_payload == payload,
        "CommittedSameSizeResize: committed payload should remain byte-identical");

    {
        apfsaccess::rw::MetadataStore remounted(context);
        ok &= Require(
            remounted.LoadContainerSuperblocks(),
            "CommittedSameSizeResize: remount LoadContainerSuperblocks should succeed");
        ok &= Require(
            remounted.PrepareNativeWritePath(),
            "CommittedSameSizeResize: remount PrepareNativeWritePath should succeed");
        const auto remounted_inode = remounted.LookupCommittedInodeByPath(path);
        ok &= Require(
            remounted_inode.has_value() &&
                remounted_inode->data_physical_address == committed_before->data_physical_address &&
                remounted_inode->logical_size == payload.size(),
            "CommittedSameSizeResize: remount should preserve the original extent and size");
        std::vector<std::byte> remounted_payload;
        ok &= Require(
            remounted.ReadCommittedFileRange(path, 0, payload.size(), remounted_payload),
            "CommittedSameSizeResize: remounted payload should be readable");
        ok &= Require(
            remounted_payload == payload,
            "CommittedSameSizeResize: remounted payload should remain byte-identical");
    }

    return ok;
}

bool TestMutationAllocationUsesLocalWorkingFreeUndoConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "mutation_allocation_local_working_free_undo.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "MutationWorkingFreeUndo: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"MutationWorkingFreeUndo",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "MutationWorkingFreeUndo: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "MutationWorkingFreeUndo: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "MutationWorkingFreeUndo: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "MutationWorkingFreeUndo: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    const auto before_json = store.PerformanceJson();
    const auto before_snapshots = ExtractNestedUnsignedValue(
        before_json,
        "mutationWorkingFreeRollback",
        "workingFreeSnapshots");
    ok &= Require(
        before_snapshots.has_value(),
        "MutationWorkingFreeUndo: perf JSON should expose snapshot counter");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\local-undo.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "MutationWorkingFreeUndo: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\local-undo.bin";
    set_size.length = 512ull * 1024ull;
    staged_payloads[set_size.path] = BuildPatternPayload(static_cast<std::size_t>(set_size.length), 0x5A);
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "MutationWorkingFreeUndo: SetFileSize should allocate");

    const auto after_json = store.PerformanceJson();
    const auto after_snapshots = ExtractNestedUnsignedValue(
        after_json,
        "mutationWorkingFreeRollback",
        "workingFreeSnapshots");
    ok &= Require(
        after_snapshots.has_value() && after_snapshots.value() == before_snapshots.value(),
        "MutationWorkingFreeUndo: ordinary single-extent allocation should avoid full working free snapshot");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "MutationWorkingFreeUndo: commit should succeed");

    return ok;
}

bool TestSetFileSizeZeroReleasesPendingPreallocationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "set_file_size_zero_releases_pending_preallocation.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "ZeroPendingPreallocation: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ZeroPendingPreallocation",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ZeroPendingPreallocation: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ZeroPendingPreallocation: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ZeroPendingPreallocation: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ZeroPendingPreallocation: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\cancelled-copy.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ZeroPendingPreallocation: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\cancelled-copy.bin";
    set_size.length = 512ull * 1024ull;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ZeroPendingPreallocation: SetFileSize should preallocate");

    const auto inode_after_preallocate = store.DebugLookupWorkingInodeByPath(L"\\cancelled-copy.bin");
    ok &= Require(
        inode_after_preallocate.has_value() && inode_after_preallocate->data_physical_address != 0,
        "ZeroPendingPreallocation: preallocation should assign physical storage");
    ok &= Require(
        store.PendingAllocationCount() > 0,
        "ZeroPendingPreallocation: preallocation should stage pending allocation");
    const auto deallocations_after_preallocate = store.PendingDeallocationCount();
    const auto free_bytes_after_preallocate = store.DebugWorkingFreeExtentTotalBytes();

    set_size.length = 0;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ZeroPendingPreallocation: zero SetFileSize should apply");

    const auto inode_after_zero = store.DebugLookupWorkingInodeByPath(L"\\cancelled-copy.bin");
    ok &= Require(
        inode_after_zero.has_value(),
        "ZeroPendingPreallocation: inode should remain visible after zero truncate");
    if (inode_after_zero.has_value())
    {
        ok &= Require(
            inode_after_zero->logical_size == 0,
            "ZeroPendingPreallocation: logical size should be zero");
        ok &= Require(
            inode_after_zero->data_physical_address == 0,
            "ZeroPendingPreallocation: physical address should clear");
    }
    ok &= Require(
        store.PendingAllocationCount() == 0,
        "ZeroPendingPreallocation: pending allocation should be released");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == 0,
        "ZeroPendingPreallocation: pending allocation index should clear");
    ok &= Require(
        store.PendingDeallocationCount() == deallocations_after_preallocate,
        "ZeroPendingPreallocation: never-committed allocation should not stage deallocation");
    ok &= Require(
        store.DebugWorkingFreeExtentTotalBytes() > free_bytes_after_preallocate,
        "ZeroPendingPreallocation: released preallocation should return to working free space");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 0,
        "ZeroPendingPreallocation: pending payload estimate should be zero");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 0,
        "ZeroPendingPreallocation: pending payload object summary should clear");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ZeroPendingPreallocation: zero-size file transaction should commit");
    const auto committed_inode = store.LookupCommittedInodeByPath(L"\\cancelled-copy.bin");
    ok &= Require(
        committed_inode.has_value(),
        "ZeroPendingPreallocation: zero-size file should exist after commit");
    if (committed_inode.has_value())
    {
        ok &= Require(
            committed_inode->logical_size == 0,
            "ZeroPendingPreallocation: committed logical size should be zero");
        ok &= Require(
            committed_inode->data_physical_address == 0,
            "ZeroPendingPreallocation: committed physical address should be zero");
    }

    return ok;
}

bool TestPendingPayloadByteEstimateTracksCachedRenameDeleteConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_cached_summary.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadCachedSummary: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadCachedSummary",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadCachedSummary: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadCachedSummary: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadCachedSummary: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadCachedSummary: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\source";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: create source directory should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\source\\payload.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: create payload file should apply");

    constexpr std::uint64_t payload_bytes = 32ull * 1024ull;
    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\source\\payload.bin";
    write_file.length = payload_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: write payload should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadCachedSummary: write should add payload bytes to cached estimate");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCachedSummary: write should add one payload object summary");

    apfsaccess::rw::MetadataStore::MutationRequest set_basic{};
    set_basic.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    set_basic.path = L"\\source\\payload.bin";
    set_basic.timestamp_utc = 0x1234;
    ok &= ExpectMutationStatus(
        store,
        set_basic,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: SetBasicInfo should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadCachedSummary: SetBasicInfo should not change cached payload estimate");

    apfsaccess::rw::MetadataStore::MutationRequest rename_dir{};
    rename_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_dir.path = L"\\source";
    rename_dir.secondary_path = L"\\renamed";
    ok &= ExpectMutationStatus(
        store,
        rename_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: directory rename should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadCachedSummary: directory rename should keep payload estimate on remapped path");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCachedSummary: directory rename should keep one payload object summary");

    apfsaccess::rw::MetadataStore::MutationRequest rename_file{};
    rename_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_file.path = L"\\renamed\\payload.bin";
    rename_file.secondary_path = L"\\renamed\\final.bin";
    ok &= ExpectMutationStatus(
        store,
        rename_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: file rename should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadCachedSummary: file rename should keep payload estimate on final path");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCachedSummary: file rename should keep one payload object summary");

    apfsaccess::rw::MetadataStore::MutationRequest truncate_zero{};
    truncate_zero.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    truncate_zero.path = L"\\renamed\\final.bin";
    truncate_zero.length = 0;
    ok &= ExpectMutationStatus(
        store,
        truncate_zero,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: truncate final file to zero should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 0,
        "PendingPayloadCachedSummary: zero truncate should remove payload estimate");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 0,
        "PendingPayloadCachedSummary: zero truncate should remove payload object summary");

    write_file.path = L"\\renamed\\final.bin";
    write_file.length = payload_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: rewrite after truncate should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadCachedSummary: rewrite should restore payload estimate");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCachedSummary: rewrite should restore one payload object summary");

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\renamed\\final.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCachedSummary: delete final file should apply");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 0,
        "PendingPayloadCachedSummary: delete should remove cached payload estimate");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 0,
        "PendingPayloadCachedSummary: delete should remove payload object summary");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingPayloadCachedSummary: cached-summary transaction should commit");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 0,
        "PendingPayloadCachedSummary: committed transaction should clear cached payload estimate");

    return ok;
}

bool TestPendingPayloadFileDeleteAvoidsUnrelatedPathScanConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_file_delete_scan.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadFileDeleteScan: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadFileDeleteScan",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadFileDeleteScan: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadFileDeleteScan: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadFileDeleteScan: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadFileDeleteScan: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.length = 4096;
    constexpr int kFileCount = 8;
    for (int index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\delete-scan-" + std::to_wstring(index) + L".bin";
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadFileDeleteScan: create dirty file should apply");
        write_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadFileDeleteScan: write dirty file should apply");
    }

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kFileCount),
        "PendingPayloadFileDeleteScan: all dirty files should be tracked before delete");
    const auto delete_scans_before = store.PendingPayloadDeletePathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\delete-scan-3.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadFileDeleteScan: file delete should apply");

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kFileCount - 1),
        "PendingPayloadFileDeleteScan: file delete should remove only the deleted object's payload summary");
    ok &= Require(
        store.PendingPayloadByteEstimate() == static_cast<std::uint64_t>(kFileCount - 1) * write_file.length,
        "PendingPayloadFileDeleteScan: file delete should subtract only the deleted file bytes");
    ok &= Require(
        store.PendingPayloadDeletePathScanCount() == delete_scans_before,
        "PendingPayloadFileDeleteScan: file delete should not scan unrelated pending payload paths");

    return ok;
}

bool TestPendingPayloadFileRenameAvoidsUnrelatedPathScanConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_file_rename_scan.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadFileRenameScan: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadFileRenameScan",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadFileRenameScan: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadFileRenameScan: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadFileRenameScan: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadFileRenameScan: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.length = 4096;
    constexpr int kFileCount = 8;
    for (int index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\rename-scan-" + std::to_wstring(index) + L".bin";
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadFileRenameScan: create dirty file should apply");
        write_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadFileRenameScan: write dirty file should apply");
    }

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kFileCount),
        "PendingPayloadFileRenameScan: all dirty files should be tracked before rename");
    ok &= Require(
        store.PendingPayloadByteEstimate() == static_cast<std::uint64_t>(kFileCount) * write_file.length,
        "PendingPayloadFileRenameScan: all dirty files should contribute bytes before rename");
    const auto rename_scans_before = store.PendingPayloadRenamePathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest rename_file{};
    rename_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_file.path = L"\\rename-scan-3.bin";
    rename_file.secondary_path = L"\\rename-scan-final.bin";
    ok &= ExpectMutationStatus(
        store,
        rename_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadFileRenameScan: file rename should apply");

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kFileCount),
        "PendingPayloadFileRenameScan: file rename should keep all payload objects tracked");
    ok &= Require(
        store.PendingPayloadByteEstimate() == static_cast<std::uint64_t>(kFileCount) * write_file.length,
        "PendingPayloadFileRenameScan: file rename should preserve pending payload byte estimate");
    ok &= Require(
        store.PendingPayloadRenamePathScanCount() == rename_scans_before,
        "PendingPayloadFileRenameScan: file rename should not scan unrelated pending payload paths");

    return ok;
}

bool TestPendingPayloadDirectoryRenameUsesPrefixIndexConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_directory_rename_prefix.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadDirectoryRenamePrefix: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadDirectoryRenamePrefix",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadDirectoryRenamePrefix: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadDirectoryRenamePrefix: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadDirectoryRenamePrefix: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadDirectoryRenamePrefix: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\source";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadDirectoryRenamePrefix: source directory should apply");
    create_dir.path = L"\\source\\nested";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadDirectoryRenamePrefix: nested directory should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.length = 4096;
    constexpr int kSourceFileCount = 3;
    constexpr int kUnrelatedFileCount = 5;
    for (int index = 0; index < kSourceFileCount; ++index)
    {
        const auto path = L"\\source\\nested\\dirty-" + std::to_wstring(index) + L".bin";
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadDirectoryRenamePrefix: create source dirty file should apply");
        write_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadDirectoryRenamePrefix: write source dirty file should apply");
    }
    for (int index = 0; index < kUnrelatedFileCount; ++index)
    {
        const auto path = L"\\unrelated-" + std::to_wstring(index) + L".bin";
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadDirectoryRenamePrefix: create unrelated dirty file should apply");
        write_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadDirectoryRenamePrefix: write unrelated dirty file should apply");
    }

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kSourceFileCount + kUnrelatedFileCount),
        "PendingPayloadDirectoryRenamePrefix: all dirty files should be tracked before directory rename");
    const auto rename_scans_before = store.PendingPayloadRenamePathScanCount();
    const auto summary_scans_before = store.PendingPayloadSummaryPathScanCount();
    const auto before_json = store.PerformanceJson();
    const auto before_path_order_builds = ExtractNestedUnsignedValue(
        before_json,
        "pendingPayloadPathOrder",
        "builds");
    const auto before_path_order_ordered_paths = ExtractNestedUnsignedValue(
        before_json,
        "pendingPayloadPathOrder",
        "orderedPaths");
    ok &= Require(
        before_path_order_builds.has_value() &&
            before_path_order_ordered_paths.has_value(),
        "PendingPayloadDirectoryRenamePrefix: path order counters should exist before rename");
    if (before_path_order_ordered_paths.has_value())
    {
        ok &= Require(
            before_path_order_ordered_paths.value() == 0,
            "PendingPayloadDirectoryRenamePrefix: dirty writes should not build prefix path order before subtree rename");
    }

    apfsaccess::rw::MetadataStore::MutationRequest rename_dir{};
    rename_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_dir.path = L"\\source";
    rename_dir.secondary_path = L"\\renamed";
    ok &= ExpectMutationStatus(
        store,
        rename_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadDirectoryRenamePrefix: directory rename should apply");

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kSourceFileCount + kUnrelatedFileCount),
        "PendingPayloadDirectoryRenamePrefix: directory rename should keep all dirty payload objects tracked");
    ok &= Require(
        store.PendingPayloadByteEstimate() ==
            static_cast<std::uint64_t>(kSourceFileCount + kUnrelatedFileCount) * write_file.length,
        "PendingPayloadDirectoryRenamePrefix: directory rename should preserve pending payload bytes");
    ok &= Require(
        store.PendingPayloadRenamePathScanCount() == rename_scans_before + kSourceFileCount,
        "PendingPayloadDirectoryRenamePrefix: directory rename should scan only matching subtree payload paths");
    ok &= Require(
        store.PendingPayloadSummaryPathScanCount() == summary_scans_before,
        "PendingPayloadDirectoryRenamePrefix: directory rename should not rebuild the whole payload summary");
    const auto after_json = store.PerformanceJson();
    const auto after_path_order_builds = ExtractNestedUnsignedValue(
        after_json,
        "pendingPayloadPathOrder",
        "builds");
    if (before_path_order_builds.has_value() && after_path_order_builds.has_value())
    {
        ok &= Require(
            after_path_order_builds.value() == before_path_order_builds.value() + 1,
            "PendingPayloadDirectoryRenamePrefix: subtree rename should lazily build the prefix path order once");
    }

    return ok;
}

bool TestPendingPayloadNestedFileDeleteUsesExactIndexConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_nested_file_delete_exact.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadNestedFileDeleteExact: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadNestedFileDeleteExact",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadNestedFileDeleteExact: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadNestedFileDeleteExact: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadNestedFileDeleteExact: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadNestedFileDeleteExact: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\delete-prefix";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadNestedFileDeleteExact: directory should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.length = 4096;
    constexpr int kFileCount = 6;
    for (int index = 0; index < kFileCount; ++index)
    {
        const auto path = index == 2
            ? std::wstring(L"\\delete-prefix\\target.bin")
            : L"\\unrelated-delete-" + std::to_wstring(index) + L".bin";
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadNestedFileDeleteExact: create dirty file should apply");
        write_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadNestedFileDeleteExact: write dirty file should apply");
    }

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kFileCount),
        "PendingPayloadNestedFileDeleteExact: all dirty files should be tracked before delete");
    const auto delete_scans_before = store.PendingPayloadDeletePathScanCount();
    const auto summary_scans_before = store.PendingPayloadSummaryPathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\delete-prefix\\target.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadNestedFileDeleteExact: delete nested dirty file should apply");

    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(kFileCount - 1),
        "PendingPayloadNestedFileDeleteExact: delete should remove only matching dirty payload object");
    ok &= Require(
        store.PendingPayloadByteEstimate() == static_cast<std::uint64_t>(kFileCount - 1) * write_file.length,
        "PendingPayloadNestedFileDeleteExact: delete should preserve unrelated dirty payload bytes");
    ok &= Require(
        store.PendingPayloadDeletePathScanCount() == delete_scans_before,
        "PendingPayloadNestedFileDeleteExact: known-object nested file delete should stay on exact fast path");
    ok &= Require(
        store.PendingPayloadSummaryPathScanCount() == summary_scans_before,
        "PendingPayloadNestedFileDeleteExact: delete should not rebuild the whole payload summary");

    return ok;
}

bool TestPendingPayloadSummaryDropsDirtyReplaceTargetConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_replace_target.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadReplaceTarget: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadReplaceTarget",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadReplaceTarget: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadReplaceTarget: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadReplaceTarget: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadReplaceTarget: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_source{};
    create_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_source.path = L"\\source.bin";
    ok &= ExpectMutationStatus(
        store,
        create_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceTarget: create committed source should apply");

    constexpr std::uint64_t source_bytes = 4096;
    apfsaccess::rw::MetadataStore::MutationRequest write_source{};
    write_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_source.path = L"\\source.bin";
    write_source.length = source_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceTarget: write committed source should apply");
    staged_payloads[L"\\source.bin"] = BuildPatternPayload(source_bytes, 0x3A);

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingPayloadReplaceTarget: source commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_target{};
    create_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_target.path = L"\\target.bin";
    ok &= ExpectMutationStatus(
        store,
        create_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceTarget: create dirty target should apply");

    constexpr std::uint64_t target_bytes = 8192;
    apfsaccess::rw::MetadataStore::MutationRequest write_target{};
    write_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_target.path = L"\\target.bin";
    write_target.length = target_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceTarget: write dirty target should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadReplaceTarget: dirty target should be tracked before replacement");
    ok &= Require(
        store.PendingPayloadByteEstimate() == target_bytes,
        "PendingPayloadReplaceTarget: dirty target should contribute pending payload bytes");
    const auto rename_scans_before = store.PendingPayloadRenamePathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest rename_replace{};
    rename_replace.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_replace.path = L"\\source.bin";
    rename_replace.secondary_path = L"\\target.bin";
    rename_replace.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        rename_replace,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceTarget: clean source should replace dirty target");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 0,
        "PendingPayloadReplaceTarget: dirty replaced target should clear payload object summary");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 0,
        "PendingPayloadReplaceTarget: clean replacement should not request payload bytes");
    ok &= Require(
        store.PendingPayloadRenamePathScanCount() == rename_scans_before,
        "PendingPayloadReplaceTarget: file replace should not scan unrelated pending payload paths");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingPayloadReplaceTarget: replacement commit should not require target payload provider");

    return ok;
}

bool TestPendingPayloadSummaryDropsDirtyCreateReplaceTargetConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_create_replace_target.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadCreateReplaceTarget: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadCreateReplaceTarget",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadCreateReplaceTarget: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadCreateReplaceTarget: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadCreateReplaceTarget: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadCreateReplaceTarget: PrepareNativeWritePath should succeed");

    constexpr std::uint64_t target_bytes = 8192;
    constexpr std::uint64_t unrelated_bytes = 4096;
    constexpr int unrelated_file_count = 4;
    for (int index = 0; index < unrelated_file_count; ++index)
    {
        const auto path = L"\\unrelated-" + std::to_wstring(index) + L".bin";
        apfsaccess::rw::MetadataStore::MutationRequest create_unrelated{};
        create_unrelated.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_unrelated.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_unrelated,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadCreateReplaceTarget: create unrelated dirty file should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_unrelated{};
        write_unrelated.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_unrelated.path = path;
        write_unrelated.length = unrelated_bytes;
        ok &= ExpectMutationStatus(
            store,
            write_unrelated,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPayloadCreateReplaceTarget: write unrelated dirty file should apply");
    }

    apfsaccess::rw::MetadataStore::MutationRequest create_target{};
    create_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_target.path = L"\\target.bin";
    ok &= ExpectMutationStatus(
        store,
        create_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCreateReplaceTarget: create dirty target should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_target{};
    write_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_target.path = L"\\target.bin";
    write_target.length = target_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCreateReplaceTarget: write dirty target should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(unrelated_file_count + 1),
        "PendingPayloadCreateReplaceTarget: dirty target and unrelated files should be tracked before create-replace");
    ok &= Require(
        store.PendingPayloadByteEstimate() ==
            (target_bytes + (unrelated_bytes * static_cast<std::uint64_t>(unrelated_file_count))),
        "PendingPayloadCreateReplaceTarget: dirty target and unrelated files should contribute pending payload bytes");
    const auto summary_scans_before = store.PendingPayloadSummaryPathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest replace_target{};
    replace_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    replace_target.path = L"\\target.bin";
    replace_target.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        replace_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCreateReplaceTarget: create-replace should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == static_cast<std::size_t>(unrelated_file_count),
        "PendingPayloadCreateReplaceTarget: create-replace should clear only the replaced dirty payload object summary");
    ok &= Require(
        store.PendingPayloadByteEstimate() == (unrelated_bytes * static_cast<std::uint64_t>(unrelated_file_count)),
        "PendingPayloadCreateReplaceTarget: create-replace should keep unrelated cached payload bytes");
    ok &= Require(
        store.PendingPayloadSummaryPathScanCount() == summary_scans_before,
        "PendingPayloadCreateReplaceTarget: create-replace should not rescan unrelated pending payload paths");

    return ok;
}

bool TestPendingPayloadSummaryKeepsDirtyReplaceSourceConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_replace_source.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadReplaceSource: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadReplaceSource",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadReplaceSource: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadReplaceSource: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadReplaceSource: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadReplaceSource: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_source{};
    create_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_source.path = L"\\source.bin";
    ok &= ExpectMutationStatus(
        store,
        create_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceSource: create dirty source should apply");

    constexpr std::uint64_t source_bytes = 4096;
    apfsaccess::rw::MetadataStore::MutationRequest write_source{};
    write_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_source.path = L"\\source.bin";
    write_source.length = source_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceSource: write dirty source should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_target{};
    create_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_target.path = L"\\target.bin";
    ok &= ExpectMutationStatus(
        store,
        create_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceSource: create dirty target should apply");

    constexpr std::uint64_t target_bytes = 8192;
    apfsaccess::rw::MetadataStore::MutationRequest write_target{};
    write_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_target.path = L"\\target.bin";
    write_target.length = target_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceSource: write dirty target should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 2,
        "PendingPayloadReplaceSource: dirty source and target should both be tracked before replacement");
    ok &= Require(
        store.PendingPayloadByteEstimate() == (source_bytes + target_bytes),
        "PendingPayloadReplaceSource: both dirty files should contribute pending payload bytes");
    const auto rename_scans_before = store.PendingPayloadRenamePathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest rename_replace{};
    rename_replace.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_replace.path = L"\\source.bin";
    rename_replace.secondary_path = L"\\target.bin";
    rename_replace.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        rename_replace,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadReplaceSource: dirty source should replace dirty target");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadReplaceSource: replacement should keep only dirty source payload object");
    ok &= Require(
        store.PendingPayloadByteEstimate() == source_bytes,
        "PendingPayloadReplaceSource: replacement should estimate only dirty source payload bytes");
    ok &= Require(
        store.PendingPayloadRenamePathScanCount() == rename_scans_before,
        "PendingPayloadReplaceSource: file replace should not scan unrelated pending payload paths");

    const auto source_payload = BuildPatternPayload(source_bytes, 0x4C);
    staged_payloads[L"\\target.bin"] = source_payload;
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingPayloadReplaceSource: replacement commit should use remapped source payload");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\target.bin", 0, source_payload.size(), committed_payload),
        "PendingPayloadReplaceSource: committed replacement payload should be readable");
    ok &= Require(
        committed_payload == source_payload,
        "PendingPayloadReplaceSource: committed replacement payload should match dirty source bytes");

    return ok;
}

bool TestPendingPayloadSummaryKeepsCaseOnlyReplaceRenameConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_payload_case_only_replace.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPayloadCaseOnlyReplace: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPayloadCaseOnlyReplace",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPayloadCaseOnlyReplace: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPayloadCaseOnlyReplace: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPayloadCaseOnlyReplace: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPayloadCaseOnlyReplace: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\Case.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCaseOnlyReplace: create file should apply");

    constexpr std::uint64_t payload_bytes = 4096;
    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\Case.bin";
    write_file.length = payload_bytes;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCaseOnlyReplace: write file should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCaseOnlyReplace: mixed-case write should add one payload object summary");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes,
        "PendingPayloadCaseOnlyReplace: mixed-case write should add pending payload bytes");

    apfsaccess::rw::MetadataStore::MutationRequest grow_case_variant{};
    grow_case_variant.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    grow_case_variant.path = L"\\CASE.BIN";
    grow_case_variant.length = payload_bytes * 2;
    ok &= ExpectMutationStatus(
        store,
        grow_case_variant,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCaseOnlyReplace: mixed-case SetFileSize should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCaseOnlyReplace: mixed-case SetFileSize should keep one payload object summary");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes * 2,
        "PendingPayloadCaseOnlyReplace: mixed-case SetFileSize should update pending payload bytes");

    write_file.path = L"\\CASE.BIN";
    write_file.length = payload_bytes * 2;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCaseOnlyReplace: mixed-case grown write should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCaseOnlyReplace: mixed-case grown write should keep one payload object summary");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes * 2,
        "PendingPayloadCaseOnlyReplace: mixed-case grown write should keep pending payload bytes");
    const auto rename_scans_before = store.PendingPayloadRenamePathScanCount();

    apfsaccess::rw::MetadataStore::MutationRequest rename_case{};
    rename_case.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_case.path = L"\\Case.bin";
    rename_case.secondary_path = L"\\case.bin";
    rename_case.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        rename_case,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPayloadCaseOnlyReplace: case-only replace rename should apply");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "PendingPayloadCaseOnlyReplace: case-only replace rename should keep dirty payload object");
    ok &= Require(
        store.PendingPayloadByteEstimate() == payload_bytes * 2,
        "PendingPayloadCaseOnlyReplace: case-only replace rename should keep pending payload bytes");
    ok &= Require(
        store.PendingPayloadRenamePathScanCount() == rename_scans_before,
        "PendingPayloadCaseOnlyReplace: case-only file replace should not scan pending payload paths");

    const auto payload = BuildPatternPayload(payload_bytes * 2, 0x71);
    staged_payloads[L"\\case.bin"] = payload;
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingPayloadCaseOnlyReplace: case-only replacement commit should use remapped payload");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\case.bin", 0, payload.size(), committed_payload),
        "PendingPayloadCaseOnlyReplace: committed payload should be readable after case-only rename");
    ok &= Require(
        committed_payload == payload,
        "PendingPayloadCaseOnlyReplace: committed payload should match dirty source bytes");

    return ok;
}

bool TestFragmentedCommittedFileAllowsLaterUnrelatedMutationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "fragmented_later_mutation.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "FragmentedLaterMutation: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"FragmentedLaterMutation",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "FragmentedLaterMutation: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "FragmentedLaterMutation: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "FragmentedLaterMutation: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "FragmentedLaterMutation: PrepareNativeWritePath should succeed");

    constexpr std::uint64_t first_extent = 300ull * kBlockSize;
    constexpr std::uint64_t second_extent = 304ull * kBlockSize;
    ok &= Require(store.FreeExtent(first_extent, 2ull * kBlockSize), "FragmentedLaterMutation: first free extent should stage");
    ok &= Require(store.FreeExtent(second_extent, 2ull * kBlockSize), "FragmentedLaterMutation: second free extent should stage");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_large{};
    create_large.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_large.path = L"\\large-fragmented.bin";
    ok &= ExpectMutationStatus(
        store,
        create_large,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FragmentedLaterMutation: large create should apply");

    apfsaccess::rw::MetadataStore::MutationRequest grow_large{};
    grow_large.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    grow_large.path = L"\\large-fragmented.bin";
    grow_large.length = 4ull * kBlockSize;
    ok &= ExpectMutationStatus(
        store,
        grow_large,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FragmentedLaterMutation: large fragmented SetFileSize should apply");
    staged_payloads[L"\\large-fragmented.bin"] = BuildPatternPayload(static_cast<std::size_t>(grow_large.length), 0xA4);
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "FragmentedLaterMutation: large fragmented commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_small{};
    create_small.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_small.path = L"\\small-after-large.bin";
    ok &= ExpectMutationStatus(
        store,
        create_small,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FragmentedLaterMutation: later small create should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_small{};
    write_small.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_small.path = L"\\small-after-large.bin";
    write_small.length = kBlockSize;
    ok &= ExpectMutationStatus(
        store,
        write_small,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FragmentedLaterMutation: later small write should apply");
    staged_payloads[L"\\small-after-large.bin"] = BuildPatternPayload(static_cast<std::size_t>(write_small.length), 0x5D);

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "FragmentedLaterMutation: later unrelated commit should not fail committed fragmented allocation validation");

    std::vector<std::byte> large_payload;
    ok &= Require(
        store.ReadCommittedFileRange(
            L"\\large-fragmented.bin",
            0,
            staged_payloads[L"\\large-fragmented.bin"].size(),
            large_payload),
        "FragmentedLaterMutation: large fragmented file should stay readable");
    ok &= Require(
        large_payload == staged_payloads[L"\\large-fragmented.bin"],
        "FragmentedLaterMutation: large fragmented payload should survive later mutation");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\small-after-large.bin").has_value(),
        "FragmentedLaterMutation: later small file should persist");

    return ok;
}

bool TestPendingCloseDelayClassificationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_close_delay.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingCloseDelay: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingCloseDelay",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingCloseDelay: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingCloseDelay: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingCloseDelay: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingCloseDelay: PrepareNativeWritePath should succeed");
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\new-file.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: create file should apply");
    ok &= Require(
        !store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: create without payload should not delay close");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\new-file.bin";
    set_size.length = 8192;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: new file size should apply");
    ok &= Require(
        !store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: new file size without payload should not delay close");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\new-file.bin";
    write_file.offset = 0;
    write_file.length = 8192;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: new file write should apply");
    staged_payloads[L"\\new-file.bin"] = BuildPatternPayload(8192, 0x71);
    ok &= Require(
        store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: create-size-write batch should delay close");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: create-size-write batch should continue an existing deferred close batch");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: continue check should use the incremental summary for create-size-write");

    apfsaccess::rw::MetadataStore::MutationRequest duplicate_write{};
    duplicate_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    duplicate_write.path = L"\\new-file.bin";
    duplicate_write.offset = 4096;
    duplicate_write.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        duplicate_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: coalesced second file write should apply");
    ok &= Require(
        store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: coalesced second file write should remain delayable");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: coalesced second file write should continue deferred close");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: coalesced write should update the incremental summary");

    apfsaccess::rw::MetadataStore::MutationRequest set_basic{};
    set_basic.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    set_basic.path = L"\\new-file.bin";
    set_basic.timestamp_utc = kSomeTime + 1234;
    ok &= ExpectMutationStatus(
        store,
        set_basic,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: new file timestamp should apply");
    ok &= Require(
        store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: create-size-write-timestamp batch should delay close");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: create-size-write-timestamp batch should continue deferred close");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: close-delay checks should use the incremental summary for new-file ingest");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingCloseDelay: new file delayable batch commit should succeed");
    ok &= Require(
        !store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: clean store should not delay close");

    apfsaccess::rw::MetadataStore::MutationRequest existing_basic_info{};
    existing_basic_info.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    existing_basic_info.path = L"\\new-file.bin";
    existing_basic_info.timestamp_utc = kSomeTime + 2345;
    ok &= ExpectMutationStatus(
        store,
        existing_basic_info,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: existing file timestamp should apply");
    ok &= Require(
        store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: existing file timestamp-only metadata should delay close");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: existing timestamp-only metadata should continue deferred close");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: continue check should use the incremental summary for metadata-only updates");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingCloseDelay: existing timestamp commit should succeed");
    ok &= Require(
        !store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: clean store after timestamp commit should not delay close");

    apfsaccess::rw::MetadataStore::MutationRequest create_case_file{};
    create_case_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_case_file.path = L"\\CaseDelay.bin";
    ok &= ExpectMutationStatus(
        store,
        create_case_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: mixed-case create should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_case_size{};
    set_case_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_case_size.path = L"\\CASEDELAY.BIN";
    set_case_size.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        set_case_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: mixed-case size should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_case_file{};
    write_case_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_case_file.path = L"\\casedelay.bin";
    write_case_file.offset = 0;
    write_case_file.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        write_case_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: mixed-case write should apply");
    ok &= Require(
        store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: object-id summary should delay close for mixed-case create-size-write");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: object-id summary should continue deferred close for mixed-case create-size-write");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: mixed-case object-id summary should stay incremental");
    staged_payloads[L"\\CaseDelay.bin"] = BuildPatternPayload(4096, 0x74);
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingCloseDelay: mixed-case delayable batch commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest existing_resize{};
    existing_resize.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    existing_resize.path = L"\\new-file.bin";
    existing_resize.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        existing_resize,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: existing file resize should apply");
    ok &= Require(
        !store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: existing file resize should not delay close");
    ok &= Require(
        !store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: existing file resize should not continue deferred close");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: resize continue rejection should not rebuild the pending mutation summary");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingCloseDelay: existing resize commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\dir";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: directory create should apply");
    ok &= Require(
        store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: directory create should delay close");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: directory create should continue deferred close");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: directory close-delay checks should not rebuild the pending mutation summary");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingCloseDelay: delayed directory create commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest rename_file{};
    rename_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_file.path = L"\\new-file.bin";
    rename_file.secondary_path = L"\\new-file-renamed.bin";
    ok &= ExpectMutationStatus(
        store,
        rename_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingCloseDelay: rename should apply");
    ok &= Require(
        !store.PendingMutationsCanDelayClose(),
        "PendingCloseDelay: rename alone should not start a deferred close batch");
    ok &= Require(
        store.PendingMutationsCanContinueDeferredClose(),
        "PendingCloseDelay: rename should continue an existing deferred close batch");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "PendingCloseDelay: rename continue check should use the incremental summary");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingCloseDelay: rename commit should succeed");

    return ok;
}

bool TestSequentialWriteBurstCoalescesPendingMetadataConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "sequential_write_burst.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "SequentialWriteBurst: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"SequentialWriteBurst",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "SequentialWriteBurst: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "SequentialWriteBurst: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "SequentialWriteBurst: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "SequentialWriteBurst: PrepareNativeWritePath should succeed");

    const auto payload = BuildPatternPayload(128 * 4096, 0x7B);
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\large-copy.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SequentialWriteBurst: create large-copy file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\large-copy.bin";
    set_size.length = payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SequentialWriteBurst: initial final-size preallocation should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\large-copy.bin";
    write_file.length = 4096;
    for (std::size_t offset = 0; offset < payload.size(); offset += 4096)
    {
        write_file.offset = offset;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "SequentialWriteBurst: staged sequential write chunk should apply");
    }
    staged_payloads[L"\\large-copy.bin"] = payload;

    ok &= Require(
        store.PendingMutationCount() < 16,
        "SequentialWriteBurst: chunked writes should coalesce below the dirty transaction limit");
    ok &= Require(
        store.PendingObjectMapUpdateCount() == 1,
        "SequentialWriteBurst: chunked writes should keep one pending object-map update for the target file");
    ok &= Require(
        store.PendingAllocationCount() <= 2,
        "SequentialWriteBurst: chunked writes should not allocate a fresh full-file extent for every chunk");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == store.PendingAllocationCount(),
        "SequentialWriteBurst: pending allocation index should mirror staged extents");
    ok &= Require(
        store.PendingDeallocationCount() == 0,
        "SequentialWriteBurst: chunked writes inside preallocated size should not stage extent churn deallocations");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "SequentialWriteBurst: coalesced burst commit should succeed");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == 0,
        "SequentialWriteBurst: pending allocation index should clear after commit");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(
            L"\\large-copy.bin",
            0,
            payload.size(),
            committed_payload),
        "SequentialWriteBurst: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "SequentialWriteBurst: committed payload should match staged large copy");

    return ok;
}

bool TestStreamingLargeCopyWithoutPreallocationCoalescesPendingMetadataConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "streaming_large_copy.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "StreamingLargeCopy: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"StreamingLargeCopy",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "StreamingLargeCopy: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "StreamingLargeCopy: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "StreamingLargeCopy: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "StreamingLargeCopy: PrepareNativeWritePath should succeed");

    const auto payload = BuildPatternPayload(128 * 4096, 0x91);
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\streamed-installer.exe";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "StreamingLargeCopy: create streamed file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\streamed-installer.exe";
    write_file.length = 4096;
    for (std::size_t offset = 0; offset < payload.size(); offset += 4096)
    {
        write_file.offset = offset;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "StreamingLargeCopy: staged streaming write chunk should apply");
    }
    staged_payloads[L"\\streamed-installer.exe"] = payload;

    ok &= Require(
        store.PendingMutationCount() < 16,
        "StreamingLargeCopy: streamed writes should coalesce below the dirty transaction limit");
    ok &= Require(
        store.PendingObjectMapUpdateCount() == 1,
        "StreamingLargeCopy: streamed writes should keep one pending object-map update for the target file");
    ok &= Require(
        store.PendingAllocationCount() <= 2,
        "StreamingLargeCopy: streamed growth should not retain every intermediate file extent allocation");
    ok &= Require(
        store.PendingDeallocationCount() == 0,
        "StreamingLargeCopy: intermediate uncommitted growth extents should be released without staged deallocation churn");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "StreamingLargeCopy: coalesced streaming copy commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(
            L"\\streamed-installer.exe",
            0,
            payload.size(),
            committed_payload),
        "StreamingLargeCopy: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "StreamingLargeCopy: committed payload should match staged streaming copy");

    return ok;
}

bool TestLongStreamingWriteKeepsPendingBtreeIndexesStableConformance(
    const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "long_streaming_btree_index.apfs.img";
    if (!CreateSyntheticContainerWithSize(image_path, 32 * 1024 * 1024))
    {
        return Require(false, "LongStreamingBtreeIndex: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"LongStreamingBtreeIndex",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "LongStreamingBtreeIndex: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "LongStreamingBtreeIndex: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "LongStreamingBtreeIndex: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "LongStreamingBtreeIndex: PrepareNativeWritePath should succeed");

    constexpr std::size_t kChunkBytes = 4096;
    constexpr std::size_t kChunkCount = 2048;
    const auto payload = BuildPatternPayload(kChunkBytes * kChunkCount, 0xA7);
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\long-stream.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "LongStreamingBtreeIndex: create should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\long-stream.bin";
    write_file.length = kChunkBytes;
    for (std::size_t chunk = 0; chunk < kChunkCount; ++chunk)
    {
        write_file.offset = chunk * kChunkBytes;
        if (!ExpectMutationStatus(
                store,
                write_file,
                apfsaccess::rw::MetadataStore::MutationStatus::Applied,
                "LongStreamingBtreeIndex: streaming write should apply"))
        {
            return false;
        }
    }
    staged_payloads[L"\\long-stream.bin"] = payload;

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "LongStreamingBtreeIndex: commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\long-stream.bin", 0, payload.size(), committed_payload),
        "LongStreamingBtreeIndex: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "LongStreamingBtreeIndex: committed payload should match the stream");
    return ok;
}

bool TestSmallFilePendingWriteCoalescingAvoidsFirstWriteScansConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "small_file_pending_write_coalescing.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "SmallFilePendingWriteCoalescing: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"SmallFilePendingWriteCoalescing",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "SmallFilePendingWriteCoalescing: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "SmallFilePendingWriteCoalescing: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "SmallFilePendingWriteCoalescing: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "SmallFilePendingWriteCoalescing: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr int kFileCount = 128;
    for (int index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\small-" + std::to_wstring(index) + L".bin";
        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "SmallFilePendingWriteCoalescing: create small file should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = path;
        write_file.length = 1024;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "SmallFilePendingWriteCoalescing: first small-file write should apply");
        staged_payloads[path] = BuildPatternPayload(1024, static_cast<unsigned char>(index));
    }

    ok &= Require(
        store.PendingObjectMapUpdateScanCount() == 0,
        "SmallFilePendingWriteCoalescing: first writes to distinct files should not scan pending object-map updates");

    apfsaccess::rw::MetadataStore::MutationRequest second_write{};
    second_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    second_write.path = L"\\small-0.bin";
    second_write.length = 1024;
    ok &= ExpectMutationStatus(
        store,
        second_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SmallFilePendingWriteCoalescing: repeated write should apply");
    ok &= Require(
        store.PendingObjectMapUpdateScanCount() == 0,
        "SmallFilePendingWriteCoalescing: repeated object-map update should use the pending update index");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "SmallFilePendingWriteCoalescing: repeated write coalescing should update the close-delay summary incrementally");

    const auto pending_count_after_repeated_write = store.PendingMutationCount();
    apfsaccess::rw::MetadataStore::MutationRequest tail_write{};
    tail_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    tail_write.path = L"\\small-0.bin";
    tail_write.length = 1024;
    ok &= ExpectMutationStatus(
        store,
        tail_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "SmallFilePendingWriteCoalescing: tail repeated write should apply");
    ok &= Require(
        store.PendingMutationCount() == pending_count_after_repeated_write,
        "SmallFilePendingWriteCoalescing: tail repeated write should replace the pending write in place");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "SmallFilePendingWriteCoalescing: tail repeated write should keep the close-delay summary incremental");

    return ok;
}

bool TestInterleavedSetBasicInfoCoalescesPendingMutationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "interleaved_set_basic_info_coalesce.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "InterleavedSetBasicInfo: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"InterleavedSetBasicInfo",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "InterleavedSetBasicInfo: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "InterleavedSetBasicInfo: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "InterleavedSetBasicInfo: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "InterleavedSetBasicInfo: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    const std::wstring path = L"\\interleaved.bin";
    const auto payload = BuildPatternPayload(8192, 0x7D);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = path;
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedSetBasicInfo: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = path;
    set_size.length = payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedSetBasicInfo: set file size should apply");

    apfsaccess::rw::MetadataStore::MutationRequest first_write{};
    first_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    first_write.path = path;
    first_write.offset = 0;
    first_write.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        first_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedSetBasicInfo: first write should apply");

    apfsaccess::rw::MetadataStore::MutationRequest first_timestamp{};
    first_timestamp.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    first_timestamp.path = path;
    first_timestamp.timestamp_utc = kSomeTime + 111;
    ok &= ExpectMutationStatus(
        store,
        first_timestamp,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedSetBasicInfo: first timestamp should apply");

    apfsaccess::rw::MetadataStore::MutationRequest second_write{};
    second_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    second_write.path = path;
    second_write.offset = 4096;
    second_write.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        second_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedSetBasicInfo: second write should apply");

    const auto pending_count_before_final_timestamp = store.PendingMutationCount();
    const auto basic_info_path_fallbacks_before_final_timestamp =
        store.PendingBasicInfoCoalescePathFallbackCount();
    apfsaccess::rw::MetadataStore::MutationRequest final_timestamp{};
    final_timestamp.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    final_timestamp.path = path;
    final_timestamp.timestamp_utc = kSomeTime + 222;
    ok &= ExpectMutationStatus(
        store,
        final_timestamp,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "InterleavedSetBasicInfo: final timestamp should apply");

    staged_payloads[path] = payload;
    ok &= Require(
        store.PendingMutationCount() == pending_count_before_final_timestamp,
        "InterleavedSetBasicInfo: final timestamp should replace the older pending timestamp instead of growing the mutation log");
    ok &= Require(
        store.PendingCloseDelaySummaryRebuildCount() == 0,
        "InterleavedSetBasicInfo: timestamp coalescing should keep close-delay summary incremental");
    ok &= Require(
        store.PendingBasicInfoCoalescePathFallbackCount() == basic_info_path_fallbacks_before_final_timestamp,
        "InterleavedSetBasicInfo: final timestamp should reuse the staged canonical path key");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "InterleavedSetBasicInfo: coalesced batch commit should succeed");

    const auto committed = store.LookupCommittedInodeByPath(path);
    ok &= Require(
        committed.has_value() && committed->timestamp_utc == final_timestamp.timestamp_utc,
        "InterleavedSetBasicInfo: committed inode should keep the final timestamp");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(path, 0, payload.size(), committed_payload),
        "InterleavedSetBasicInfo: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "InterleavedSetBasicInfo: committed payload should match staged bytes");

    return ok;
}

bool TestCommitSkipsDuplicatePostAllocationGraphValidationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "commit_skips_duplicate_graph_validation.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "CommitGraphValidation: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"CommitGraphValidation",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "CommitGraphValidation: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "CommitGraphValidation: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "CommitGraphValidation: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "CommitGraphValidation: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\graph-validation-dir";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommitGraphValidation: directory create should apply");

    wchar_t previous_perf_value[256]{};
    const auto previous_perf_chars = GetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        previous_perf_value,
        static_cast<DWORD>(std::size(previous_perf_value)));
    const bool had_previous_perf =
        previous_perf_chars > 0 &&
        previous_perf_chars < static_cast<DWORD>(std::size(previous_perf_value));
    SetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", L"1");

    const auto before_count = ExtractPerfCounterCount(store.PerformanceJson(), "validateInodeGraph");
    ok &= Require(
        before_count.has_value(),
        "CommitGraphValidation: validateInodeGraph counter should exist before commit");
    const auto sanitizer_count_before_commit = store.WorkingFreeExtentSanitizeCount();

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommitGraphValidation: commit should succeed");

    const auto after_count = ExtractPerfCounterCount(store.PerformanceJson(), "validateInodeGraph");
    ok &= Require(
        after_count.has_value(),
        "CommitGraphValidation: validateInodeGraph counter should exist after commit");
    if (before_count.has_value() && after_count.has_value())
    {
        const auto delta = after_count.value() - before_count.value();
        ok &= Require(
            delta == 2,
            "CommitGraphValidation: commit should validate committed and working inode graphs once, not again after commit-extent allocation; delta=" +
                std::to_string(delta));
    }
    const auto sanitizer_delta = store.WorkingFreeExtentSanitizeCount() - sanitizer_count_before_commit;
    ok &= Require(
        sanitizer_delta == 0,
        "CommitGraphValidation: a freshly read free list needs no comparison with the used one; sanitizer delta=" +
            std::to_string(sanitizer_delta));

    SetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        had_previous_perf ? previous_perf_value : nullptr);

    return ok;
}

bool TestStreamingGrowthUsesReservedExtentSlackConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "streaming_growth_slack.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "StreamingGrowthSlack: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"StreamingGrowthSlack",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "StreamingGrowthSlack: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "StreamingGrowthSlack: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "StreamingGrowthSlack: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "StreamingGrowthSlack: PrepareNativeWritePath should succeed");

    const auto payload = BuildPatternPayload(96 * 4096, 0x39);
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\streaming-slack.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "StreamingGrowthSlack: create streamed file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\streaming-slack.bin";
    write_file.length = 4096;
    std::uint64_t first_physical_address = 0;
    const auto before_index_json = store.PerformanceJson();
    const auto before_index_rebuilds = ExtractNestedUnsignedValue(
        before_index_json,
        "pendingSpacemanAllocationIndex",
        "rebuilds");
    const auto before_local_resizes = ExtractNestedUnsignedValue(
        before_index_json,
        "pendingSpacemanAllocationIndex",
        "localResizes");
    ok &= Require(
        before_index_rebuilds.has_value() && before_local_resizes.has_value(),
        "StreamingGrowthSlack: pending allocation index counters should exist before streaming writes");
    for (std::size_t offset = 0; offset < payload.size(); offset += 4096)
    {
        write_file.offset = offset;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "StreamingGrowthSlack: staged streaming write chunk should apply");
        ok &= Require(
            store.PendingAllocationCount() <= 1,
            "StreamingGrowthSlack: growing streamed file should keep one reserved pending allocation");
        ok &= Require(
            store.PendingSpacemanAllocationIndexCount() == store.PendingAllocationCount(),
            "StreamingGrowthSlack: pending allocation index should mirror staged extents");
        ok &= Require(
            store.PendingDeallocationCount() == 0,
            "StreamingGrowthSlack: growing streamed file should not churn deallocations");
        const auto current_inode = store.DebugLookupWorkingInodeByPath(L"\\streaming-slack.bin");
        ok &= Require(current_inode.has_value(), "StreamingGrowthSlack: working inode should exist after each chunk");
        if (current_inode.has_value())
        {
            if (first_physical_address == 0)
            {
                first_physical_address = current_inode->data_physical_address;
            }
            ok &= Require(
                current_inode->data_physical_address == first_physical_address,
                "StreamingGrowthSlack: streamed growth should extend the first pending extent instead of moving it");
        }
    }
    const auto after_index_json = store.PerformanceJson();
    const auto after_index_rebuilds = ExtractNestedUnsignedValue(
        after_index_json,
        "pendingSpacemanAllocationIndex",
        "rebuilds");
    const auto after_local_resizes = ExtractNestedUnsignedValue(
        after_index_json,
        "pendingSpacemanAllocationIndex",
        "localResizes");
    ok &= Require(
        after_index_rebuilds.has_value() && after_local_resizes.has_value(),
        "StreamingGrowthSlack: pending allocation index counters should exist after streaming writes");
    if (before_index_rebuilds.has_value() && after_index_rebuilds.has_value())
    {
        ok &= Require(
            after_index_rebuilds.value() == before_index_rebuilds.value(),
            "StreamingGrowthSlack: pending extent growth should not rebuild the allocation index");
    }
    if (before_local_resizes.has_value() && after_local_resizes.has_value())
    {
        ok &= Require(
            after_local_resizes.value() > before_local_resizes.value(),
            "StreamingGrowthSlack: pending extent growth should use local allocation index resize updates");
    }
    staged_payloads[L"\\streaming-slack.bin"] = payload;

    const auto working_inode = store.DebugLookupWorkingInodeByPath(L"\\streaming-slack.bin");
    ok &= Require(working_inode.has_value(), "StreamingGrowthSlack: working inode should exist");
    if (working_inode.has_value())
    {
        ok &= Require(
            working_inode->logical_size == payload.size(),
            "StreamingGrowthSlack: working logical size should match written bytes");
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "StreamingGrowthSlack: coalesced streaming slack commit should succeed");

    auto committed_inode = store.LookupCommittedInodeByPath(L"\\streaming-slack.bin");
    ok &= Require(committed_inode.has_value(), "StreamingGrowthSlack: committed inode should exist");
    if (committed_inode.has_value())
    {
        ok &= Require(
            committed_inode->logical_size == payload.size(),
            "StreamingGrowthSlack: committed logical size should not expose reserved slack");
    }

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(
            L"\\streaming-slack.bin",
            0,
            payload.size(),
            committed_payload),
        "StreamingGrowthSlack: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "StreamingGrowthSlack: committed payload should match staged streaming copy");

    return ok;
}

bool TestPendingStreamingTailDeleteReleasesReservedSlackConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_streaming_tail_delete.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingStreamingTailDelete: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingStreamingTailDelete",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingStreamingTailDelete: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingStreamingTailDelete: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingStreamingTailDelete: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingStreamingTailDelete: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr std::uint64_t kPayloadBytes = 77777;
    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\delete-tail.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingStreamingTailDelete: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest first_write{};
    first_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    first_write.path = L"\\delete-tail.bin";
    first_write.offset = 0;
    first_write.length = 65536;
    ok &= ExpectMutationStatus(
        store,
        first_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingStreamingTailDelete: first streaming chunk should apply");

    apfsaccess::rw::MetadataStore::MutationRequest tail_write{};
    tail_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    tail_write.path = L"\\delete-tail.bin";
    tail_write.offset = 65536;
    tail_write.length = kPayloadBytes - 65536;
    ok &= ExpectMutationStatus(
        store,
        tail_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingStreamingTailDelete: tail streaming chunk should apply");
    staged_payloads[L"\\delete-tail.bin"] = BuildPatternPayload(static_cast<std::size_t>(kPayloadBytes), 0x33);

    ok &= Require(
        store.PendingAllocationCount() == 1,
        "PendingStreamingTailDelete: tail growth should keep one reserved pending allocation");

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\delete-tail.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingStreamingTailDelete: delete before commit should apply");
    staged_payloads.erase(L"\\delete-tail.bin");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingStreamingTailDelete: delete should commit without pending allocation/deallocation partial overlap");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\delete-tail.bin").has_value(),
        "PendingStreamingTailDelete: deleted file should not appear in committed view");

    return ok;
}

bool TestPendingPreallocationWriteBurstReusesExtentsConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_preallocation_reuse.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingPreallocationReuse: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingPreallocationReuse",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingPreallocationReuse: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingPreallocationReuse: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingPreallocationReuse: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingPreallocationReuse: PrepareNativeWritePath should succeed");

    const auto payload = BuildPatternPayload(64 * 4096, 0x4E);
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\burst.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPreallocationReuse: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\burst.bin";
    set_size.length = payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingPreallocationReuse: SetFileSize should preallocate the final extent");
    const auto pending_allocations_after_preallocate = store.PendingAllocationCount();
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == pending_allocations_after_preallocate,
        "PendingPreallocationReuse: pending allocation index should mirror preallocated extents");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\burst.bin";
    write_file.length = 4096;
    for (std::size_t offset = 0; offset < payload.size(); offset += 4096)
    {
        write_file.offset = offset;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "PendingPreallocationReuse: staged write chunk should reuse pending extents");
        ok &= Require(
            store.PendingAllocationCount() == pending_allocations_after_preallocate,
            "PendingPreallocationReuse: writes inside final size should not churn pending allocations");
        ok &= Require(
            store.PendingSpacemanAllocationIndexCount() == store.PendingAllocationCount(),
            "PendingPreallocationReuse: pending allocation index should mirror reused extents");
    }

    staged_payloads[L"\\burst.bin"] = payload;
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingPreallocationReuse: commit should succeed");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == 0,
        "PendingPreallocationReuse: pending allocation index should clear after commit");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\burst.bin", 0, payload.size(), committed_payload),
        "PendingPreallocationReuse: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "PendingPreallocationReuse: committed payload should match written burst");

    return ok;
}

bool TestPayloadRangeProviderAvoidsWholeFileProviderConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "payload_range_provider.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PayloadRangeProvider: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PayloadRangeProvider",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PayloadRangeProvider: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PayloadRangeProvider: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PayloadRangeProvider: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PayloadRangeProvider: PrepareNativeWritePath should succeed");

    const auto payload = BuildPatternPayload(96 * 1024, 0xB2);
    bool whole_file_provider_called = false;
    std::uint64_t range_bytes_requested = 0;
    store.SetFilePayloadProvider(
        [&whole_file_provider_called](const std::wstring&, std::uint64_t) -> std::optional<std::vector<std::byte>>
        {
            whole_file_provider_called = true;
            return std::nullopt;
        });
    store.SetFilePayloadRangeProvider(
        [&payload, &range_bytes_requested](
            const std::wstring& path,
            apfsaccess::rw::MetadataStore::PayloadIdentity,
            std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        {
            if (path != L"\\range.bin" ||
                offset > payload.size() ||
                destination.size() > (payload.size() - static_cast<std::size_t>(offset)))
            {
                return false;
            }

            std::copy_n(
                payload.data() + static_cast<std::ptrdiff_t>(offset),
                destination.size(),
                destination.data());
            range_bytes_requested += destination.size();
            return true;
        });

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\range.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PayloadRangeProvider: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\range.bin";
    set_size.length = payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PayloadRangeProvider: SetFileSize should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PayloadRangeProvider: commit should succeed through range provider");
    ok &= Require(
        !whole_file_provider_called,
        "PayloadRangeProvider: whole-file payload provider should not be called when range provider is available");
    ok &= Require(
        range_bytes_requested == payload.size(),
        "PayloadRangeProvider: range provider should read exactly the committed payload bytes");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\range.bin", 0, payload.size(), committed_payload),
        "PayloadRangeProvider: committed payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "PayloadRangeProvider: committed payload should match range-provided bytes");

    return ok;
}

bool TestAdjacentSplitExtentsUseOnePayloadRangeProviderReadConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "adjacent_split_extent_payload_read.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "AdjacentSplitExtentPayloadRead: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"AdjacentSplitExtentPayloadRead",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "AdjacentSplitExtentPayloadRead: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "AdjacentSplitExtentPayloadRead: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "AdjacentSplitExtentPayloadRead: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "AdjacentSplitExtentPayloadRead: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr std::uint64_t logical_size = 12ull * 1024ull;
    const auto original_payload = BuildPatternPayload(static_cast<std::size_t>(logical_size), 0x34);
    staged_payloads[L"\\split-adjacent.bin"] = original_payload;

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\split-adjacent.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "AdjacentSplitExtentPayloadRead: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = create_file.path;
    write_file.length = logical_size;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "AdjacentSplitExtentPayloadRead: initial write should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "AdjacentSplitExtentPayloadRead: initial commit should succeed");

    const auto inode = store.LookupCommittedInodeByPath(L"\\split-adjacent.bin");
    ok &= Require(
        inode.has_value(),
        "AdjacentSplitExtentPayloadRead: committed inode should exist");
    if (!inode.has_value())
    {
        return false;
    }

    ok &= Require(
        store.SetCommittedReadExtents(
            inode->object_id,
            {
                { 0, inode->data_physical_address, 4096 },
                { 4096, inode->data_physical_address + 4096, 4096 },
                { 8192, inode->data_physical_address + 8192, 4096 },
            }),
        "AdjacentSplitExtentPayloadRead: adjacent split read extents should be installed");

    const auto rewritten_payload = BuildPatternPayload(static_cast<std::size_t>(logical_size), 0x7D);
    bool whole_file_provider_called = false;
    std::vector<std::pair<std::uint64_t, std::size_t>> requested_ranges;
    store.SetFilePayloadProvider(
        [&whole_file_provider_called](const std::wstring&, std::uint64_t) -> std::optional<std::vector<std::byte>>
        {
            whole_file_provider_called = true;
            return std::nullopt;
        });
    store.SetFilePayloadRangeProvider(
        [&](const std::wstring& path,
            apfsaccess::rw::MetadataStore::PayloadIdentity identity,
            std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        {
            if (path != L"\\split-adjacent.bin" ||
                identity.object_id != inode->object_id ||
                offset > static_cast<std::uint64_t>(rewritten_payload.size()) ||
                destination.size() > (rewritten_payload.size() - static_cast<std::size_t>(offset)))
            {
                return false;
            }

            requested_ranges.push_back({ offset, destination.size() });
            std::copy(
                rewritten_payload.begin() + static_cast<std::ptrdiff_t>(offset),
                rewritten_payload.begin() + static_cast<std::ptrdiff_t>(offset + destination.size()),
                destination.begin());
            return true;
        });

    write_file.offset = 0;
    write_file.length = logical_size;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "AdjacentSplitExtentPayloadRead: rewrite should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "AdjacentSplitExtentPayloadRead: rewrite commit should succeed");
    ok &= Require(
        !whole_file_provider_called,
        "AdjacentSplitExtentPayloadRead: commit should not fall back to whole-file provider");
    ok &= Require(
        requested_ranges.size() == 1 &&
            requested_ranges[0].first == 0 &&
            requested_ranges[0].second == static_cast<std::size_t>(logical_size),
        "AdjacentSplitExtentPayloadRead: adjacent split extents should use one materialization read");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\split-adjacent.bin", 0, static_cast<std::size_t>(logical_size), committed_payload),
        "AdjacentSplitExtentPayloadRead: committed payload should be readable");
    ok &= Require(
        committed_payload == rewritten_payload,
        "AdjacentSplitExtentPayloadRead: committed payload should match rewritten bytes");

    return ok;
}

bool TestExistingFileRewriteMaterializesCommittedBytesConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "existing_rewrite_materializes_committed.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "ExistingRewriteMaterializes: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ExistingRewriteMaterializes",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ExistingRewriteMaterializes: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ExistingRewriteMaterializes: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ExistingRewriteMaterializes: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ExistingRewriteMaterializes: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    const auto initial_payload = BuildPatternPayload(64 * 1024, 0x34);
    staged_payloads[L"\\rewrite.bin"] = initial_payload;

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\rewrite.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ExistingRewriteMaterializes: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\rewrite.bin";
    set_size.length = initial_payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ExistingRewriteMaterializes: initial size should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_initial{};
    write_initial.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_initial.path = L"\\rewrite.bin";
    write_initial.offset = 0;
    write_initial.length = initial_payload.size();
    ok &= ExpectMutationStatus(
        store,
        write_initial,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ExistingRewriteMaterializes: initial write should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ExistingRewriteMaterializes: initial commit should succeed");

    auto final_payload = initial_payload;
    final_payload.resize(96 * 1024, std::byte{0});
    const auto rewritten_tail = BuildPatternPayload(16 * 1024, 0x91);
    const auto tail_offset = static_cast<std::uint64_t>(80 * 1024);
    std::copy(
        rewritten_tail.begin(),
        rewritten_tail.end(),
        final_payload.begin() + static_cast<std::ptrdiff_t>(tail_offset));
    staged_payloads[L"\\rewrite.bin"] = final_payload;

    apfsaccess::rw::MetadataStore::MutationRequest write_tail{};
    write_tail.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_tail.path = L"\\rewrite.bin";
    write_tail.offset = tail_offset;
    write_tail.length = rewritten_tail.size();
    ok &= ExpectMutationStatus(
        store,
        write_tail,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ExistingRewriteMaterializes: tail rewrite should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ExistingRewriteMaterializes: rewrite commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\rewrite.bin", 0, final_payload.size(), committed_payload),
        "ExistingRewriteMaterializes: committed rewrite should be readable");
    ok &= Require(
        committed_payload == final_payload,
        "ExistingRewriteMaterializes: committed rewrite should preserve old bytes and new tail");

    return ok;
}

bool TestCommittedInBodyOverwriteUsesWrittenRangeOnlyConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "committed_in_body_overwrite_written_range.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "CommittedInBodyOverwriteRange: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"CommittedInBodyOverwriteRange",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "CommittedInBodyOverwriteRange: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "CommittedInBodyOverwriteRange: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "CommittedInBodyOverwriteRange: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "CommittedInBodyOverwriteRange: PrepareNativeWritePath should succeed");

    constexpr std::uint64_t kBlockBytes = 4096;
    constexpr std::uint64_t kLogicalSize = 4 * kBlockBytes;
    constexpr std::uint64_t kRewriteOffset = kBlockBytes;
    constexpr std::uint64_t kRewriteBytes = kBlockBytes;
    constexpr auto kPath = L"\\committed-in-body.bin";

    const auto baseline_payload = BuildPatternPayload(static_cast<std::size_t>(kLogicalSize), 0x2C);
    auto final_payload = baseline_payload;
    const auto rewritten_payload = BuildPatternPayload(static_cast<std::size_t>(kRewriteBytes), 0xD7);
    std::copy(
        rewritten_payload.begin(),
        rewritten_payload.end(),
        final_payload.begin() + static_cast<std::ptrdiff_t>(kRewriteOffset));

    bool restrict_to_rewrite = false;
    std::vector<std::pair<std::uint64_t, std::size_t>> requested_ranges;
    store.SetFilePayloadRangeProvider(
        [&](const std::wstring& path,
            apfsaccess::rw::MetadataStore::PayloadIdentity,
            std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        {
            if (path != kPath ||
                offset > final_payload.size() ||
                destination.size() > (final_payload.size() - static_cast<std::size_t>(offset)))
            {
                return false;
            }

            const auto requested_end = offset + static_cast<std::uint64_t>(destination.size());
            if (restrict_to_rewrite &&
                (offset < kRewriteOffset ||
                 requested_end > (kRewriteOffset + kRewriteBytes)))
            {
                return false;
            }

            requested_ranges.emplace_back(offset, destination.size());
            std::copy_n(
                final_payload.data() + static_cast<std::ptrdiff_t>(offset),
                destination.size(),
                destination.data());
            return true;
        });

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = kPath;
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedInBodyOverwriteRange: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = kPath;
    set_size.length = kLogicalSize;
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedInBodyOverwriteRange: pre-sized file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest initial_write{};
    initial_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    initial_write.path = kPath;
    initial_write.offset = 0;
    initial_write.length = kLogicalSize;
    ok &= ExpectMutationStatus(
        store,
        initial_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedInBodyOverwriteRange: initial write should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedInBodyOverwriteRange: initial commit should succeed");

    requested_ranges.clear();
    restrict_to_rewrite = true;
    apfsaccess::rw::MetadataStore::MutationRequest rewrite{};
    rewrite.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    rewrite.path = kPath;
    rewrite.offset = kRewriteOffset;
    rewrite.length = kRewriteBytes;
    ok &= ExpectMutationStatus(
        store,
        rewrite,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedInBodyOverwriteRange: committed in-body overwrite should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedInBodyOverwriteRange: committed in-body overwrite should not materialize old ranges");
    ok &= Require(
        !requested_ranges.empty(),
        "CommittedInBodyOverwriteRange: overwrite commit should request the dirty range");
    for (const auto& [offset, bytes] : requested_ranges)
    {
        const auto end = offset + static_cast<std::uint64_t>(bytes);
        ok &= Require(
            offset >= kRewriteOffset && end <= (kRewriteOffset + kRewriteBytes),
            "CommittedInBodyOverwriteRange: overwrite commit requested an old committed range");
    }

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(kPath, 0, baseline_payload.size(), committed_payload),
        "CommittedInBodyOverwriteRange: final file should be readable");
    ok &= Require(
        committed_payload == final_payload,
        "CommittedInBodyOverwriteRange: final file should preserve untouched committed bytes");

    return ok;
}

enum class PartialOverwriteFollowup
{
    Delete,
    Truncate,
    Extend,
    UnalignedFallback,
};

bool RunPartialOverwriteFollowupOwnershipCase(
    const std::filesystem::path& run_root,
    PartialOverwriteFollowup followup,
    std::string_view case_name)
{
    const auto image_path = run_root / ("partial_overwrite_followup_" + std::string(case_name) + ".apfs.img");
    const auto label = "PartialOverwriteFollowup/" + std::string(case_name);
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, label + ": unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        std::wstring(case_name.begin(), case_name.end()),
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), label + ": LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), label + ": LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), label + ": LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), label + ": PrepareNativeWritePath should succeed");

    constexpr std::size_t kBlockBytes = 4096;
    constexpr std::size_t kLogicalBytes = 3 * kBlockBytes;
    constexpr auto kPath = L"\\followup.bin";
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);
    auto final_payload = BuildPatternPayload(kLogicalBytes, 0x42);
    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        kPath,
        final_payload.size(),
        0x42,
        label + "/baseline");

    const auto baseline_allocations = store.CommittedAllocationCount();
    const auto baseline_free_size = store.FreeSizeBytes();
    ok &= Require(
        baseline_allocations > 0 && baseline_free_size.has_value(),
        label + ": baseline allocator accounting should be available");

    const auto middle_replacement = BuildPatternPayload(kBlockBytes, 0xA7);
    std::copy(
        middle_replacement.begin(),
        middle_replacement.end(),
        final_payload.begin() + static_cast<std::ptrdiff_t>(kBlockBytes));
    staged_payloads[kPath] = final_payload;
    apfsaccess::rw::MetadataStore::MutationRequest partial_overwrite{};
    partial_overwrite.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    partial_overwrite.path = kPath;
    partial_overwrite.offset = kBlockBytes;
    partial_overwrite.length = kBlockBytes;
    ok &= ExpectMutationStatus(
        store,
        partial_overwrite,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        label + ": partial overwrite should apply");
    ok &= Require(
        store.PendingAllocationCount() == 1 && store.PendingDeallocationCount() == 1,
        label + ": partial overwrite should stage one replacement allocation and deallocation");

    switch (followup)
    {
    case PartialOverwriteFollowup::Delete:
    {
        apfsaccess::rw::MetadataStore::MutationRequest request{};
        request.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
        request.path = kPath;
        ok &= ExpectMutationStatus(
            store,
            request,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            label + ": delete after partial overwrite should apply");
        break;
    }
    case PartialOverwriteFollowup::Truncate:
    {
        apfsaccess::rw::MetadataStore::MutationRequest request{};
        request.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
        request.path = kPath;
        request.length = 0;
        staged_payloads[kPath].clear();
        ok &= ExpectMutationStatus(
            store,
            request,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            label + ": truncate after partial overwrite should apply");
        break;
    }
    case PartialOverwriteFollowup::Extend:
    {
        const auto appended = BuildPatternPayload(kBlockBytes, 0xD4);
        final_payload.insert(final_payload.end(), appended.begin(), appended.end());
        staged_payloads[kPath] = final_payload;
        apfsaccess::rw::MetadataStore::MutationRequest request{};
        request.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        request.path = kPath;
        request.offset = kLogicalBytes;
        request.length = kBlockBytes;
        ok &= ExpectMutationStatus(
            store,
            request,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            label + ": extension after partial overwrite should apply");
        break;
    }
    case PartialOverwriteFollowup::UnalignedFallback:
    {
        constexpr std::size_t kUnalignedOffset = 137;
        constexpr std::size_t kUnalignedBytes = 29;
        const auto replacement = BuildPatternPayload(kUnalignedBytes, 0xEE);
        std::copy(
            replacement.begin(),
            replacement.end(),
            final_payload.begin() + static_cast<std::ptrdiff_t>(kUnalignedOffset));
        staged_payloads[kPath] = final_payload;
        apfsaccess::rw::MetadataStore::MutationRequest request{};
        request.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        request.path = kPath;
        request.offset = kUnalignedOffset;
        request.length = kUnalignedBytes;
        ok &= ExpectMutationStatus(
            store,
            request,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            label + ": unaligned overwrite fallback should apply");
        break;
    }
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        label + ": follow-up commit should succeed");

    const auto committed_inode = store.LookupCommittedInodeByPath(kPath);
    if (followup == PartialOverwriteFollowup::Delete)
    {
        ok &= Require(!committed_inode.has_value(), label + ": deleted inode should be absent");
    }
    else if (followup == PartialOverwriteFollowup::Truncate)
    {
        ok &= Require(
            committed_inode.has_value() &&
                committed_inode->logical_size == 0 &&
                committed_inode->data_physical_address == 0,
            label + ": truncated inode should retain no storage");
    }
    else
    {
        std::vector<std::byte> committed_payload;
        ok &= Require(
            committed_inode.has_value() &&
                store.ReadCommittedFileRange(kPath, 0, final_payload.size(), committed_payload),
            label + ": final payload should be readable");
        ok &= Require(
            committed_payload == final_payload &&
                !committed_payload.empty() &&
                committed_payload.back() == final_payload.back(),
            label + ": final payload, including its last byte, should match");
    }

    ok &= Require(
        store.CommittedAllocationCount() == baseline_allocations,
        label + ": committed allocation count should be exact");
    return ok;
}

bool TestPartialOverwriteFollowupOwnershipConformance(const std::filesystem::path& run_root)
{
    bool ok = true;
    ok &= RunPartialOverwriteFollowupOwnershipCase(
        run_root,
        PartialOverwriteFollowup::Delete,
        "delete");
    ok &= RunPartialOverwriteFollowupOwnershipCase(
        run_root,
        PartialOverwriteFollowup::Truncate,
        "truncate");
    ok &= RunPartialOverwriteFollowupOwnershipCase(
        run_root,
        PartialOverwriteFollowup::Extend,
        "extend");
    ok &= RunPartialOverwriteFollowupOwnershipCase(
        run_root,
        PartialOverwriteFollowup::UnalignedFallback,
        "unaligned");
    return ok;
}

bool TestPartialOverwriteMidMultiRangeAllocationFailureRollsBackConformance(
    const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "partial_overwrite_mid_multi_range_failure.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PartialOverwriteMidFailure: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PartialOverwriteMidFailure",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PartialOverwriteMidFailure: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PartialOverwriteMidFailure: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PartialOverwriteMidFailure: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PartialOverwriteMidFailure: PrepareNativeWritePath should succeed");

    constexpr std::size_t kBlockBytes = 4096;
    constexpr std::size_t kLogicalBytes = 3 * kBlockBytes;
    constexpr auto kPath = L"\\mid-failure.bin";
    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);
    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        kPath,
        kLogicalBytes,
        0x35,
        "PartialOverwriteMidFailure/baseline");
    ok &= InstallFragmentedReadExtents(
        store,
        kPath,
        440ull * kBlockSize,
        "PartialOverwriteMidFailure");

    std::vector<std::uint64_t> consumed_blocks;
    while (store.AllocateExtent(64ull * kBlockSize).has_value())
    {
    }
    while (const auto allocation = store.AllocateExtent(kBlockSize))
    {
        consumed_blocks.push_back(allocation.value());
    }
    ok &= Require(
        consumed_blocks.size() >= 3,
        "PartialOverwriteMidFailure: setup should reserve at least three final allocator blocks");
    if (consumed_blocks.size() < 3)
    {
        return false;
    }
    const auto first_available = consumed_blocks.back();
    consumed_blocks.pop_back();
    ok &= Require(
        store.FreeExtent(first_available, kBlockSize),
        "PartialOverwriteMidFailure: setup should expose exactly one replacement block");

    const auto before_delta = store.CapturePendingState();
    const auto before_pending_mutations = store.PendingMutationCount();
    const auto before_pending_allocations = store.PendingAllocationCount();
    const auto before_pending_deallocations = store.PendingDeallocationCount();
    const auto before_free_count = store.DebugWorkingFreeExtentCount();
    const auto before_free_bytes = store.DebugWorkingFreeExtentTotalBytes();
    const auto before_inode = store.DebugLookupWorkingInodeByPath(kPath);

    staged_payloads[kPath] = BuildPatternPayload(kLogicalBytes, 0xDA);
    apfsaccess::rw::MetadataStore::MutationRequest overwrite{};
    overwrite.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    overwrite.path = kPath;
    overwrite.offset = 0;
    overwrite.length = kLogicalBytes;
    ok &= ExpectMutationStatus(
        store,
        overwrite,
        apfsaccess::rw::MetadataStore::MutationStatus::AllocationFailed,
        "PartialOverwriteMidFailure: second replacement range should fail after the first stages");

    const auto after_delta = store.CapturePendingState();
    const auto after_inode = store.DebugLookupWorkingInodeByPath(kPath);
    ok &= Require(
        store.PendingMutationCount() == before_pending_mutations &&
            store.PendingAllocationCount() == before_pending_allocations &&
            store.PendingDeallocationCount() == before_pending_deallocations &&
            store.DebugWorkingFreeExtentCount() == before_free_count &&
            store.DebugWorkingFreeExtentTotalBytes() == before_free_bytes &&
            after_delta == before_delta,
        "PartialOverwriteMidFailure: failed staging should restore allocator, B-tree, and checkpoint delta exactly");
    ok &= Require(
        before_inode.has_value() && after_inode.has_value() &&
            before_inode->logical_size == after_inode->logical_size &&
            before_inode->data_physical_address == after_inode->data_physical_address &&
            before_inode->xid == after_inode->xid,
        "PartialOverwriteMidFailure: failed staging should restore inode and extent anchor state");

    const auto second_available = consumed_blocks.back();
    consumed_blocks.pop_back();
    const auto third_available = consumed_blocks.back();
    ok &= Require(
        store.FreeExtent(second_available, kBlockSize) &&
            store.FreeExtent(third_available, kBlockSize),
        "PartialOverwriteMidFailure: retry setup should expose the remaining replacement blocks");
    ok &= ExpectMutationStatus(
        store,
        overwrite,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PartialOverwriteMidFailure: retry should use the fully restored fragmented source state");
    ok &= Require(
        store.PendingAllocationCount() == 3 && store.PendingDeallocationCount() == 3,
        "PartialOverwriteMidFailure: successful retry should stage all three replacement ranges exactly once");
    return ok;
}

bool TestCommittedSpoolStyleWriteThenRenameConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "committed_spool_style_rename.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "CommittedSpoolStyleRename: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"CommittedSpoolStyleRename",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "CommittedSpoolStyleRename: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "CommittedSpoolStyleRename: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "CommittedSpoolStyleRename: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "CommittedSpoolStyleRename: PrepareNativeWritePath should succeed");

    const auto payload = BuildPatternPayload(512 * 1024, 0x5D);
    store.SetFilePayloadRangeProvider(
        [&payload](
            const std::wstring& path,
            apfsaccess::rw::MetadataStore::PayloadIdentity,
            std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        {
            if (path != L"\\beta\\direct-write.bin" &&
                path != L"\\beta\\renamed direct write.bin" &&
                path != L"\\gamma nested\\moved direct write.bin")
            {
                return false;
            }
            if (offset > payload.size() ||
                destination.size() > (payload.size() - static_cast<std::size_t>(offset)))
            {
                return false;
            }

            std::copy(
                payload.begin() + static_cast<std::ptrdiff_t>(offset),
                payload.begin() + static_cast<std::ptrdiff_t>(offset + destination.size()),
                destination.begin());
            return true;
        });

    apfsaccess::rw::MetadataStore::MutationRequest create_beta{};
    create_beta.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_beta.path = L"\\beta";
    ok &= ExpectMutationStatus(
        store,
        create_beta,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedSpoolStyleRename: create beta should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_gamma{};
    create_gamma.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_gamma.path = L"\\gamma nested";
    ok &= ExpectMutationStatus(
        store,
        create_gamma,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedSpoolStyleRename: create gamma should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\beta\\direct-write.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedSpoolStyleRename: create direct file should apply");

    for (std::uint64_t offset = 0; offset < payload.size(); offset += 65536)
    {
        apfsaccess::rw::MetadataStore::MutationRequest write{};
        write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write.path = L"\\beta\\direct-write.bin";
        write.offset = offset;
        write.length = std::min<std::uint64_t>(65536, payload.size() - offset);
        ok &= ExpectMutationStatus(
            store,
            write,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "CommittedSpoolStyleRename: chunk write should apply");
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedSpoolStyleRename: write commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest rename{};
    rename.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename.path = L"\\beta\\direct-write.bin";
    rename.secondary_path = L"\\beta\\renamed direct write.bin";
    ok &= ExpectMutationStatus(
        store,
        rename,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedSpoolStyleRename: first rename should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedSpoolStyleRename: first rename commit should succeed");

    rename.path = L"\\beta\\renamed direct write.bin";
    rename.secondary_path = L"\\gamma nested\\moved direct write.bin";
    ok &= ExpectMutationStatus(
        store,
        rename,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedSpoolStyleRename: move rename should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedSpoolStyleRename: move rename commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(
            L"\\gamma nested\\moved direct write.bin",
            0,
            payload.size(),
            committed_payload),
        "CommittedSpoolStyleRename: moved payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "CommittedSpoolStyleRename: moved payload should match original bytes");

    return ok;
}

bool TestPreparedPayloadWriteThroughSkipsCommittedRangesConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "prepared_payload_write_through.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PreparedPayloadWriteThrough: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PreparedPayloadWriteThrough",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PreparedPayloadWriteThrough: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PreparedPayloadWriteThrough: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PreparedPayloadWriteThrough: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PreparedPayloadWriteThrough: PrepareNativeWritePath should succeed");

    bool whole_file_provider_called = false;
    std::unordered_map<std::wstring, std::vector<std::byte>> range_payloads;
    std::unordered_map<std::wstring, std::uint64_t> range_bytes_requested;
    store.SetFilePayloadProvider(
        [&whole_file_provider_called](const std::wstring&, std::uint64_t) -> std::optional<std::vector<std::byte>>
        {
            whole_file_provider_called = true;
            return std::nullopt;
        });
    store.SetFilePayloadRangeProvider(
        [&range_payloads, &range_bytes_requested](
            const std::wstring& path,
            apfsaccess::rw::MetadataStore::PayloadIdentity,
            std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        {
            auto payload_it = range_payloads.find(path);
            if (payload_it == range_payloads.end() ||
                offset > payload_it->second.size() ||
                destination.size() > (payload_it->second.size() - static_cast<std::size_t>(offset)))
            {
                return false;
            }

            std::copy_n(
                payload_it->second.data() + static_cast<std::ptrdiff_t>(offset),
                destination.size(),
                destination.data());
            range_bytes_requested[path] += destination.size();
            return true;
        });

    const auto payload = BuildPatternPayload(64 * 1024, 0xC3);
    const auto prepared_bytes = payload.size() / 2;
    range_payloads[L"\\prepared.bin"] = payload;

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\prepared.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PreparedPayloadWriteThrough: create prepared file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_size{};
    set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    set_size.path = L"\\prepared.bin";
    set_size.length = payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PreparedPayloadWriteThrough: SetFileSize should allocate prepared file extents");
    ok &= Require(
        store.WritePreparedFileRange(
            L"\\prepared.bin",
            0,
            std::span<const std::byte>(payload.data(), prepared_bytes)),
        "PreparedPayloadWriteThrough: prepared first half should write through");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PreparedPayloadWriteThrough: prepared-range commit should succeed");
    ok &= Require(
        !whole_file_provider_called,
        "PreparedPayloadWriteThrough: commit should use range provider, not whole-file provider");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\prepared.bin", 0, payload.size(), committed_payload),
        "PreparedPayloadWriteThrough: committed prepared payload should be readable");
    ok &= Require(
        committed_payload == payload,
        "PreparedPayloadWriteThrough: committed prepared payload should match");

    const auto small_payload = BuildPatternPayload(8 * 1024, 0x29);
    const auto grown_payload = BuildPatternPayload(16 * 1024, 0xD4);
    range_payloads[L"\\reallocated.bin"] = grown_payload;
    range_bytes_requested[L"\\reallocated.bin"] = 0;

    apfsaccess::rw::MetadataStore::MutationRequest create_reallocated = create_file;
    create_reallocated.path = L"\\reallocated.bin";
    ok &= ExpectMutationStatus(
        store,
        create_reallocated,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PreparedPayloadWriteThrough: create reallocated file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest set_small = set_size;
    set_small.path = L"\\reallocated.bin";
    set_small.length = small_payload.size();
    ok &= ExpectMutationStatus(
        store,
        set_small,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PreparedPayloadWriteThrough: initial small allocation should apply");
    ok &= Require(
        store.WritePreparedFileRange(
            L"\\reallocated.bin",
            0,
            std::span<const std::byte>(small_payload.data(), small_payload.size())),
        "PreparedPayloadWriteThrough: stale small range should write through before reallocation");

    apfsaccess::rw::MetadataStore::MutationRequest grow_file = set_size;
    grow_file.path = L"\\reallocated.bin";
    grow_file.length = grown_payload.size();
    ok &= ExpectMutationStatus(
        store,
        grow_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PreparedPayloadWriteThrough: growth should reallocate and clear prepared ranges");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PreparedPayloadWriteThrough: reallocated commit should succeed");
    ok &= Require(
        range_bytes_requested[L"\\reallocated.bin"] == grown_payload.size(),
        "PreparedPayloadWriteThrough: reallocation should clear stale prepared ranges");

    std::vector<std::byte> reallocated_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\reallocated.bin", 0, grown_payload.size(), reallocated_payload),
        "PreparedPayloadWriteThrough: reallocated payload should be readable");
    ok &= Require(
        reallocated_payload == grown_payload,
        "PreparedPayloadWriteThrough: reallocated payload should match grown payload");

    const auto prepared_inode = store.LookupCommittedInodeByPath(L"\\prepared.bin");
    ok &= Require(
        prepared_inode.has_value() && prepared_inode->data_physical_address != 0,
        "PreparedPayloadWriteThrough: committed file should expose a physical extent");
    if (prepared_inode.has_value() && prepared_inode->data_physical_address != 0)
    {
        constexpr std::size_t kFragmentBytes = 16 * 1024;
        std::vector<apfsaccess::rw::MetadataStore::FileExtent> fragmented_extents;
        for (std::size_t logical_offset = 0; logical_offset < payload.size(); logical_offset += kFragmentBytes)
        {
            fragmented_extents.push_back({
                static_cast<std::uint64_t>(logical_offset),
                prepared_inode->data_physical_address + static_cast<std::uint64_t>(logical_offset),
                std::min(kFragmentBytes, payload.size() - logical_offset),
            });
        }
        ok &= Require(
            store.SetCommittedReadExtents(prepared_inode->object_id, std::move(fragmented_extents)),
            "PreparedPayloadWriteThrough: fragmented extent projection should install");

        const auto replacement = BuildPatternPayload(prepared_bytes, 0x6A);
        const auto before_fragmented_write = store.PerformanceJson();
        const auto before_fragmented_batch_writes =
            ExtractNestedPerfCounterCount(before_fragmented_write, "blockDevice", "batchWrite");
        ok &= Require(
            store.WritePreparedFileRange(
                L"\\prepared.bin",
                0,
                std::span<const std::byte>(replacement.data(), replacement.size())),
            "PreparedPayloadWriteThrough: fragmented prepared write should succeed");
        const auto after_fragmented_write = store.PerformanceJson();
        const auto after_fragmented_batch_writes =
            ExtractNestedPerfCounterCount(after_fragmented_write, "blockDevice", "batchWrite");
        ok &= Require(
            before_fragmented_batch_writes.has_value() && after_fragmented_batch_writes.has_value() &&
                after_fragmented_batch_writes.value() >= before_fragmented_batch_writes.value() + 1,
            "PreparedPayloadWriteThrough: fragmented extents should use one raw write batch");

        std::vector<std::byte> fragmented_readback;
        ok &= Require(
            store.ReadCommittedFileRange(L"\\prepared.bin", 0, payload.size(), fragmented_readback),
            "PreparedPayloadWriteThrough: fragmented prepared write should remain readable");
        auto expected_fragmented_payload = payload;
        std::copy(replacement.begin(), replacement.end(), expected_fragmented_payload.begin());
        ok &= Require(
            fragmented_readback == expected_fragmented_payload,
            "PreparedPayloadWriteThrough: fragmented prepared write should preserve all bytes");
    }

    return ok;
}

bool TestBtreeCanonicalizationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "btree_canonical.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestBtreeCanonicalizationConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"BtreeCanonical",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "BtreeCanonical: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "BtreeCanonical: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "BtreeCanonical: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "BtreeCanonical: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\canonical.txt";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "BtreeCanonical: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\canonical.txt";
    write_file.length = 640;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "BtreeCanonical: write file should apply");
    staged_payloads[L"\\canonical.txt"] = BuildPatternPayload(640, 0x5C);

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "BtreeCanonical: initial commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest set_basic_info{};
    set_basic_info.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    set_basic_info.path = L"\\canonical.txt";
    for (std::uint64_t timestamp : { kSomeTime + 101, kSomeTime + 202, kSomeTime + 303 })
    {
        set_basic_info.timestamp_utc = timestamp;
        ok &= ExpectMutationStatus(
            store,
            set_basic_info,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "BtreeCanonical: set basic info should apply");
    }
    ok &= Require(
        store.PendingMutationCount() == 1,
        "BtreeCanonical: repeated set basic info should keep one pending mutation");
    ok &= Require(
        store.PendingObjectMapUpdateCount() == 0,
        "BtreeCanonical: repeated set basic info should not stage object-map updates");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "BtreeCanonical: set basic info commit should succeed");
    auto canonical_after_set_basic = store.LookupCommittedInodeByPath(L"\\canonical.txt");
    ok &= Require(
        canonical_after_set_basic.has_value() && canonical_after_set_basic->timestamp_utc == kSomeTime + 303,
        "BtreeCanonical: repeated set basic info should persist the latest timestamp");

    apfsaccess::rw::MetadataStore::MutationRequest rename_file{};
    rename_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_file.path = L"\\canonical.txt";
    rename_file.secondary_path = L"\\renamed-canonical.txt";
    ok &= ExpectMutationStatus(
        store,
        rename_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "BtreeCanonical: rename should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "BtreeCanonical: rename commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\renamed-canonical.txt";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "BtreeCanonical: delete should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "BtreeCanonical: delete commit should succeed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\canonical.txt").has_value() &&
            !store.LookupCommittedInodeByPath(L"\\renamed-canonical.txt").has_value(),
        "BtreeCanonical: deleted file path should not remain in committed inode projection");

    return ok;
}

bool TestCommitStageHookKeepsFreeListFullCompareConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "hook_free_list_compare.apfs.img";
    if (!CreateSyntheticContainerWithSize(image_path, 64 * 1024 * 1024))
    {
        return Require(false, "HookFreeListCompare: unable to create synthetic container");
    }

    wchar_t previous_perf_value[256]{};
    const auto previous_perf_chars = GetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        previous_perf_value,
        static_cast<DWORD>(std::size(previous_perf_value)));
    const bool had_previous_perf =
        previous_perf_chars > 0 &&
        previous_perf_chars < static_cast<DWORD>(std::size(previous_perf_value));
    SetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", L"1");

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"HookFreeListCompare",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "HookFreeListCompare: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "HookFreeListCompare: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "HookFreeListCompare: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "HookFreeListCompare: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr std::size_t kFileCount = 4;
    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        ok &= CreateAndCommitFile(
            store,
            staged_payloads,
            L"\\hook-delete-" + std::to_wstring(index) + L".bin",
            4096,
            static_cast<unsigned char>(0x61 + index),
            "HookFreeListCompare");
    }

    const auto before_json = store.PerformanceJson();
    const auto before_full_verifies =
        ExtractNestedUnsignedValue(before_json, "committedSpacemanApply", "freeFullVerifies");
    const auto before_verify_skips =
        ExtractNestedUnsignedValue(before_json, "committedSpacemanApply", "freeFullVerifySkips");
    const auto before_checkpoint_buffer_growths =
        ExtractNestedUnsignedValue(before_json, "checkpointSerializationBuffers", "growths");
    const auto before_checkpoint_buffer_reuses =
        ExtractNestedUnsignedValue(before_json, "checkpointSerializationBuffers", "reuses");
    const auto before_checkpoint_batches =
        ExtractNestedUnsignedValue(before_json, "checkpointFamilyBatch", "count");
    ok &= Require(
        before_full_verifies.has_value() &&
            before_verify_skips.has_value() &&
            before_checkpoint_buffer_growths.has_value() &&
            before_checkpoint_buffer_reuses.has_value() &&
            before_checkpoint_batches.has_value(),
        "HookFreeListCompare: verification and checkpoint-buffer counters should exist before delete");

    store.SetCommitStageHook([](std::string_view)
    {
        return true;
    });

    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\hook-delete-" + std::to_wstring(index) + L".bin";
        apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
        delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
        delete_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            delete_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "HookFreeListCompare: delete should apply");
        staged_payloads.erase(path);
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "HookFreeListCompare: hooked delete batch commit should succeed");

    const auto after_json = store.PerformanceJson();
    const auto after_full_verifies =
        ExtractNestedUnsignedValue(after_json, "committedSpacemanApply", "freeFullVerifies");
    const auto after_verify_skips =
        ExtractNestedUnsignedValue(after_json, "committedSpacemanApply", "freeFullVerifySkips");
    const auto after_checkpoint_buffer_growths =
        ExtractNestedUnsignedValue(after_json, "checkpointSerializationBuffers", "growths");
    const auto after_checkpoint_buffer_reuses =
        ExtractNestedUnsignedValue(after_json, "checkpointSerializationBuffers", "reuses");
    const auto after_checkpoint_batches =
        ExtractNestedUnsignedValue(after_json, "checkpointFamilyBatch", "count");
    ok &= Require(
        after_full_verifies.has_value() &&
            after_verify_skips.has_value() &&
            after_checkpoint_buffer_growths.has_value() &&
            after_checkpoint_buffer_reuses.has_value() &&
            after_checkpoint_batches.has_value(),
        "HookFreeListCompare: verification and checkpoint-buffer counters should exist after delete");
    if (before_full_verifies.has_value() && after_full_verifies.has_value())
    {
        ok &= Require(
            after_full_verifies.value() == before_full_verifies.value() + 1,
            "HookFreeListCompare: commit-stage hook should keep full free-list compare");
    }
    if (before_verify_skips.has_value() && after_verify_skips.has_value())
    {
        ok &= Require(
            after_verify_skips.value() == before_verify_skips.value(),
            "HookFreeListCompare: commit-stage hook should not skip full free-list compare");
    }
    if (before_checkpoint_batches.has_value() && after_checkpoint_batches.has_value())
    {
        ok &= Require(
            after_checkpoint_batches.value() == before_checkpoint_batches.value(),
            "HookFreeListCompare: strict commit-stage hook should keep checkpoint-family batching disabled");
    }
    if (before_checkpoint_buffer_growths.has_value() &&
        after_checkpoint_buffer_growths.has_value() &&
        before_checkpoint_buffer_reuses.has_value() &&
        after_checkpoint_buffer_reuses.has_value())
    {
        ok &= Require(
            after_checkpoint_buffer_growths.value() == before_checkpoint_buffer_growths.value() &&
                after_checkpoint_buffer_reuses.value() == before_checkpoint_buffer_reuses.value(),
            "HookFreeListCompare: strict round-trip commits should keep local checkpoint serialization buffers");
    }

    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\hook-delete-2.bin").has_value(),
        "HookFreeListCompare: hooked delete batch should remove committed file");

    SetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        had_previous_perf ? previous_perf_value : nullptr);

    return ok;
}

bool TestExtentShapeTelemetryConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "extent_shape_telemetry.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "ExtentShapeTelemetry: unable to create synthetic container");
    }

    wchar_t previous_perf_value[256]{};
    const auto previous_perf_chars = GetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        previous_perf_value,
        static_cast<DWORD>(std::size(previous_perf_value)));
    const bool had_previous_perf =
        previous_perf_chars > 0 &&
        previous_perf_chars < static_cast<DWORD>(std::size(previous_perf_value));
    SetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", L"1");

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ExtentShapeTelemetry",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ExtentShapeTelemetry: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ExtentShapeTelemetry: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ExtentShapeTelemetry: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ExtentShapeTelemetry: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        L"\\single-extent.bin",
        4096,
        0x42,
        "ExtentShapeTelemetry");
    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        L"\\fragmented-extent.bin",
        8192,
        0x58,
        "ExtentShapeTelemetry");

    const auto fragmented_inode = store.LookupCommittedInodeByPath(L"\\fragmented-extent.bin");
    ok &= Require(
        fragmented_inode.has_value(),
        "ExtentShapeTelemetry: fragmented inode should exist");
    if (fragmented_inode.has_value())
    {
        ok &= Require(
            store.SetCommittedReadExtents(
                fragmented_inode->object_id,
                {
                    { 0, 700ull * kBlockSize, 4096 },
                    { 4096, 704ull * kBlockSize, 4096 },
                }),
            "ExtentShapeTelemetry: committed read extents should accept fragmented projection");
    }

    const auto perf = store.PerformanceJson();
    const auto allocation_count = ExtractPerfCounterCount(perf, "allocationLookup");
    const auto free_list_count = ExtractPerfCounterCount(perf, "freeListLookup");
    ok &= Require(
        allocation_count.has_value() && allocation_count.value() >= 2,
        "ExtentShapeTelemetry: allocation lookup counter should track file allocations");
    ok &= Require(
        free_list_count.has_value() && free_list_count.value() >= 2,
        "ExtentShapeTelemetry: free-list lookup counter should track allocator searches");

    const auto file_count = ExtractNestedUnsignedValue(perf, "committedExtentShape", "files");
    const auto extent_count = ExtractNestedUnsignedValue(perf, "committedExtentShape", "extents");
    const auto average_x1000 = ExtractNestedUnsignedValue(perf, "committedExtentShape", "averageExtentsPerFileTimes1000");
    const auto fragmentation_score = ExtractNestedUnsignedValue(perf, "committedExtentShape", "fragmentationScore");
    const auto max_extents = ExtractNestedUnsignedValue(perf, "committedExtentShape", "maxExtentsPerFile");
    ok &= Require(
        file_count.has_value() &&
            extent_count.has_value() &&
            average_x1000.has_value() &&
            fragmentation_score.has_value() &&
            max_extents.has_value(),
        "ExtentShapeTelemetry: committed extent shape counters should exist");
    if (file_count.has_value() &&
        extent_count.has_value() &&
        average_x1000.has_value() &&
        fragmentation_score.has_value() &&
        max_extents.has_value())
    {
        ok &= Require(file_count.value() == 2, "ExtentShapeTelemetry: file count should include tracked data files");
        ok &= Require(extent_count.value() == 3, "ExtentShapeTelemetry: extent count should include fragmented file extents");
        ok &= Require(
            average_x1000.value() == 1500,
            "ExtentShapeTelemetry: average extents per file should be scaled by 1000");
        ok &= Require(
            fragmentation_score.value() == 1,
            "ExtentShapeTelemetry: fragmentation score should count extra extents beyond one per file");
        ok &= Require(
            max_extents.value() == 2,
            "ExtentShapeTelemetry: max extents per file should expose worst fragmented file");
    }

    SetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        had_previous_perf ? previous_perf_value : nullptr);

    return ok;
}

bool TestCommitRestoreDedupeAvoidsLinearScansConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "commit_restore_dedupe.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "CommitRestoreDedupe: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"CommitRestoreDedupe",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "CommitRestoreDedupe: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "CommitRestoreDedupe: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "CommitRestoreDedupe: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "CommitRestoreDedupe: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr std::size_t kFileCount = 96;
    constexpr std::size_t kPayloadBytes = 1536;
    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\small-" + std::to_wstring(index) + L".bin";

        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "CommitRestoreDedupe: create file should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = path;
        write_file.length = kPayloadBytes;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "CommitRestoreDedupe: write file should apply");
        staged_payloads[path] = BuildPatternPayload(kPayloadBytes, static_cast<unsigned char>(0x31 + index));
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommitRestoreDedupe: many-small-file commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\small-37.bin", 0, kPayloadBytes, committed_payload),
        "CommitRestoreDedupe: sampled committed payload should be readable");
    ok &= Require(
        committed_payload == staged_payloads[L"\\small-37.bin"],
        "CommitRestoreDedupe: sampled committed payload should be intact");

    return ok;
}

bool TestMutationRestoreDedupeUsesHashForLargeSubtreeRenameConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "mutation_restore_dedupe_subtree_rename.apfs.img";
    if (!CreateSyntheticContainerWithSize(image_path, 64 * 1024 * 1024))
    {
        return Require(false, "MutationRestoreDedupe: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"MutationRestoreDedupe",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "MutationRestoreDedupe: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "MutationRestoreDedupe: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "MutationRestoreDedupe: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "MutationRestoreDedupe: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
    create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_directory.path = L"\\parent";
    ok &= ExpectMutationStatus(
        store,
        create_directory,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "MutationRestoreDedupe: create parent should apply");

    constexpr std::size_t kChildCount = 40;
    constexpr std::size_t kPayloadBytes = 1024;
    for (std::size_t index = 0; index < kChildCount; ++index)
    {
        const auto path = L"\\parent\\child-" + std::to_wstring(index) + L".bin";
        apfsaccess::rw::MetadataStore::MutationRequest create_child{};
        create_child.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_child.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_child,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "MutationRestoreDedupe: create child should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_child{};
        write_child.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_child.path = path;
        write_child.length = kPayloadBytes;
        ok &= ExpectMutationStatus(
            store,
            write_child,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "MutationRestoreDedupe: write child should apply");
        staged_payloads[path] = BuildPatternPayload(kPayloadBytes, static_cast<unsigned char>(0x40 + index));
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "MutationRestoreDedupe: baseline commit should succeed");

    const auto before_json = store.PerformanceJson();
    const auto before_hash_fast_paths = ExtractNestedUnsignedValue(
        before_json,
        "mutationRestoreDedupe",
        "hashFastPaths");
    ok &= Require(
        before_hash_fast_paths.has_value(),
        "MutationRestoreDedupe: hash fast-path counter should exist");

    apfsaccess::rw::MetadataStore::MutationRequest rename_parent{};
    rename_parent.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_parent.path = L"\\parent";
    rename_parent.secondary_path = L"\\renamed-parent";
    ok &= ExpectMutationStatus(
        store,
        rename_parent,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "MutationRestoreDedupe: large subtree rename should apply");

    const auto after_rename_json = store.PerformanceJson();
    const auto after_hash_fast_paths = ExtractNestedUnsignedValue(
        after_rename_json,
        "mutationRestoreDedupe",
        "hashFastPaths");
    ok &= Require(
        after_hash_fast_paths.has_value(),
        "MutationRestoreDedupe: hash fast-path counter should exist after rename");
    if (before_hash_fast_paths.has_value() && after_hash_fast_paths.has_value())
    {
        ok &= Require(
            after_hash_fast_paths.value() > before_hash_fast_paths.value(),
            "MutationRestoreDedupe: large subtree rename should use hash-backed restore dedupe");
    }

    for (std::size_t index = 0; index < kChildCount; ++index)
    {
        const auto old_path = L"\\parent\\child-" + std::to_wstring(index) + L".bin";
        const auto new_path = L"\\renamed-parent\\child-" + std::to_wstring(index) + L".bin";
        staged_payloads[new_path] = staged_payloads[old_path];
        staged_payloads.erase(old_path);
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "MutationRestoreDedupe: rename commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\renamed-parent\\child-37.bin", 0, kPayloadBytes, committed_payload),
        "MutationRestoreDedupe: sampled renamed child payload should be readable");
    ok &= Require(
        committed_payload == staged_payloads[L"\\renamed-parent\\child-37.bin"],
        "MutationRestoreDedupe: sampled renamed child payload should be intact");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\parent\\child-37.bin").has_value(),
        "MutationRestoreDedupe: old sampled child path should be absent");

    return ok;
}

bool TestCommittedDirectoryLinkIndexAvoidsFullRebuildConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "committed_directory_link_index.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "CommittedDirectoryLinkIndex: unable to create synthetic container");
    }

    wchar_t previous_perf_value[16] = {};
    const auto previous_perf_chars = GetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        previous_perf_value,
        static_cast<DWORD>(std::size(previous_perf_value)));
    const bool had_previous_perf =
        previous_perf_chars > 0 &&
        previous_perf_chars < static_cast<DWORD>(std::size(previous_perf_value));
    SetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", L"1");

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"CommittedDirectoryLinkIndex",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "CommittedDirectoryLinkIndex: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "CommittedDirectoryLinkIndex: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "CommittedDirectoryLinkIndex: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "CommittedDirectoryLinkIndex: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr std::size_t kFileCount = 96;
    constexpr std::size_t kPayloadBytes = 1024;
    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\dir-" + std::to_wstring(index) + L".bin";

        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "CommittedDirectoryLinkIndex: create file should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = path;
        write_file.length = kPayloadBytes;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "CommittedDirectoryLinkIndex: write file should apply");
        staged_payloads[path] = BuildPatternPayload(kPayloadBytes, static_cast<unsigned char>(0x41 + index));
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedDirectoryLinkIndex: baseline commit should succeed");

    const auto baseline_json = store.PerformanceJson();
    const auto baseline_rebuilds = ExtractNestedUnsignedValue(
        baseline_json,
        "committedDirectoryLinkIndex",
        "rebuilds");
    ok &= Require(
        baseline_rebuilds.has_value(),
        "CommittedDirectoryLinkIndex: rebuild counter should exist after baseline commit");

    const auto delete_path = L"\\dir-17.bin";
    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = delete_path;
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "CommittedDirectoryLinkIndex: delete should apply");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "CommittedDirectoryLinkIndex: delete commit should succeed");

    const auto after_json = store.PerformanceJson();
    const auto after_rebuilds = ExtractNestedUnsignedValue(
        after_json,
        "committedDirectoryLinkIndex",
        "rebuilds");
    const auto tracked_links = ExtractNestedUnsignedValue(
        after_json,
        "committedDirectoryLinkIndex",
        "trackedLinks");
    ok &= Require(
        after_rebuilds.has_value(),
        "CommittedDirectoryLinkIndex: rebuild counter should exist after delete commit");
    ok &= Require(
        tracked_links.has_value(),
        "CommittedDirectoryLinkIndex: tracked link counter should exist after delete commit");
    if (baseline_rebuilds.has_value() && after_rebuilds.has_value())
    {
        ok &= Require(
            after_rebuilds.value() == baseline_rebuilds.value(),
            "CommittedDirectoryLinkIndex: delete commit should not rebuild the full committed directory-link index");
    }
    if (tracked_links.has_value())
    {
        ok &= Require(
            tracked_links.value() + 1 == kFileCount,
            "CommittedDirectoryLinkIndex: delete commit should remove exactly one committed directory link");
    }

    std::vector<std::byte> remaining_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\dir-34.bin", 0, kPayloadBytes, remaining_payload),
        "CommittedDirectoryLinkIndex: remaining payload should stay readable");
    ok &= Require(
        remaining_payload == staged_payloads[L"\\dir-34.bin"],
        "CommittedDirectoryLinkIndex: remaining payload should remain unchanged");
    ok &= Require(
        !store.LookupCommittedInodeByPath(delete_path).has_value(),
        "CommittedDirectoryLinkIndex: deleted file should be absent after commit");

    SetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        had_previous_perf ? previous_perf_value : nullptr);

    return ok;
}

bool TestPendingWriteCoalesceUsesNormalizedPathHintConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "pending_write_coalesce_path_hint.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "PendingWriteCoalescePathHint: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingWriteCoalescePathHint",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingWriteCoalescePathHint: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingWriteCoalescePathHint: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingWriteCoalescePathHint: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingWriteCoalescePathHint: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\coalesce-hint.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingWriteCoalescePathHint: create should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\coalesce-hint.bin";
    write_file.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingWriteCoalescePathHint: write should apply");
    staged_payloads[L"\\coalesce-hint.bin"] = BuildPatternPayload(4096, 0x52);

    const auto before_json = store.PerformanceJson();
    const auto before_scans = ExtractNestedUnsignedValue(before_json, "pendingWriteCoalesce", "scans");
    ok &= Require(before_scans.has_value(), "PendingWriteCoalescePathHint: scan counter should exist before coalesce");

    apfsaccess::rw::MetadataStore::MutationRequest second_write{};
    second_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    second_write.path = L"\\coalesce-hint.bin";
    second_write.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        second_write,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingWriteCoalescePathHint: second write should apply");
    staged_payloads[L"\\coalesce-hint.bin"] = BuildPatternPayload(4096, 0x53);

    const auto after_json = store.PerformanceJson();
    const auto after_scans = ExtractNestedUnsignedValue(after_json, "pendingWriteCoalesce", "scans");
    ok &= Require(after_scans.has_value(), "PendingWriteCoalescePathHint: scan counter should exist after coalesce");
    if (before_scans.has_value() && after_scans.has_value())
    {
        ok &= Require(
            after_scans.value() == before_scans.value(),
            "PendingWriteCoalescePathHint: second write should use the cached pending-write index without rebuild");
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingWriteCoalescePathHint: commit should succeed");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\coalesce-hint.bin", 0, 4096, committed_payload),
        "PendingWriteCoalescePathHint: committed payload should be readable");
    ok &= Require(
        committed_payload == staged_payloads[L"\\coalesce-hint.bin"],
        "PendingWriteCoalescePathHint: committed payload should match staged payload");

    return ok;
}

bool TestCommittedReadExtentsConformance(const std::filesystem::path& run_root)
{
    ScopedEnvironmentVariable read_cache_opt_out(
        L"APFSACCESS_EXPERIMENTAL_BLOCK_READ_CACHE",
        L"");
    const auto image_path = run_root / "read_extents.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "ReadExtents: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ReadExtents",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ReadExtents: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ReadExtents: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ReadExtents: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ReadExtents: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\fragmented.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ReadExtents: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\fragmented.bin";
    write_file.length = 8192;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ReadExtents: write file should apply");

    const auto placeholder_payload = BuildPatternPayload(8192, 0x8A);
    staged_payloads[L"\\fragmented.bin"] = placeholder_payload;
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ReadExtents: commit should succeed");

    auto inode = store.LookupCommittedInodeByPath(L"\\fragmented.bin");
    ok &= Require(inode.has_value(), "ReadExtents: committed inode should exist");
    if (!inode.has_value())
    {
        return false;
    }

    const auto single_extent_read_before = ExtractPerfCounterCount(
        store.PerformanceJson(),
        "committedSingleExtentReadFastPath");
    std::vector<std::byte> single_extent_window;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\fragmented.bin", 0, 512, single_extent_window),
        "ReadExtents: ordinary single-extent read should succeed");
    ok &= Require(
        single_extent_window.size() == 512,
        "ReadExtents: ordinary single-extent read should preserve its requested length");
    const auto single_extent_read_after = ExtractPerfCounterCount(
        store.PerformanceJson(),
        "committedSingleExtentReadFastPath");
    ok &= Require(
        single_extent_read_before.has_value() &&
            single_extent_read_after.has_value() &&
            single_extent_read_after.value() == single_extent_read_before.value() + 1,
        "ReadExtents: ordinary single-extent read should use the direct fast path");

    constexpr std::uint64_t first_extent_address = 700ull * kBlockSize;
    constexpr std::uint64_t second_extent_address = 702ull * kBlockSize;
    const auto first_payload = BuildPatternPayload(1024, 0x10);
    const auto second_payload = BuildPatternPayload(2048, 0x70);
    ok &= Require(
        WriteBytesToImage(image_path, first_extent_address, first_payload),
        "ReadExtents: first payload extent should be written to fixture");
    ok &= Require(
        WriteBytesToImage(image_path, second_extent_address, second_payload),
        "ReadExtents: second payload extent should be written to fixture");
    ok &= Require(
        store.SetCommittedReadExtents(
            inode->object_id,
            {
                { 0, first_extent_address, first_payload.size() },
                { 0, first_extent_address, first_payload.size() },
                { 4096, second_extent_address, second_payload.size() },
            }),
        "ReadExtents: committed read extent table should accept sorted fragments and exact duplicates");

    const auto fragmented_path_key =
        apfsaccess::rw::ApfsNameCodec::CanonicalWindowsPathKey(
            L"\\fragmented.bin",
            apfsaccess::rw::ApfsNamePolicy::FromIncompatibleFeatures(
                context.incompatible_features));
    ok &= Require(
        fragmented_path_key.ok(),
        "ReadExtents: canonical fragmented path key should encode");
    if (!fragmented_path_key.ok())
    {
        return false;
    }
    const auto first_fragmented_plan =
        store.SnapshotCommittedFileReadPlan(*fragmented_path_key.value);
    const auto second_fragmented_plan =
        store.SnapshotCommittedFileReadPlan(*fragmented_path_key.value);
    ok &= Require(
        first_fragmented_plan.has_value() &&
            second_fragmented_plan.has_value() &&
            first_fragmented_plan->extents_snapshot != nullptr &&
            first_fragmented_plan->extents_snapshot == second_fragmented_plan->extents_snapshot,
        "ReadExtents: repeated fragmented snapshots should reuse one immutable extent vector");

    std::vector<std::byte> whole;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\fragmented.bin", 0, 6144, whole),
        "ReadExtents: fragmented range should read successfully");
    ok &= Require(whole.size() == 6144, "ReadExtents: fragmented read should preserve requested logical length");
    ok &= Require(
        std::equal(first_payload.begin(), first_payload.end(), whole.begin()),
        "ReadExtents: first extent bytes should match");
    ok &= Require(
        std::all_of(whole.begin() + 1024, whole.begin() + 4096, [](std::byte value)
        {
            return value == std::byte{0};
        }),
        "ReadExtents: sparse gap should be zero-filled");
    ok &= Require(
        std::equal(second_payload.begin(), second_payload.end(), whole.begin() + 4096),
        "ReadExtents: second extent bytes should match");

    std::vector<std::byte> whole_direct(6144, std::byte{0x5A});
    std::size_t whole_direct_bytes = 0;
    ok &= Require(
        store.ReadCommittedFileRangeInto(
            L"\\fragmented.bin",
            0,
            whole_direct.size(),
            whole_direct.data(),
            whole_direct.size(),
            whole_direct_bytes),
        "ReadExtents: direct fragmented range should read successfully");
    ok &= Require(whole_direct_bytes == whole.size(), "ReadExtents: direct read should report requested logical length");
    ok &= Require(
        std::equal(whole.begin(), whole.end(), whole_direct.begin()),
        "ReadExtents: direct read bytes should match vector read");

    std::vector<std::byte> second_window;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\fragmented.bin", 4608, 512, second_window),
        "ReadExtents: read wholly inside second extent should succeed");
    ok &= Require(
        second_window.size() == 512 &&
            std::equal(second_window.begin(), second_window.end(), second_payload.begin() + 512),
        "ReadExtents: second extent window should match");

    std::vector<std::byte> eof_window;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\fragmented.bin", 6144, 4096, eof_window),
        "ReadExtents: EOF-clamped fragmented read should succeed");
    ok &= Require(eof_window.size() == 2048, "ReadExtents: EOF read should clamp to logical file size");
    ok &= Require(
        std::all_of(eof_window.begin(), eof_window.end(), [](std::byte value)
        {
            return value == std::byte{0};
        }),
        "ReadExtents: missing tail extent should zero-fill within logical size");

    constexpr std::uint64_t adjacent_extent_address = 706ull * kBlockSize;
    const auto adjacent_payload = BuildPatternPayload(3072, 0xC4);
    ok &= Require(
        WriteBytesToImage(image_path, adjacent_extent_address, adjacent_payload),
        "ReadExtents: adjacent extent payload should be written to fixture");
    const auto raw_reads_before_adjacent = ExtractNestedUnsignedValue(
        store.Device().PerformanceJson(),
        "rawRead",
        "count");
    const bool adjacent_extents_installed = store.SetCommittedReadExtents(
        inode->object_id,
        {
            { 0, adjacent_extent_address, 1024 },
            { 1024, adjacent_extent_address + 1024, 2048 },
        });
    ok &= Require(
        adjacent_extents_installed,
        "ReadExtents: adjacent split extents should be installed");
    if (adjacent_extents_installed)
    {
        const auto adjacent_fragmented_plan =
            store.SnapshotCommittedFileReadPlan(*fragmented_path_key.value);
        ok &= Require(
            adjacent_fragmented_plan.has_value() &&
                adjacent_fragmented_plan->extents_snapshot != nullptr &&
                (!first_fragmented_plan.has_value() ||
                 adjacent_fragmented_plan->extents_snapshot != first_fragmented_plan->extents_snapshot),
            "ReadExtents: changing committed extents should invalidate the previous snapshot");

        std::vector<std::byte> adjacent_read;
        ok &= Require(
            store.ReadCommittedFileRange(L"\\fragmented.bin", 0, adjacent_payload.size(), adjacent_read),
            "ReadExtents: adjacent split range should read successfully");
        ok &= Require(
            adjacent_read == adjacent_payload,
            "ReadExtents: adjacent split range should preserve payload bytes");

        const auto raw_reads_after_adjacent = ExtractNestedUnsignedValue(
            store.Device().PerformanceJson(),
            "rawRead",
            "count");
        ok &= Require(
            raw_reads_before_adjacent.has_value() &&
                raw_reads_after_adjacent.has_value() &&
                raw_reads_after_adjacent.value() == raw_reads_before_adjacent.value() + 1,
            "ReadExtents: adjacent split range should use one raw device read");

        ok &= Require(
            store.SetCommittedReadExtents(
                inode->object_id,
                {
                    { 0, first_extent_address, first_payload.size() },
                    { 0, first_extent_address, first_payload.size() },
                    { 4096, second_extent_address, second_payload.size() },
                }),
            "ReadExtents: original sparse extent projection should be restored");
    }

    std::array<std::byte, 16> too_small_destination{};
    std::size_t too_small_bytes = 0;
    ok &= Require(
        !store.ReadCommittedFileRangeInto(
            L"\\fragmented.bin",
            0,
            32,
            too_small_destination.data(),
            too_small_destination.size(),
            too_small_bytes),
        "ReadExtents: direct read should reject destination smaller than request");
    ok &= Require(too_small_bytes == 0, "ReadExtents: rejected direct read should report zero bytes");
    ok &= Require(
        store.VerifyIntegrity(),
        "ReadExtents: sparse read projection should not poison committed integrity validation");

    return ok;
}

bool TestCommittedZeroReadExtentConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "zero_read_extents.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "ZeroReadExtents: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ZeroReadExtents",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ZeroReadExtents: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ZeroReadExtents: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ZeroReadExtents: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ZeroReadExtents: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\zero-backed.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ZeroReadExtents: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\zero-backed.bin";
    write_file.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ZeroReadExtents: write file should apply");

    staged_payloads[L"\\zero-backed.bin"] = BuildPatternPayload(4096, 0x11);
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ZeroReadExtents: commit should succeed");

    auto inode = store.LookupCommittedInodeByPath(L"\\zero-backed.bin");
    ok &= Require(inode.has_value(), "ZeroReadExtents: committed inode should exist");
    if (!inode.has_value())
    {
        return false;
    }

    ok &= Require(
        store.SetCommittedReadExtents(
            inode->object_id,
            {
                { 0, 0, 4096 },
            }),
        "ZeroReadExtents: committed read extent table should accept zero physical address extents");

    std::vector<std::byte> payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\zero-backed.bin", 0, 4096, payload),
        "ZeroReadExtents: zero physical extent should read successfully");
    ok &= Require(payload.size() == 4096, "ZeroReadExtents: zero extent should preserve logical length");
    ok &= Require(
        std::all_of(payload.begin(), payload.end(), [](std::byte value)
        {
            return value == std::byte{0};
        }),
        "ZeroReadExtents: zero physical extent should return zero-filled bytes");

    std::vector<std::byte> direct_payload(4096, std::byte{0x7F});
    std::size_t direct_payload_bytes = 0;
    ok &= Require(
        store.ReadCommittedFileRangeInto(
            L"\\zero-backed.bin",
            0,
            direct_payload.size(),
            direct_payload.data(),
            direct_payload.size(),
            direct_payload_bytes),
        "ZeroReadExtents: direct zero physical extent should read successfully");
    ok &= Require(direct_payload_bytes == 4096, "ZeroReadExtents: direct zero extent should report logical length");
    ok &= Require(
        std::all_of(direct_payload.begin(), direct_payload.end(), [](std::byte value)
        {
            return value == std::byte{0};
        }),
        "ZeroReadExtents: direct zero physical extent should return zero-filled bytes");

    return ok;
}

bool TestRecycleBinRestoreRenameConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "recycle_bin_restore_rename.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "RecycleBinRestoreRename: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"RecycleBinRestoreRename",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "RecycleBinRestoreRename: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "RecycleBinRestoreRename: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "RecycleBinRestoreRename: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "RecycleBinRestoreRename: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    const auto create_and_commit_directory = [&](const std::wstring& path, const std::string& label)
    {
        apfsaccess::rw::MetadataStore::MutationRequest create_directory{};
        create_directory.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
        create_directory.path = path;
        if (!ExpectMutationStatus(
                store,
                create_directory,
                apfsaccess::rw::MetadataStore::MutationStatus::Applied,
                label + ": create directory should apply"))
        {
            return false;
        }

        return ExpectCommitStatus(
            store,
            apfsaccess::rw::MetadataStore::CommitStatus::Committed,
            label + ": directory commit should succeed");
    };

    ok &= create_and_commit_directory(L"\\workflow", "RecycleBinRestoreRename/workflow");
    ok &= create_and_commit_directory(L"\\workflow\\recycle", "RecycleBinRestoreRename/recycle");
    ok &= create_and_commit_directory(L"\\workflow\\$RECYCLE.BIN", "RecycleBinRestoreRename/recycle-bin");
    ok &= create_and_commit_directory(
        L"\\workflow\\$RECYCLE.BIN\\S-1-5-21-1000-1000-1000-1001",
        "RecycleBinRestoreRename/recycle-sid");

    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        L"\\workflow\\recycle\\recycle-me.bin",
        262144,
        0x55,
        "RecycleBinRestoreRename/source");
    ok &= CreateAndCommitFile(
        store,
        staged_payloads,
        L"\\workflow\\$RECYCLE.BIN\\S-1-5-21-1000-1000-1000-1001\\$ICODEX01.bin",
        42,
        0x19,
        "RecycleBinRestoreRename/info");

    apfsaccess::rw::MetadataStore::MutationRequest move_to_recycle{};
    move_to_recycle.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    move_to_recycle.path = L"\\workflow\\recycle\\recycle-me.bin";
    move_to_recycle.secondary_path = L"\\workflow\\$RECYCLE.BIN\\S-1-5-21-1000-1000-1000-1001\\$RCODEX01.bin";
    ok &= ExpectMutationStatus(
        store,
        move_to_recycle,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RecycleBinRestoreRename: move-to-recycle rename should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "RecycleBinRestoreRename: move-to-recycle commit should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest restore{};
    restore.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    restore.path = L"\\workflow\\$RECYCLE.BIN\\S-1-5-21-1000-1000-1000-1001\\$RCODEX01.bin";
    restore.secondary_path = L"\\workflow\\recycle\\recycle-restored.bin";
    ok &= ExpectMutationStatus(
        store,
        restore,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RecycleBinRestoreRename: restore rename should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "RecycleBinRestoreRename: restore commit should succeed");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\workflow\\recycle\\recycle-restored.bin").has_value(),
        "RecycleBinRestoreRename: restored file should be committed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\workflow\\$RECYCLE.BIN\\S-1-5-21-1000-1000-1000-1001\\$RCODEX01.bin").has_value(),
        "RecycleBinRestoreRename: recycle payload should be absent after restore");

    return ok;
}

bool TestObjectMapDeltaCanonicalizationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "object_map_delta_canonical.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestObjectMapDeltaCanonicalizationConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ObjectMapDeltaCanonical",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ObjectMapDelta: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ObjectMapDelta: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ObjectMapDelta: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ObjectMapDelta: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\delta.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectMapDelta: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\delta.bin";
    write_file.length = 1024;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectMapDelta: initial write should apply");
    staged_payloads[L"\\delta.bin"] = BuildPatternPayload(1024, 0x63);

    apfsaccess::rw::MetadataStore::MutationRequest resize_file{};
    resize_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    resize_file.path = L"\\delta.bin";
    resize_file.length = 2048;
    ok &= ExpectMutationStatus(
        store,
        resize_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectMapDelta: resize should apply");
    staged_payloads[L"\\delta.bin"] = BuildPatternPayload(2048, 0x71);

    apfsaccess::rw::MetadataStore::MutationRequest set_basic_info{};
    set_basic_info.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetBasicInfo;
    set_basic_info.path = L"\\delta.bin";
    ok &= ExpectMutationStatus(
        store,
        set_basic_info,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectMapDelta: set basic info should apply");

    ok &= Require(
        store.PendingObjectMapUpdateCount() == 1,
        "ObjectMapDelta: pending object-map updates should be canonicalized to one entry per object");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ObjectMapDelta: commit should succeed");

    const auto committed = store.LookupCommittedInodeByPath(L"\\delta.bin");
    ok &= Require(committed.has_value(), "ObjectMapDelta: committed inode should exist");
    if (committed.has_value())
    {
        ok &= Require(
            committed->logical_size == 2048,
            "ObjectMapDelta: committed inode size should match final resize");
    }

    return ok;
}

bool TestObjectMapCheckpointHandlesManySmallFilesConformance(const std::filesystem::path& run_root)
{
    constexpr std::size_t kLargeObjectMapContainerBytes = 96 * 1024 * 1024;
    constexpr std::size_t kFileCount = 4200;
    constexpr std::uint64_t kPayloadBytes = 4096;

    const auto image_path = run_root / "object_map_many_small_files.apfs.img";
    if (!CreateSyntheticContainerWithSize(image_path, kLargeObjectMapContainerBytes))
    {
        return Require(false, "ObjectMapManySmallFiles: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ObjectMapManySmallFiles",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ObjectMapManySmallFiles: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ObjectMapManySmallFiles: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ObjectMapManySmallFiles: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ObjectMapManySmallFiles: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\many-small-" + std::to_wstring(index) + L".bin";

        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = path;
        if (!ExpectMutationStatus(
                store,
                create_file,
                apfsaccess::rw::MetadataStore::MutationStatus::Applied,
                "ObjectMapManySmallFiles: create file should apply"))
        {
            return false;
        }

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = path;
        write_file.length = kPayloadBytes;
        if (!ExpectMutationStatus(
                store,
                write_file,
                apfsaccess::rw::MetadataStore::MutationStatus::Applied,
                "ObjectMapManySmallFiles: write file should apply"))
        {
            return false;
        }

        staged_payloads[path] = BuildPatternPayload(
            static_cast<std::size_t>(kPayloadBytes),
            static_cast<unsigned char>(0x40u + (index % 0x40u)));
    }

    ok &= Require(
        store.PendingObjectMapUpdateCount() > 2600,
        "ObjectMapManySmallFiles: pending object-map entries should exceed legacy checkpoint capacity");

    wchar_t previous_perf_value[256]{};
    const auto previous_perf_chars = GetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        previous_perf_value,
        static_cast<DWORD>(std::size(previous_perf_value)));
    const bool had_previous_perf =
        previous_perf_chars > 0 &&
        previous_perf_chars < static_cast<DWORD>(std::size(previous_perf_value));
    SetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", L"1");

    store.SetCommitStageHook([](std::string_view)
    {
        return true;
    });

    const auto before_read_count = ExtractNestedPerfCounterCount(store.PerformanceJson(), "blockDevice", "read");
    ok &= Require(
        before_read_count.has_value(),
        "ObjectMapManySmallFiles: blockDevice read counter should exist before commit");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ObjectMapManySmallFiles: commit should persist expanded object map checkpoint");
    const auto after_read_count = ExtractNestedPerfCounterCount(store.PerformanceJson(), "blockDevice", "read");
    ok &= Require(
        after_read_count.has_value(),
        "ObjectMapManySmallFiles: blockDevice read counter should exist after commit");
    SetEnvironmentVariableW(
        L"APFSACCESS_PERF_COUNTERS",
        had_previous_perf ? previous_perf_value : nullptr);

    ok &= Require(
        store.CommittedObjectCount() > 2600,
        "ObjectMapManySmallFiles: committed object map should exceed legacy checkpoint capacity");

    apfsaccess::rw::MetadataStore remounted(context);
    ok &= Require(
        remounted.LoadContainerSuperblocks(),
        "ObjectMapManySmallFiles: remount LoadContainerSuperblocks should succeed");
    ok &= Require(
        remounted.PrepareNativeWritePath(),
        "ObjectMapManySmallFiles: remount PrepareNativeWritePath should succeed");

    for (const auto index : { std::size_t{0}, kFileCount / 2, kFileCount - 1 })
    {
        const auto path = L"\\many-small-" + std::to_wstring(index) + L".bin";
        ok &= Require(
            remounted.LookupCommittedInodeByPath(path).has_value(),
            "ObjectMapManySmallFiles: remounted file should exist");
    }

    return ok;
}

bool TestPendingCommitValidationOverlaysLargeCommittedStateConformance(const std::filesystem::path& run_root)
{
    constexpr std::size_t kLargeObjectMapContainerBytes = 96 * 1024 * 1024;
    constexpr std::size_t kFileCount = 1800;
    constexpr std::uint64_t kPayloadBytes = 4096;

    const auto image_path = run_root / "pending_validation_overlay.apfs.img";
    if (!CreateSyntheticContainerWithSize(image_path, kLargeObjectMapContainerBytes))
    {
        return Require(false, "PendingValidationOverlay: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"PendingValidationOverlay",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "PendingValidationOverlay: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "PendingValidationOverlay: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "PendingValidationOverlay: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "PendingValidationOverlay: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\baseline-" + std::to_wstring(index) + L".bin";

        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = path;
        if (!ExpectMutationStatus(
                store,
                create_file,
                apfsaccess::rw::MetadataStore::MutationStatus::Applied,
                "PendingValidationOverlay: baseline create should apply"))
        {
            return false;
        }

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = path;
        write_file.length = kPayloadBytes;
        if (!ExpectMutationStatus(
                store,
                write_file,
                apfsaccess::rw::MetadataStore::MutationStatus::Applied,
                "PendingValidationOverlay: baseline write should apply"))
        {
            return false;
        }

        staged_payloads[path] = BuildPatternPayload(
            static_cast<std::size_t>(kPayloadBytes),
            static_cast<unsigned char>(0x55u + (index % 0x40u)));
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingValidationOverlay: baseline commit should succeed");
    ok &= Require(
        store.CommittedObjectCount() >= kFileCount,
        "PendingValidationOverlay: baseline commit should populate committed object map");

    const auto existing_path = L"\\baseline-" + std::to_wstring(kFileCount / 2) + L".bin";
    const auto new_path = L"\\overlay-new.bin";
    const auto new_payload = BuildPatternPayload(2048, 0xB7);

    apfsaccess::rw::MetadataStore::MutationRequest create_new{};
    create_new.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_new.path = new_path;
    ok &= ExpectMutationStatus(
        store,
        create_new,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingValidationOverlay: new create should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_new{};
    write_new.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_new.path = new_path;
    write_new.length = new_payload.size();
    ok &= ExpectMutationStatus(
        store,
        write_new,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "PendingValidationOverlay: new write should apply");
    staged_payloads[new_path] = new_payload;

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "PendingValidationOverlay: tiny overlay commit should succeed");

    std::vector<std::byte> existing_payload;
    ok &= Require(
        store.ReadCommittedFileRange(existing_path, 0, kPayloadBytes, existing_payload),
        "PendingValidationOverlay: existing committed payload should be readable");
    ok &= Require(
        existing_payload == staged_payloads[existing_path],
        "PendingValidationOverlay: existing committed payload should stay intact");

    std::vector<std::byte> committed_new_payload;
    ok &= Require(
        store.ReadCommittedFileRange(new_path, 0, new_payload.size(), committed_new_payload),
        "PendingValidationOverlay: new committed payload should be readable");
    ok &= Require(
        committed_new_payload == new_payload,
        "PendingValidationOverlay: new committed payload should match");

    apfsaccess::rw::MetadataStore remounted(context);
    ok &= Require(
        remounted.LoadContainerSuperblocks(),
        "PendingValidationOverlay: remount LoadContainerSuperblocks should succeed");
    ok &= Require(
        remounted.PrepareNativeWritePath(),
        "PendingValidationOverlay: remount PrepareNativeWritePath should succeed");
    ok &= Require(
        remounted.LookupCommittedInodeByPath(existing_path).has_value(),
        "PendingValidationOverlay: remounted existing file should exist");
    ok &= Require(
        remounted.LookupCommittedInodeByPath(new_path).has_value(),
        "PendingValidationOverlay: remounted new file should exist");

    std::vector<std::byte> remounted_new_payload;
    ok &= Require(
        remounted.ReadCommittedFileRange(new_path, 0, new_payload.size(), remounted_new_payload),
        "PendingValidationOverlay: remounted new payload should be readable");
    ok &= Require(
        remounted_new_payload == new_payload,
        "PendingValidationOverlay: remounted new payload should match");

    return ok;
}

bool TestEphemeralCreateDeleteConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "ephemeral_create_delete.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestEphemeralCreateDeleteConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"EphemeralCreateDelete",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "EphemeralCreateDelete: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "EphemeralCreateDelete: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "EphemeralCreateDelete: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "EphemeralCreateDelete: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\ephemeral.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "EphemeralCreateDelete: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\ephemeral.bin";
    write_file.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "EphemeralCreateDelete: write file should apply");
    staged_payloads[L"\\ephemeral.bin"] = BuildPatternPayload(4096, 0x2C);

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\ephemeral.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "EphemeralCreateDelete: delete file should apply");
    staged_payloads.erase(L"\\ephemeral.bin");

    ok &= Require(
        store.PendingAllocationCount() == 0,
        "EphemeralCreateDelete: never-committed file allocation should be released before commit");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == 0,
        "EphemeralCreateDelete: released never-committed allocation should leave no pending allocation index entry");
    ok &= Require(
        store.PendingDeallocationCount() == 0,
        "EphemeralCreateDelete: never-committed file delete should not stage a media deallocation");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "EphemeralCreateDelete: commit should succeed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\ephemeral.bin").has_value(),
        "EphemeralCreateDelete: committed view should not contain ephemeral file");

    return ok;
}

bool TestEphemeralDeleteUsesLocalPendingAllocationEraseConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "ephemeral_delete_local_allocation_erase.apfs.img";
    if (!CreateSyntheticContainerWithSize(image_path, 64 * 1024 * 1024))
    {
        return Require(false, "EphemeralDeleteLocalAllocationErase: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"EphemeralDeleteLocalAllocationErase",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(
        store.LoadContainerSuperblocks(),
        "EphemeralDeleteLocalAllocationErase: LoadContainerSuperblocks should succeed");
    ok &= Require(
        store.LoadObjectMap(),
        "EphemeralDeleteLocalAllocationErase: LoadObjectMap should succeed");
    ok &= Require(
        store.LoadSpacemanState(),
        "EphemeralDeleteLocalAllocationErase: LoadSpacemanState should succeed");
    ok &= Require(
        store.PrepareNativeWritePath(),
        "EphemeralDeleteLocalAllocationErase: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    constexpr std::size_t kFileCount = 24;
    constexpr std::size_t kPayloadBytes = 4096;
    for (std::size_t index = 0; index < kFileCount; ++index)
    {
        const auto path = L"\\burst-" + std::to_wstring(index) + L".bin";

        apfsaccess::rw::MetadataStore::MutationRequest create_file{};
        create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
        create_file.path = path;
        ok &= ExpectMutationStatus(
            store,
            create_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "EphemeralDeleteLocalAllocationErase: create file should apply");

        apfsaccess::rw::MetadataStore::MutationRequest write_file{};
        write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
        write_file.path = path;
        write_file.length = kPayloadBytes;
        ok &= ExpectMutationStatus(
            store,
            write_file,
            apfsaccess::rw::MetadataStore::MutationStatus::Applied,
            "EphemeralDeleteLocalAllocationErase: write file should apply");

        staged_payloads[path] = BuildPatternPayload(
            kPayloadBytes,
            static_cast<unsigned char>(0x31u + (index % 0x40u)));
    }

    const auto pending_allocations_before_delete = store.PendingAllocationCount();
    ok &= Require(
        pending_allocations_before_delete >= kFileCount,
        "EphemeralDeleteLocalAllocationErase: setup should stage one pending allocation per file");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == pending_allocations_before_delete,
        "EphemeralDeleteLocalAllocationErase: setup allocation index should match pending allocations");

    const auto before_json = store.PerformanceJson();
    const auto before_rebuilds = ExtractNestedUnsignedValue(
        before_json,
        "pendingSpacemanAllocationIndex",
        "rebuilds");
    const auto before_local_erases = ExtractNestedUnsignedValue(
        before_json,
        "pendingSpacemanAllocationIndex",
        "localErases");
    ok &= Require(
        before_rebuilds.has_value() &&
            before_local_erases.has_value(),
        "EphemeralDeleteLocalAllocationErase: pending allocation index counters should exist before delete");

    const auto delete_path = std::wstring(L"\\burst-7.bin");
    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = delete_path;
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "EphemeralDeleteLocalAllocationErase: delete file should apply");
    staged_payloads.erase(delete_path);

    ok &= Require(
        store.PendingAllocationCount() == pending_allocations_before_delete - 1,
        "EphemeralDeleteLocalAllocationErase: delete should release exactly one pending allocation");
    ok &= Require(
        store.PendingSpacemanAllocationIndexCount() == store.PendingAllocationCount(),
        "EphemeralDeleteLocalAllocationErase: delete should keep allocation index in sync");

    const auto after_json = store.PerformanceJson();
    const auto after_rebuilds = ExtractNestedUnsignedValue(
        after_json,
        "pendingSpacemanAllocationIndex",
        "rebuilds");
    const auto after_local_erases = ExtractNestedUnsignedValue(
        after_json,
        "pendingSpacemanAllocationIndex",
        "localErases");
    ok &= Require(
        after_rebuilds.has_value() &&
            after_local_erases.has_value(),
        "EphemeralDeleteLocalAllocationErase: pending allocation index counters should exist after delete");
    if (before_rebuilds.has_value() && after_rebuilds.has_value())
    {
        ok &= Require(
            after_rebuilds.value() == before_rebuilds.value(),
            "EphemeralDeleteLocalAllocationErase: delete should not rebuild the whole pending allocation index");
    }
    if (before_local_erases.has_value() && after_local_erases.has_value())
    {
        ok &= Require(
            after_local_erases.value() == before_local_erases.value() + 1,
            "EphemeralDeleteLocalAllocationErase: delete should use one local pending allocation erase");
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "EphemeralDeleteLocalAllocationErase: commit should succeed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(delete_path).has_value(),
        "EphemeralDeleteLocalAllocationErase: deleted file should not exist after commit");

    std::vector<std::byte> committed_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\burst-23.bin", 0, kPayloadBytes, committed_payload),
        "EphemeralDeleteLocalAllocationErase: retained file payload should be readable");
    ok &= Require(
        committed_payload == staged_payloads[L"\\burst-23.bin"],
        "EphemeralDeleteLocalAllocationErase: retained file payload should match");

    return ok;
}

bool TestObjectIdMonotonicAllocationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "object_id_monotonic.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "TestObjectIdMonotonicAllocationConformance: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"ObjectIdMonotonic",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "ObjectIdMonotonic: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "ObjectIdMonotonic: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "ObjectIdMonotonic: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "ObjectIdMonotonic: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\monotonic.txt";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectIdMonotonic: first create should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ObjectIdMonotonic: first create commit should succeed");

    const auto first_inode = store.LookupCommittedInodeByPath(L"\\monotonic.txt");
    ok &= Require(first_inode.has_value(), "ObjectIdMonotonic: first inode should exist");

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = L"\\monotonic.txt";
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectIdMonotonic: delete should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ObjectIdMonotonic: delete commit should succeed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\monotonic.txt").has_value(),
        "ObjectIdMonotonic: file should be absent after delete commit");

    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "ObjectIdMonotonic: second create should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "ObjectIdMonotonic: second create commit should succeed");

    const auto second_inode = store.LookupCommittedInodeByPath(L"\\monotonic.txt");
    ok &= Require(second_inode.has_value(), "ObjectIdMonotonic: second inode should exist");
    if (first_inode.has_value() && second_inode.has_value())
    {
        ok &= Require(
            second_inode->object_id != first_inode->object_id,
            "ObjectIdMonotonic: recreated file should not reuse deleted inode object id");
        ok &= Require(
            second_inode->object_id > first_inode->object_id,
            "ObjectIdMonotonic: recreated file should allocate a monotonically increasing object id");
    }

    return ok;
}

bool TestNamespaceReplayIdentityBindingConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "namespace_replay_identity.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "NamespaceReplayIdentity: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context{
        image_path.wstring(),
        L"NamespaceReplayIdentity",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "NamespaceReplayIdentity: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "NamespaceReplayIdentity: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "NamespaceReplayIdentity: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "NamespaceReplayIdentity: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create{};
    create.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create.path = L"\\identity-source.txt";
    ok &= ExpectMutationStatus(
        store,
        create,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "NamespaceReplayIdentity: create should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "NamespaceReplayIdentity: create commit should succeed");

    const auto source_inode = store.LookupCommittedInodeByPath(create.path);
    ok &= Require(source_inode.has_value(), "NamespaceReplayIdentity: committed source should exist");
    if (!source_inode.has_value())
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest rename{};
    rename.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename.path = create.path;
    rename.secondary_path = L"\\identity-renamed.txt";
    rename.object_id = source_inode->object_id;
    const auto committed_xid = store.LastCommittedXid().value_or(0);
    ok &= Require(committed_xid != 0, "NamespaceReplayIdentity: committed XID should be available");
    rename.generation = committed_xid + 2;
    ok &= ExpectMutationStatus(
        store,
        rename,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "NamespaceReplayIdentity: rename should reject the wrong staged generation");
    ok &= Require(
        store.LastMutationFailureReason() == L"ReplayRenameIdentityMismatch",
        "NamespaceReplayIdentity: wrong rename generation should report identity mismatch");
    ok &= Require(
        store.LookupCommittedInodeByPath(create.path).has_value(),
        "NamespaceReplayIdentity: rejected rename should preserve the source");

    rename.generation = store.LastCommittedXid().value_or(0) + 1;
    apfsaccess::rw::MetadataStore::PayloadIdentity rename_identity{};
    ok &= Require(
        store.StageMutation(rename, &rename_identity) == apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "NamespaceReplayIdentity: identity-bound rename should apply");
    ok &= Require(
        rename_identity.object_id == source_inode->object_id &&
            rename_identity.generation == rename.generation,
        "NamespaceReplayIdentity: rename should return the staged object generation");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "NamespaceReplayIdentity: rename commit should succeed");

    const auto renamed_inode = store.LookupCommittedInodeByPath(rename.secondary_path);
    ok &= Require(renamed_inode.has_value(), "NamespaceReplayIdentity: renamed inode should exist");
    if (!renamed_inode.has_value())
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = rename.secondary_path;
    delete_file.object_id = renamed_inode->object_id;
    delete_file.generation = renamed_inode->xid + 1;
    ok &= ExpectMutationStatus(
        store,
        delete_file,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "NamespaceReplayIdentity: delete should reject the wrong pre-mutation generation");
    ok &= Require(
        store.LastMutationFailureReason() == L"ReplayDeleteIdentityMismatch",
        "NamespaceReplayIdentity: wrong delete generation should report identity mismatch");

    delete_file.generation = renamed_inode->xid == 0
        ? renamed_inode->object_id
        : renamed_inode->xid;
    apfsaccess::rw::MetadataStore::PayloadIdentity delete_identity{};
    ok &= Require(
        store.StageMutation(delete_file, &delete_identity) == apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "NamespaceReplayIdentity: identity-bound delete should apply");
    ok &= Require(
        delete_identity.object_id == renamed_inode->object_id &&
            delete_identity.generation == delete_file.generation,
        "NamespaceReplayIdentity: delete should return the pre-mutation object generation");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "NamespaceReplayIdentity: delete commit should succeed");
    ok &= Require(
        !store.LookupCommittedInodeByPath(delete_file.path).has_value(),
        "NamespaceReplayIdentity: committed delete should remove the recorded inode");

    return ok;
}

bool TestNamespaceReplayWalIdentityPropagationConformance(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "namespace_replay_wal_identity.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "NamespaceReplayWalIdentity: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context{
        image_path.wstring(),
        L"NamespaceReplayWalIdentity",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "NamespaceReplayWalIdentity: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "NamespaceReplayWalIdentity: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "NamespaceReplayWalIdentity: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "NamespaceReplayWalIdentity: PrepareNativeWritePath should succeed");

    apfsaccess::rw::MetadataStore::MutationRequest create{};
    create.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create.path = L"\\wal-identity-source.txt";
    ok &= ExpectMutationStatus(
        store,
        create,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "NamespaceReplayWalIdentity: create should apply");
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "NamespaceReplayWalIdentity: create commit should succeed");

    const auto source_inode = store.LookupCommittedInodeByPath(create.path);
    if (!Require(source_inode.has_value(), "NamespaceReplayWalIdentity: source inode should exist"))
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest rename{};
    rename.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename.path = create.path;
    rename.secondary_path = L"\\wal-identity-renamed.txt";
    rename.object_id = source_inode->object_id;
    rename.generation = store.LastCommittedXid().value_or(0) + 1;
    apfsaccess::rw::MetadataStore::PayloadIdentity rename_identity{};
    ok &= Require(
        store.StageMutation(rename, &rename_identity) == apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "NamespaceReplayWalIdentity: identity-bound rename should stage");

    const auto rename_wal = run_root / "namespace-rename.wal";
    apfsaccess::rw::TransactionManager rename_tx(L"NamespaceReplayWalIdentity");
    rename_tx.SetVolumeIdentity(L"namespace-replay-wal-identity");
    rename_tx.SetJournalPath(rename_wal.wstring());
    apfsaccess::rw::TransactionManager::MutationIntent rename_intent{};
    rename_intent.kind = apfsaccess::rw::TransactionManager::MutationKind::Rename;
    rename_intent.path = rename.path;
    rename_intent.secondary_path = rename.secondary_path;
    rename_intent.object_id = rename_identity.object_id;
    rename_intent.generation = rename_identity.generation;
    ok &= Require(rename_tx.Begin(), "NamespaceReplayWalIdentity: rename transaction should begin");
    ok &= Require(rename_tx.RecordMutation(rename_intent), "NamespaceReplayWalIdentity: rename intent should record");
    ok &= Require(rename_tx.Accept(), "NamespaceReplayWalIdentity: rename transaction should accept");

    std::vector<apfsaccess::rw::TransactionManager::AcceptedTransaction> accepted_rename;
    std::string rename_failure;
    ok &= Require(
        rename_tx.LoadAcceptedTransactionsSinceCleanup(accepted_rename, &rename_failure),
        "NamespaceReplayWalIdentity: accepted rename WAL should load");
    ok &= Require(
        accepted_rename.size() == 1 && accepted_rename.front().mutations.size() == 1,
        "NamespaceReplayWalIdentity: accepted rename WAL should contain one mutation");
    if (!accepted_rename.empty() && !accepted_rename.front().mutations.empty())
    {
        const auto& record = accepted_rename.front().mutations.front();
        ok &= Require(
            record.object_id == rename_identity.object_id &&
                record.parent_object_id == rename_identity.generation,
            "NamespaceReplayWalIdentity: rename WAL should retain staged object and generation");
    }
    // The writer lease is volume-scoped, so release this fixture before opening a second WAL.
    rename_tx.SetJournalPath({});

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "NamespaceReplayWalIdentity: rename commit should succeed");
    const auto renamed_inode = store.LookupCommittedInodeByPath(rename.secondary_path);
    if (!Require(renamed_inode.has_value(), "NamespaceReplayWalIdentity: renamed inode should exist"))
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest delete_file{};
    delete_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_file.path = rename.secondary_path;
    delete_file.object_id = renamed_inode->object_id;
    delete_file.generation = renamed_inode->xid == 0
        ? renamed_inode->object_id
        : renamed_inode->xid;
    apfsaccess::rw::MetadataStore::PayloadIdentity delete_identity{};
    ok &= Require(
        store.StageMutation(delete_file, &delete_identity) == apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "NamespaceReplayWalIdentity: identity-bound delete should stage");

    const auto delete_wal = run_root / "namespace-delete.wal";
    apfsaccess::rw::TransactionManager delete_tx(L"NamespaceReplayWalIdentity");
    delete_tx.SetVolumeIdentity(L"namespace-replay-wal-identity");
    delete_tx.SetJournalPath(delete_wal.wstring());
    apfsaccess::rw::TransactionManager::MutationIntent delete_intent{};
    delete_intent.kind = apfsaccess::rw::TransactionManager::MutationKind::Delete;
    delete_intent.path = delete_file.path;
    delete_intent.object_id = delete_identity.object_id;
    delete_intent.generation = delete_identity.generation;
    ok &= Require(delete_tx.Begin(), "NamespaceReplayWalIdentity: delete transaction should begin");
    ok &= Require(delete_tx.RecordMutation(delete_intent), "NamespaceReplayWalIdentity: delete intent should record");
    ok &= Require(delete_tx.Accept(), "NamespaceReplayWalIdentity: delete transaction should accept");

    std::vector<apfsaccess::rw::TransactionManager::AcceptedTransaction> accepted_delete;
    std::string delete_failure;
    ok &= Require(
        delete_tx.LoadAcceptedTransactionsSinceCleanup(accepted_delete, &delete_failure),
        "NamespaceReplayWalIdentity: accepted delete WAL should load");
    ok &= Require(
        accepted_delete.size() == 1 && accepted_delete.front().mutations.size() == 1,
        "NamespaceReplayWalIdentity: accepted delete WAL should contain one mutation");
    if (!accepted_delete.empty() && !accepted_delete.front().mutations.empty())
    {
        const auto& record = accepted_delete.front().mutations.front();
        ok &= Require(
            record.object_id == delete_identity.object_id &&
                record.parent_object_id == delete_identity.generation,
            "NamespaceReplayWalIdentity: delete WAL should retain staged object and generation");
    }

    return ok;
}
} // namespace

int main(int argc, char** argv)
{
    apfsaccess::rw::MetadataStore::VerifyAdoptedChangesForTest();
#if defined(_DEBUG)
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    SetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", L"1");

    bool ok = true;
    std::error_code ec;
    const auto unique_id = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto run_root = std::filesystem::temp_directory_path(ec) /
        ("ApfsAccessRwEngineConformance_" +
         std::to_string(GetCurrentProcessId()) +
         "_" +
         std::to_string(unique_id));
    if (ec)
    {
        std::cerr << "[FAIL] unable to access temporary directory for conformance tests" << std::endl;
        return 1;
    }

    std::filesystem::remove_all(run_root, ec);
    ec.clear();
    std::filesystem::create_directories(run_root, ec);
    if (ec)
    {
        std::cerr << "[FAIL] unable to create conformance run directory" << std::endl;
        return 1;
    }

    const auto run_selected = [&](std::string_view selector) -> bool
    {
        if (selector == "interleaved-rename-chain-coalesces-pending-mutations")
        {
            return TestInterleavedRenameChainsCoalescePendingMutationsConformance(run_root);
        }
        if (selector == "committed-same-size-resize-preserves-extents")
        {
            return TestCommittedSameSizeResizePreservesExtentsConformance(run_root);
        }
        if (selector == "pending-close-delay-classification")
        {
            return TestPendingCloseDelayClassificationConformance(run_root);
        }
        if (selector == "ephemeral-create-delete-releases-pending-allocation")
        {
            return TestEphemeralCreateDeleteConformance(run_root);
        }
        if (selector == "ephemeral-delete-uses-local-pending-allocation-erase")
        {
            return TestEphemeralDeleteUsesLocalPendingAllocationEraseConformance(run_root);
        }
        if (selector == "streaming-growth-uses-local-pending-allocation-resize")
        {
            return TestStreamingGrowthUsesReservedExtentSlackConformance(run_root);
        }
        if (selector == "long-streaming-write-keeps-pending-btree-indexes-stable")
        {
            return TestLongStreamingWriteKeepsPendingBtreeIndexesStableConformance(run_root);
        }
        if (selector == "adjacent-split-extents-use-one-payload-read")
        {
            return TestAdjacentSplitExtentsUseOnePayloadRangeProviderReadConformance(run_root);
        }
        if (selector == "prepared-payload-write-through-skips-committed-ranges")
        {
            return TestPreparedPayloadWriteThroughSkipsCommittedRangesConformance(run_root);
        }
        if (selector == "committed-in-body-overwrite-uses-written-range-only")
        {
            return TestCommittedInBodyOverwriteUsesWrittenRangeOnlyConformance(run_root);
        }
        if (selector == "partial-overwrite-followup-ownership")
        {
            return TestPartialOverwriteFollowupOwnershipConformance(run_root);
        }
        if (selector == "partial-overwrite-mid-multi-range-allocation-failure-rolls-back")
        {
            return TestPartialOverwriteMidMultiRangeAllocationFailureRollsBackConformance(run_root);
        }
        if (selector == "mutation-allocation-uses-local-working-free-undo")
        {
            return TestMutationAllocationUsesLocalWorkingFreeUndoConformance(run_root);
        }
        if (selector == "pending-validation-overlay-large-committed-state")
        {
            return TestPendingCommitValidationOverlaysLargeCommittedStateConformance(run_root);
        }
        if (selector == "commit-stage-hook-keeps-free-list-full-compare")
        {
            return TestCommitStageHookKeepsFreeListFullCompareConformance(run_root);
        }
        if (selector == "mutation-restore-dedupe-uses-hash-for-large-subtree-rename")
        {
            return TestMutationRestoreDedupeUsesHashForLargeSubtreeRenameConformance(run_root);
        }
        if (selector == "directory-subtree-rename-source-case-insensitive")
        {
            return TestDirectorySubtreeRenameMatchesSourceCaseInsensitivelyConformance(run_root);
        }
        if (selector == "pending-payload-directory-rename-uses-prefix-index")
        {
            return TestPendingPayloadDirectoryRenameUsesPrefixIndexConformance(run_root);
        }
        if (selector == "pending-payload-nested-file-delete-uses-exact-index")
        {
            return TestPendingPayloadNestedFileDeleteUsesExactIndexConformance(run_root);
        }
        if (selector == "committed-directory-link-index-avoids-full-rebuild")
        {
            return TestCommittedDirectoryLinkIndexAvoidsFullRebuildConformance(run_root);
        }
        if (selector == "apfs-name-policy")
        {
            return TestApfsNamePolicyConformance(run_root);
        }
        if (selector == "namespace-replay-identity-binding")
        {
            return TestNamespaceReplayIdentityBindingConformance(run_root);
        }
        if (selector == "namespace-replay-wal-identity-propagation")
        {
            return TestNamespaceReplayWalIdentityPropagationConformance(run_root);
        }
        if (selector == "committed-read-extent-snapshot-cache")
        {
            return TestCommittedReadExtentsConformance(run_root);
        }

        std::cerr << "[FAIL] unknown MetadataStoreConformanceTests selector: " << selector << std::endl;
        return false;
    };

    if (argc > 1)
    {
        bool selected_ok = true;
        for (int index = 1; index < argc; ++index)
        {
            selected_ok &= run_selected(argv[index] == nullptr ? std::string_view{} : std::string_view{argv[index]});
        }
        std::filesystem::remove_all(run_root, ec);
        if (!selected_ok)
        {
            return 1;
        }

        std::cout << "[PASS] MetadataStoreConformanceTests selected" << std::endl;
        return 0;
    }

    ok &= TestApfsNamePolicyConformance(run_root);
    ok &= TestNamespaceReplayIdentityBindingConformance(run_root);
    ok &= TestNamespaceReplayWalIdentityPropagationConformance(run_root);
    ok &= TestRenameReplaceConformance(run_root);
    ok &= TestDirectoryAndDeleteConformance(run_root);
    ok &= TestWorkingDirectoryIndexConformance(run_root);
    ok &= TestWorkingDirectoryChildIndexAvoidsSiblingScansConformance(run_root);
    ok &= TestDirectorySubtreeDeleteConformance(run_root);
    ok &= TestTruncateConformance(run_root);
    ok &= TestDirectorySubtreeRenameObjectMapConformance(run_root);
    ok &= TestDirectorySubtreeRenameChildIndexConformance(run_root);
    ok &= TestDirectorySubtreeRenameMatchesSourceCaseInsensitivelyConformance(run_root);
    ok &= TestPendingWriteDirectoryRenamePersistenceConformance(run_root);
    ok &= TestInterleavedRenameChainsCoalescePendingMutationsConformance(run_root);
    ok &= TestPendingPayloadByteEstimateTracksFinalSetFileSizeConformance(run_root);
    ok &= TestPendingPayloadByteEstimateTracksRepeatedSizeGrowthConformance(run_root);
    ok &= TestRepeatedSetFileSizeReusesPendingExtentConformance(run_root);
    ok &= TestCommittedSameSizeResizePreservesExtentsConformance(run_root);
    ok &= TestSetFileSizeZeroReleasesPendingPreallocationConformance(run_root);
    ok &= TestPendingPayloadByteEstimateTracksCachedRenameDeleteConformance(run_root);
    ok &= TestPendingPayloadFileDeleteAvoidsUnrelatedPathScanConformance(run_root);
    ok &= TestPendingPayloadFileRenameAvoidsUnrelatedPathScanConformance(run_root);
    ok &= TestPendingPayloadDirectoryRenameUsesPrefixIndexConformance(run_root);
    ok &= TestPendingPayloadNestedFileDeleteUsesExactIndexConformance(run_root);
    ok &= TestPendingPayloadSummaryDropsDirtyReplaceTargetConformance(run_root);
    ok &= TestPendingPayloadSummaryDropsDirtyCreateReplaceTargetConformance(run_root);
    ok &= TestPendingPayloadSummaryKeepsDirtyReplaceSourceConformance(run_root);
    ok &= TestPendingPayloadSummaryKeepsCaseOnlyReplaceRenameConformance(run_root);
    ok &= TestPendingCloseDelayClassificationConformance(run_root);
    ok &= TestFragmentedCommittedFileAllowsLaterUnrelatedMutationConformance(run_root);
    ok &= TestSequentialWriteBurstCoalescesPendingMetadataConformance(run_root);
    ok &= TestInterleavedSetBasicInfoCoalescesPendingMutationConformance(run_root);
    ok &= TestStreamingLargeCopyWithoutPreallocationCoalescesPendingMetadataConformance(run_root);
    ok &= TestLongStreamingWriteKeepsPendingBtreeIndexesStableConformance(run_root);
    ok &= TestSmallFilePendingWriteCoalescingAvoidsFirstWriteScansConformance(run_root);
    ok &= TestCommitSkipsDuplicatePostAllocationGraphValidationConformance(run_root);
    ok &= TestStreamingGrowthUsesReservedExtentSlackConformance(run_root);
    ok &= TestPendingStreamingTailDeleteReleasesReservedSlackConformance(run_root);
    ok &= TestPendingPreallocationWriteBurstReusesExtentsConformance(run_root);
    ok &= TestPayloadRangeProviderAvoidsWholeFileProviderConformance(run_root);
    ok &= TestAdjacentSplitExtentsUseOnePayloadRangeProviderReadConformance(run_root);
    ok &= TestExistingFileRewriteMaterializesCommittedBytesConformance(run_root);
    ok &= TestCommittedSpoolStyleWriteThenRenameConformance(run_root);
    ok &= TestPreparedPayloadWriteThroughSkipsCommittedRangesConformance(run_root);
    ok &= TestCommittedInBodyOverwriteUsesWrittenRangeOnlyConformance(run_root);
    ok &= TestPartialOverwriteFollowupOwnershipConformance(run_root);
    ok &= TestPartialOverwriteMidMultiRangeAllocationFailureRollsBackConformance(run_root);
    ok &= TestBtreeCanonicalizationConformance(run_root);
    ok &= TestExtentShapeTelemetryConformance(run_root);
    ok &= TestCommitRestoreDedupeAvoidsLinearScansConformance(run_root);
    ok &= TestMutationRestoreDedupeUsesHashForLargeSubtreeRenameConformance(run_root);
    ok &= TestCommittedDirectoryLinkIndexAvoidsFullRebuildConformance(run_root);
    ok &= TestPendingWriteCoalesceUsesNormalizedPathHintConformance(run_root);
    ok &= TestCommittedReadExtentsConformance(run_root);
    ok &= TestCommittedZeroReadExtentConformance(run_root);
    ok &= TestRecycleBinRestoreRenameConformance(run_root);
    ok &= TestObjectMapDeltaCanonicalizationConformance(run_root);
    ok &= TestObjectMapCheckpointHandlesManySmallFilesConformance(run_root);
    ok &= TestPendingCommitValidationOverlaysLargeCommittedStateConformance(run_root);
    ok &= TestEphemeralCreateDeleteConformance(run_root);
    ok &= TestEphemeralDeleteUsesLocalPendingAllocationEraseConformance(run_root);
    ok &= TestObjectIdMonotonicAllocationConformance(run_root);

    std::filesystem::remove_all(run_root, ec);
    if (!ok)
    {
        return 1;
    }

    std::cout << "[PASS] MetadataStoreConformanceTests" << std::endl;
    return 0;
}
