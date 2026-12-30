#include "WriteAheadLog.h"
#include "InodeMetadataPatch.h"
#include "CompressionRewrite.h"
#include "NativeVolumeRename.h"
#include "NativeSnapshotIntent.h"
#include "Sha256Digest.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <exception>
#include <fstream>
#include <iterator>
#include <limits>
#include <mutex>
#include <new>
#include <span>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <windows.h>
#include <bcrypt.h>

#undef CreateFile
#undef CreateDirectory

#pragma comment(lib, "bcrypt.lib")

namespace apfsaccess::rw
{
namespace
{
constexpr std::uint32_t kMagic = 0x574C4141; // AALW, little-endian on disk.
constexpr std::uint16_t kLegacyVersion = 1;
constexpr std::uint16_t kInlinePayloadVersion = 2;
constexpr std::uint16_t kUnlinkOutcomeVersion = 3;
constexpr std::uint16_t kLegacyHeaderSize = 148;
constexpr std::uint16_t kInlinePayloadHeaderSize = 152;
constexpr std::uint16_t kUnlinkOutcomeHeaderSize = 192;
constexpr std::size_t kChecksumOffset = 12;
constexpr std::size_t kMaxRecordBytes = 64u * 1024u * 1024u;
constexpr std::string_view kCompactionIntentTag = "apfsaccess-wal-compaction-intent-v1";
constexpr std::uint64_t kCompactionIntentNamespaceDurableFlag = 0x1;

std::uint64_t NextWriterLeaseGeneration()
{
    static std::atomic<std::uint64_t> next_generation{1};
    auto generation = next_generation.fetch_add(1, std::memory_order_relaxed);
    if (generation == 0)
    {
        generation = next_generation.fetch_add(1, std::memory_order_relaxed);
    }
    return generation;
}

template<class Buffer> void AppendU16(Buffer& buffer, std::uint16_t value)
{
    buffer.push_back(static_cast<std::uint8_t>(value & 0xffu));
    buffer.push_back(static_cast<std::uint8_t>((value >> 8u) & 0xffu));
}

template<class Buffer> void AppendU32(Buffer& buffer, std::uint32_t value)
{
    for (int shift = 0; shift < 32; shift += 8)
    {
        buffer.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffu));
    }
}

template<class Buffer> void AppendU64(Buffer& buffer, std::uint64_t value)
{
    for (int shift = 0; shift < 64; shift += 8)
    {
        buffer.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffu));
    }
}

std::uint16_t ReadU16(std::span<const std::uint8_t> buffer, std::size_t offset)
{
    return static_cast<std::uint16_t>(
        buffer[offset] |
        (static_cast<std::uint16_t>(buffer[offset + 1]) << 8u));
}

std::uint32_t ReadU32(std::span<const std::uint8_t> buffer, std::size_t offset)
{
    std::uint32_t value = 0;
    for (int shift = 0; shift < 32; shift += 8)
    {
        value |= static_cast<std::uint32_t>(buffer[offset++]) << shift;
    }
    return value;
}

std::uint64_t ReadU64(std::span<const std::uint8_t> buffer, std::size_t offset)
{
    std::uint64_t value = 0;
    for (int shift = 0; shift < 64; shift += 8)
    {
        value |= static_cast<std::uint64_t>(buffer[offset++]) << shift;
    }
    return value;
}

template<class Buffer> std::uint32_t ChecksumRecord(const Buffer& buffer)
{
    std::uint32_t hash = 2166136261u;
    for (std::size_t i = 0; i < buffer.size(); ++i)
    {
        const auto byte = buffer.size() >= 16 && i >= 12 && i < 16 ? std::uint8_t{0} : buffer[i];
        hash ^= byte;
        hash *= 16777619u;
    }
    return hash;
}

bool ComputeSha256(
    std::span<const std::byte> payload,
    std::array<std::uint8_t, WriteAheadLog::PayloadHashSize>& digest)
{
    return Sha256(payload, std::span(digest));
}

bool IsStrictUtf8(std::string_view value)
{
    if (value.empty() || value.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
    {
        return false;
    }
    return MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        value.data(),
        static_cast<int>(value.size()),
        nullptr,
        0) > 0;
}

bool InlinePayloadIsConsistentImpl(const WriteAheadLog::Record& record)
{
    if (record.operation == WriteAheadLog::OperationKind::CreateSnapshot || record.operation == WriteAheadLog::OperationKind::DeleteSnapshot)
    {
        NativeSnapshotIntent intent; std::array<std::uint8_t,32> digest{};
        return DecodeNativeSnapshotIntent(record.inline_payload, intent) &&
            intent.create == (record.operation == WriteAheadLog::OperationKind::CreateSnapshot) &&
            record.object_id == intent.scope.volume_oid && record.parent_object_id == intent.scope.checkpoint_xid + 1 &&
            record.payload_length == record.inline_payload.size() && record.path_utf8 == "\\" &&
            record.secondary_path_utf8.empty() && !record.flags && !record.unlink_outcome &&
            !record.logical_offset && !record.logical_length && !record.payload_offset && !record.payload_spool_id &&
            ComputeSha256(record.inline_payload,digest) && digest == record.payload_sha256;
    }
    if (record.operation == WriteAheadLog::OperationKind::SetVolumeQuotaReserve)
    {
        NativeVolumeQuotaReserve rename;
        std::array<std::uint8_t, 32> digest{};
        return DecodeNativeVolumeQuotaReserve(record.inline_payload, rename) &&
            record.object_id == rename.volume && record.parent_object_id == rename.checkpoint + 1 &&
            record.payload_length == record.inline_payload.size() && record.path_utf8 == "\\" &&
            record.secondary_path_utf8.empty() && !record.flags && !record.unlink_outcome &&
            !record.logical_offset && !record.logical_length && !record.payload_offset && !record.payload_spool_id &&
            ComputeSha256(record.inline_payload, digest) && digest == record.payload_sha256;
    }
    if (record.operation == WriteAheadLog::OperationKind::RenameVolume)
    {
        NativeVolumeRename rename;
        std::array<std::uint8_t, 32> digest{};
        return DecodeNativeVolumeRename(record.inline_payload, rename) &&
            record.object_id == rename.volume && record.parent_object_id == rename.checkpoint + 1 &&
            record.payload_length == record.inline_payload.size() && record.path_utf8 == "\\" &&
            record.secondary_path_utf8.empty() && !record.flags && !record.unlink_outcome &&
            !record.logical_offset && !record.logical_length && !record.payload_offset && !record.payload_spool_id &&
            ComputeSha256(record.inline_payload, digest) && digest == record.payload_sha256;
    }
    if (record.operation == WriteAheadLog::OperationKind::RewriteCompressedContent)
    {
        CompressionRewrite proof;
        std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> digest{};
        return DecodeCompressionRewrite(record.inline_payload, proof) &&
            record.object_id == proof.object && record.parent_object_id == proof.generation &&
            record.payload_length == record.inline_payload.size() &&
            !record.path_utf8.empty() && IsStrictUtf8(record.path_utf8) &&
            record.path_utf8.find('\0') == std::string::npos && record.secondary_path_utf8.empty() &&
            record.flags == 0 && !record.unlink_outcome && record.logical_offset == 0 &&
            record.logical_length == 0 && record.payload_offset == 0 && record.payload_spool_id == 0 &&
            ComputeSha256(record.inline_payload, digest) && digest == record.payload_sha256;
    }
    if (record.operation == WriteAheadLog::OperationKind::SetInodeMetadata)
    {
        InodeMetadataPatch patch{};
        std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> digest{};
        return record.payload_length == record.inline_payload.size() &&
            DecodeInodeMetadataPatch(record.inline_payload, patch) &&
            ComputeSha256(record.inline_payload, digest) && digest == record.payload_sha256;
    }
    if (record.operation == WriteAheadLog::OperationKind::SetExtendedAttribute)
    {
        if (record.inline_payload.size() > WriteAheadLog::MaxExtendedAttributePayloadBytes ||
            record.payload_length != record.inline_payload.size())
        {
            return false;
        }

        std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> digest{};
        return ComputeSha256(record.inline_payload, digest) && digest == record.payload_sha256;
    }
    if (record.inline_payload.empty())
    {
        return true;
    }
    if (record.inline_payload.size() > WriteAheadLog::MaxInlinePayloadBytes ||
        record.operation != WriteAheadLog::OperationKind::Write ||
        record.payload_length != record.inline_payload.size() ||
        record.logical_length != record.inline_payload.size())
    {
        return false;
    }

    std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> digest{};
    return ComputeSha256(record.inline_payload, digest) && digest == record.payload_sha256;
}

bool IsKnownOperation(WriteAheadLog::OperationKind operation)
{
    switch (operation)
    {
    case WriteAheadLog::OperationKind::CreateFile:
    case WriteAheadLog::OperationKind::CreateDirectory:
    case WriteAheadLog::OperationKind::Write:
    case WriteAheadLog::OperationKind::SetFileSize:
    case WriteAheadLog::OperationKind::Rename:
    case WriteAheadLog::OperationKind::Delete:
    case WriteAheadLog::OperationKind::SetBasicInfo:
    case WriteAheadLog::OperationKind::SetSymbolicLinkTarget:
    case WriteAheadLog::OperationKind::RemoveSymbolicLinkTarget:
    case WriteAheadLog::OperationKind::SetExtendedAttribute:
    case WriteAheadLog::OperationKind::RemoveExtendedAttribute:
    case WriteAheadLog::OperationKind::SetInodeMetadata:
    case WriteAheadLog::OperationKind::SetAllocationSize:
    case WriteAheadLog::OperationKind::RestoreDirectoryFromSymbolicLink:
    case WriteAheadLog::OperationKind::CreateSnapshot:
    case WriteAheadLog::OperationKind::DeleteSnapshot:
    case WriteAheadLog::OperationKind::SetVolumeQuotaReserve:
    case WriteAheadLog::OperationKind::RenameVolume:
    case WriteAheadLog::OperationKind::RewriteCompressedContent:
    case WriteAheadLog::OperationKind::TransactionMarker:
    case WriteAheadLog::OperationKind::CompactionIndex:
    case WriteAheadLog::OperationKind::DurabilityWatermark:
        return true;
    default:
        return false;
    }
}

bool ExtendedAttributeMutationIsConsistentImpl(const WriteAheadLog::Record& record)
{
    const bool set = record.operation == WriteAheadLog::OperationKind::SetExtendedAttribute;
    const bool remove = record.operation == WriteAheadLog::OperationKind::RemoveExtendedAttribute;
    if (!set && !remove)
    {
        return true;
    }

    const bool has_valid_name = !record.secondary_path_utf8.empty() &&
        record.secondary_path_utf8.size() <= WriteAheadLog::MaxExtendedAttributeNameBytes &&
        record.secondary_path_utf8.find('\0') == std::string::npos &&
        IsStrictUtf8(record.secondary_path_utf8);
    const bool has_valid_identity = record.object_id != 0 &&
        record.parent_object_id != 0 &&
        !record.path_utf8.empty() &&
        record.path_utf8.find('\0') == std::string::npos &&
        IsStrictUtf8(record.path_utf8);
    if (!has_valid_name || !has_valid_identity || record.unlink_outcome || record.flags != 0 ||
        record.payload_spool_id != 0 || record.payload_offset != 0 ||
        record.logical_offset != 0 || record.logical_length != 0)
    {
        return false;
    }

    if (set)
    {
        return InlinePayloadIsConsistentImpl(record);
    }

    return record.payload_length == 0 && record.inline_payload.empty() &&
        std::all_of(
            record.payload_sha256.begin(),
            record.payload_sha256.end(),
            [](std::uint8_t byte) { return byte == 0; });
}

bool AllocationSizeMutationIsConsistentImpl(const WriteAheadLog::Record& record)
{
    if (record.operation != WriteAheadLog::OperationKind::SetAllocationSize) return true;
    return record.object_id != 0 && record.parent_object_id != 0 &&
        record.logical_length <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()) &&
        !record.path_utf8.empty() && IsStrictUtf8(record.path_utf8) &&
        record.path_utf8.find('\0') == std::string::npos &&
        record.secondary_path_utf8.empty() && !record.unlink_outcome && record.flags == 0 &&
        record.logical_offset == 0 && record.payload_spool_id == 0 &&
        record.payload_offset == 0 && record.payload_length == 0 && record.inline_payload.empty() &&
        std::all_of(record.payload_sha256.begin(), record.payload_sha256.end(),
            [](std::uint8_t byte) { return byte == 0; });
}

bool DirectoryRestoreMutationIsConsistentImpl(const WriteAheadLog::Record& record)
{
    if (record.operation != WriteAheadLog::OperationKind::RestoreDirectoryFromSymbolicLink) return true;
    return record.object_id != 0 && record.parent_object_id != 0 &&
        IsStrictUtf8(record.path_utf8) && record.path_utf8.find('\0') == std::string::npos &&
        record.secondary_path_utf8.empty() && !record.unlink_outcome && record.flags == 0 &&
        record.logical_offset == 0 && record.logical_length == 0 &&
        record.payload_spool_id == 0 && record.payload_offset == 0 && record.payload_length == 0 &&
        record.inline_payload.empty() &&
        std::all_of(record.payload_sha256.begin(), record.payload_sha256.end(),
            [](std::uint8_t byte) { return byte == 0; });
}

bool InodeMetadataMutationIsConsistentImpl(const WriteAheadLog::Record& record)
{
    if (record.operation != WriteAheadLog::OperationKind::SetInodeMetadata) return true;
    return record.object_id != 0 && record.parent_object_id != 0 &&
        IsStrictUtf8(record.path_utf8) && record.path_utf8.find('\0') == std::string::npos &&
        record.secondary_path_utf8.empty() && !record.unlink_outcome && record.flags == 0 &&
        record.payload_spool_id == 0 && record.payload_offset == 0 &&
        record.logical_offset == 0 && record.logical_length == 0 &&
        InlinePayloadIsConsistentImpl(record);
}

bool UnlinkOutcomeIsConsistentImpl(const WriteAheadLog::Record& record)
{
    if (!record.unlink_outcome) return true;
    const auto& outcome = *record.unlink_outcome;
    return record.operation == WriteAheadLog::OperationKind::Delete &&
        outcome.object_id != 0 && outcome.object_id == record.object_id &&
        outcome.generation_before != 0 && outcome.generation_before == record.parent_object_id &&
        outcome.generation_after >= outcome.generation_before && outcome.parent_object_id != 0 &&
        outcome.links_before != 0 && outcome.links_after == outcome.links_before - 1 &&
        outcome.path_utf8 == record.path_utf8 && outcome.path_utf8.size() > 1 &&
        outcome.path_utf8.size() <= 65536 && outcome.path_utf8.front() == '\\' &&
        outcome.path_utf8.find('\0') == std::string::npos &&
        record.secondary_path_utf8.empty() && record.inline_payload.empty() && record.flags == 0 &&
        record.payload_spool_id == 0 && record.payload_offset == 0 && record.payload_length == 0 &&
        record.logical_offset == 0 && record.logical_length == 0 &&
        std::all_of(record.payload_sha256.begin(), record.payload_sha256.end(),
            [](std::uint8_t byte) { return byte == 0; });
}

using WalRegistry = std::unordered_map<std::wstring, std::unordered_set<WriteAheadLog*>>;

WalRegistry& GetWalRegistry()
{
    static WalRegistry registry;
    return registry;
}

std::mutex& GetWalRegistryMutex()
{
    static std::mutex mutex;
    return mutex;
}

std::wstring WalRegistryKey(const std::filesystem::path& path)
{
    if (path.empty())
    {
        return {};
    }

    std::error_code ec;
    auto normalized = std::filesystem::absolute(path, ec);
    if (ec)
    {
        normalized = path;
    }
    auto key = normalized.lexically_normal().wstring();
    if (!key.empty() && key.size() <= (std::numeric_limits<DWORD>::max)())
    {
        CharLowerBuffW(key.data(), static_cast<DWORD>(key.size()));
    }
    return key;
}

std::recursive_mutex& WalOperationMutex(const std::filesystem::path& path)
{
    constexpr std::size_t stripe_count = 64;
    static std::array<std::recursive_mutex, stripe_count> mutexes;
    // Every append asks for the same path again, and working out its key is slow.
    thread_local std::wstring last_path;
    thread_local std::recursive_mutex* last = nullptr;
    if (last && last_path == path.native()) return *last;
    auto& mutex = mutexes[std::hash<std::wstring>{}(WalRegistryKey(path)) % stripe_count];
    if (path.is_absolute())
    {
        last_path = path.native();
        last = &mutex;
    }
    return mutex;
}

std::string& WriterLeaseScope()
{
    static std::string scope;
    return scope;
}

std::wstring WriterLeaseName(std::string_view volume_identity)
{
    if (volume_identity.empty())
    {
        return {};
    }
    std::string scoped;
    if (!WriterLeaseScope().empty())
    {
        scoped = WriterLeaseScope() + '/' + std::string(volume_identity);
        volume_identity = scoped;
    }

    std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> digest{};
    const auto identity_bytes = std::as_bytes(std::span(volume_identity.data(), volume_identity.size()));
    if (!ComputeSha256(identity_bytes, digest))
    {
        return {};
    }

    constexpr wchar_t hex[] = L"0123456789abcdef";
    std::wstring name = LR"(\\.\pipe\ApfsAccess.WalWriter.)";
    name.reserve(name.size() + digest.size() * 2);
    for (const auto byte : digest)
    {
        name.push_back(hex[(byte >> 4u) & 0x0fu]);
        name.push_back(hex[byte & 0x0fu]);
    }
    return name;
}

bool TryGetPhysicalLinkCount(HANDLE handle, DWORD& link_count)
{
    BY_HANDLE_FILE_INFORMATION info{};
    if (handle == nullptr ||
        handle == INVALID_HANDLE_VALUE ||
        GetFileInformationByHandle(handle, &info) == FALSE)
    {
        return false;
    }
    link_count = info.nNumberOfLinks;
    return true;
}

bool TryGetPhysicalFileSize(HANDLE handle, std::uint64_t& size)
{
    FILE_STANDARD_INFO info{};
    if (handle == nullptr ||
        handle == INVALID_HANDLE_VALUE ||
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            &info,
            sizeof(info)) == FALSE ||
        info.EndOfFile.QuadPart < 0)
    {
        return false;
    }
    size = static_cast<std::uint64_t>(info.EndOfFile.QuadPart);
    return true;
}

bool HasSinglePhysicalLink(HANDLE handle)
{
    DWORD link_count = 0;
    return TryGetPhysicalLinkCount(handle, link_count) && link_count == 1;
}

struct PhysicalFileIdentity
{
    DWORD volume_serial = 0;
    std::uint64_t file_id = 0;
};

bool TryGetPhysicalFileIdentity(HANDLE handle, PhysicalFileIdentity& identity)
{
    BY_HANDLE_FILE_INFORMATION info{};
    if (handle == nullptr ||
        handle == INVALID_HANDLE_VALUE ||
        GetFileInformationByHandle(handle, &info) == FALSE)
    {
        return false;
    }
    identity.volume_serial = info.dwVolumeSerialNumber;
    identity.file_id =
        (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32u) |
        static_cast<std::uint64_t>(info.nFileIndexLow);
    return true;
}

bool IsRegularWalPathHandle(HANDLE handle)
{
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    return GetFileInformationByHandleEx(
               handle,
               FileAttributeTagInfo,
               &attributes,
               sizeof(attributes)) != FALSE &&
           (attributes.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0;
}

bool IsSafeWalPathHandle(HANDLE handle)
{
    return IsRegularWalPathHandle(handle) && HasSinglePhysicalLink(handle);
}

bool LockWholeFileExclusive(HANDLE handle)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    OVERLAPPED range{};
    return LockFileEx(
               handle,
               LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
               0,
               MAXDWORD,
               MAXDWORD,
               &range) != FALSE;
}

bool HasUnsupportedWalUncComponent(const std::filesystem::path& path)
{
    auto preferred = path;
    preferred.make_preferred();
    const auto& wide = preferred.native();
    if (!wide.starts_with(LR"(\\)") || wide.starts_with(LR"(\\?\)") ||
        wide.starts_with(LR"(\\.\)")) return false;
    for (const auto& component : preferred.relative_path())
    {
        if (component.has_root_path() || component.native().find(L':') != std::wstring::npos)
            return true;
    }
    return false;
}

std::filesystem::path NormalizeWalFilesystemPath(const std::filesystem::path& path)
{
    auto preferred = path;
    preferred.make_preferred();
    const auto& wide = preferred.native();
    if (!wide.starts_with(LR"(\\)") || wide.starts_with(LR"(\\?\)") ||
        wide.starts_with(LR"(\\.\)")) return path.lexically_normal();
    // Appending a drive-like UNC component can replace the accumulated path.
    if (HasUnsupportedWalUncComponent(preferred)) return path;

    const auto relative = preferred.relative_path();
    auto component = relative.begin();
    if (component == relative.end() || component->empty() || *component == L"." || *component == L"..")
        return path;
    const auto share = *component++;
    // C++ treats the share as relative; Win32's .. floor is server AND share.
    std::filesystem::path rooted_tail(L"\\");
    for (; component != relative.end(); ++component) rooted_tail /= *component;
    return preferred.root_path() / share / rooted_tail.lexically_normal().relative_path();
}

std::filesystem::path AbsoluteWalFilesystemPath(const std::filesystem::path& path, std::error_code& error)
{
    if (HasUnsupportedWalUncComponent(path))
    {
        error.clear();
        return path;
    }
    const auto absolute = std::filesystem::absolute(path, error);
    return error ? absolute : NormalizeWalFilesystemPath(absolute);
}

std::filesystem::path WalIoPath(const std::filesystem::path& path)
{
    if (HasUnsupportedWalUncComponent(path)) return path;
    const auto& original = path.native();
    if (original.size() < MAX_PATH - 12 || !path.is_absolute() ||
        original.starts_with(LR"(\\?\)") || original.starts_with(LR"(\\.\)") ||
        original.starts_with(LR"(\??\)")) return path;

    auto normalized = NormalizeWalFilesystemPath(path);
    normalized.make_preferred();
    const auto& wide = normalized.native();
    if (wide.starts_with(LR"(\\?\)") || wide.starts_with(LR"(\\.\)") ||
        wide.starts_with(LR"(\??\)")) return path;
    // Extended syntax must not turn Win32 trimmed/device names into different files.
    for (const auto& component : normalized.relative_path())
    {
        const auto name = component.wstring();
        if (name.empty()) continue;
        if (name.back() == L'.' || name.back() == L' ' || name.find(L':') != std::wstring::npos)
            return path;
        auto base = name.substr(0, name.find(L'.'));
        while (!base.empty() && base.back() == L' ') base.pop_back();
        if (_wcsicmp(base.c_str(), L"CON") == 0 || _wcsicmp(base.c_str(), L"PRN") == 0 ||
            _wcsicmp(base.c_str(), L"AUX") == 0 || _wcsicmp(base.c_str(), L"NUL") == 0 ||
            (base.size() == 4 &&
             (_wcsnicmp(base.c_str(), L"COM", 3) == 0 || _wcsnicmp(base.c_str(), L"LPT", 3) == 0) &&
             ((base[3] >= L'1' && base[3] <= L'9') || base[3] == 0xb9 || base[3] == 0xb2 || base[3] == 0xb3)))
            return path;
    }
    if (wide.size() >= 3 && wide[1] == L':' && wide[2] == L'\\')
        return std::filesystem::path(LR"(\\?\)" + wide);
    if (wide.starts_with(LR"(\\)"))
        return std::filesystem::path(LR"(\\?\UNC\)" + wide.substr(2));
    return path;
}

HANDLE OpenWalFile(const std::filesystem::path& path, DWORD access, DWORD sharing,
    LPSECURITY_ATTRIBUTES security, DWORD disposition, DWORD attributes, HANDLE template_file)
{
    return CreateFileW(WalIoPath(path).c_str(), access, sharing, security, disposition, attributes, template_file);
}

DWORD WalFileAttributes(const std::filesystem::path& path)
{
    return GetFileAttributesW(WalIoPath(path).c_str());
}

std::filesystem::path CompactionPredecessorGuardPath(
    const std::filesystem::path& wal_path,
    std::uint64_t file_id)
{
    auto path = wal_path;
    path += L".compact.predecessor.";
    path += std::to_wstring(file_id);
    return path;
}

std::filesystem::path CompactionIntentPath(const std::filesystem::path& wal_path)
{
    auto path = wal_path;
    path += L".compact.intent";
    return path;
}

std::filesystem::path UniqueSiblingPath(
    const std::filesystem::path& path,
    std::wstring_view suffix)
{
    static std::atomic<std::uint64_t> next_suffix{1};
    auto unique = path;
    unique += suffix;
    unique += L".";
    unique += std::to_wstring(GetCurrentProcessId());
    unique += L".";
    unique += std::to_wstring(next_suffix.fetch_add(1, std::memory_order_relaxed));
    return unique;
}

bool ParseCanonicalPositiveDecimal(
    std::wstring_view value,
    std::uint64_t maximum,
    std::uint64_t& parsed)
{
    if (value.empty() || value.front() == L'0')
    {
        return false;
    }
    parsed = 0;
    for (const auto character : value)
    {
        if (character < L'0' || character > L'9')
        {
            return false;
        }
        const auto digit = static_cast<std::uint64_t>(character - L'0');
        if (parsed > (maximum - digit) / 10u)
        {
            return false;
        }
        parsed = parsed * 10u + digit;
    }
    return parsed != 0;
}

bool HasExactNumericPairSuffix(
    std::wstring_view filename,
    std::wstring_view prefix)
{
    if (!filename.starts_with(prefix))
    {
        return false;
    }
    const auto suffix = filename.substr(prefix.size());
    const auto separator = suffix.find(L'.');
    std::uint64_t process_id = 0;
    std::uint64_t counter = 0;
    return separator != std::wstring_view::npos &&
           suffix.find(L'.', separator + 1) == std::wstring_view::npos &&
           ParseCanonicalPositiveDecimal(
               suffix.substr(0, separator),
               (std::numeric_limits<std::uint32_t>::max)(),
               process_id) &&
           ParseCanonicalPositiveDecimal(
               suffix.substr(separator + 1),
               (std::numeric_limits<std::uint64_t>::max)(),
               counter);
}

bool MarkOpenedFileForPosixDeletion(HANDLE handle)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    FILE_DISPOSITION_INFO_EX disposition{};
    disposition.Flags =
        FILE_DISPOSITION_FLAG_DELETE |
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
    return SetFileInformationByHandle(
               handle,
               FileDispositionInfoEx,
               &disposition,
               sizeof(disposition)) != FALSE;
}

bool SetOpenedFileDeletePending(HANDLE handle, bool delete_pending)
{
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = delete_pending ? TRUE : FALSE;
    return SetFileInformationByHandle(
               handle,
               FileDispositionInfo,
               &disposition,
               sizeof(disposition)) != FALSE;
}

bool DeleteOpenedFile(HANDLE& handle)
{
    if (!MarkOpenedFileForPosixDeletion(handle))
    {
        return false;
    }

    DWORD remaining_links = 0;
    const bool no_remaining_links =
        TryGetPhysicalLinkCount(handle, remaining_links) && remaining_links == 0;
    auto* closing = handle;
    handle = INVALID_HANDLE_VALUE;
    const bool closed = CloseHandle(closing) != FALSE;
    return no_remaining_links && closed;
}

bool FlushContainingDirectory(const std::filesystem::path& path)
{
    std::error_code ec;
    const auto absolute_path = AbsoluteWalFilesystemPath(path, ec);
    if (ec || absolute_path.parent_path().empty())
    {
        return false;
    }

    const auto parent_wide = absolute_path.parent_path().wstring();
    auto* directory = OpenWalFile(
        parent_wide.c_str(),
        GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (directory == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    FILE_ATTRIBUTE_TAG_INFO attributes{};
    const bool flushed =
        GetFileInformationByHandleEx(
            directory,
            FileAttributeTagInfo,
            &attributes,
            sizeof(attributes)) != FALSE &&
        (attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        FlushFileBuffers(directory) != FALSE;
    const bool closed = CloseHandle(directory) != FALSE;
    return flushed && closed;
}

bool DeleteOpenedFileDurably(HANDLE& handle, const std::filesystem::path& path)
{
    return DeleteOpenedFile(handle) && FlushContainingDirectory(path);
}

bool PathIsAbsent(const std::filesystem::path& path)
{
    const auto attributes = WalFileAttributes(path.wstring().c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES)
    {
        return false;
    }
    const auto error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

bool PathMatchesPhysicalFile(
    const std::filesystem::path& path,
    const PhysicalFileIdentity& expected,
    bool require_single_link)
{
    const auto wide_path = path.wstring();
    auto* handle = OpenWalFile(
        wide_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    PhysicalFileIdentity observed{};
    const bool matches =
        handle != INVALID_HANDLE_VALUE &&
        IsRegularWalPathHandle(handle) &&
        (!require_single_link || HasSinglePhysicalLink(handle)) &&
        TryGetPhysicalFileIdentity(handle, observed) &&
        observed.volume_serial == expected.volume_serial &&
        observed.file_id == expected.file_id;
    if (handle != INVALID_HANDLE_VALUE)
    {
        CloseHandle(handle);
    }
    return matches;
}

std::wstring WalRenameDestinationPath(const std::filesystem::path& destination)
{
    std::error_code ec;
    auto absolute_destination = AbsoluteWalFilesystemPath(destination, ec);
    if (ec)
    {
        return {};
    }
    auto destination_wide = WalIoPath(absolute_destination).wstring();
    if (destination_wide.starts_with(LR"(\\?\)"))
    {
        destination_wide.replace(0, 4, LR"(\??\)");
    }
    else if (destination_wide.starts_with(LR"(\\)"))
    {
        destination_wide = LR"(\??\UNC\)" + destination_wide.substr(2);
    }
    else if (!destination_wide.starts_with(LR"(\??\)"))
    {
        destination_wide.insert(0, LR"(\??\)");
    }
    return destination_wide;
}

bool RenameOpenedFileWithoutReplacing(
    HANDLE source_handle,
    const std::filesystem::path& destination)
{
    if (source_handle == nullptr || source_handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }
    const auto destination_wide = WalRenameDestinationPath(destination);
    if (destination_wide.empty()) return false;
    const auto destination_bytes = destination_wide.size() * sizeof(wchar_t);
    if (destination_bytes > (std::numeric_limits<DWORD>::max)())
    {
        return false;
    }

    const auto buffer_size = sizeof(FILE_RENAME_INFO) + destination_bytes;
    std::vector<std::uint8_t> buffer(buffer_size, 0);
    auto* rename_info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
    rename_info->Flags = FILE_RENAME_FLAG_POSIX_SEMANTICS;
    rename_info->RootDirectory = nullptr;
    rename_info->FileNameLength = static_cast<DWORD>(destination_bytes);
    std::memcpy(rename_info->FileName, destination_wide.data(), destination_bytes);
    const bool renamed = SetFileInformationByHandle(
                             source_handle,
                             FileRenameInfoEx,
                             rename_info,
                             static_cast<DWORD>(buffer.size())) != FALSE;
    return renamed;
}

bool WriteFileBytesDurably(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& bytes,
    HANDLE& handle,
    PhysicalFileIdentity& identity)
{
    handle = INVALID_HANDLE_VALUE;
    identity = {};
    if (bytes.empty() || bytes.size() > (std::numeric_limits<DWORD>::max)())
    {
        return false;
    }

    const auto wide_path = path.wstring();
    handle = OpenWalFile(
        wide_path.c_str(),
        GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    DWORD written = 0;
    const bool ok = WriteFile(
                        handle,
                        bytes.data(),
                        static_cast<DWORD>(bytes.size()),
                        &written,
                        nullptr) != FALSE &&
                    written == bytes.size() &&
                    FlushFileBuffers(handle) != FALSE &&
                    TryGetPhysicalFileIdentity(handle, identity) &&
                    IsSafeWalPathHandle(handle);
    if (!ok)
    {
        if (!DeleteOpenedFileDurably(handle, path) && handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
        return false;
    }
    return true;
}

bool WriteWalRecordsDurably(
    const std::filesystem::path& path,
    const std::vector<WriteAheadLog::Record>& records,
    HANDLE& handle,
    PhysicalFileIdentity& identity)
{
    handle = INVALID_HANDLE_VALUE;
    identity = {};
    const auto wide_path = path.wstring();
    handle = OpenWalFile(
        wide_path.c_str(),
        GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    bool ok = true;
    for (const auto& record : records)
    {
        const auto encoded = WriteAheadLog::EncodeForTest(record);
        if (encoded.empty())
        {
            ok = false;
            break;
        }

        const auto* cursor = encoded.data();
        auto remaining = encoded.size();
        while (remaining != 0)
        {
            const auto chunk_size = static_cast<DWORD>((std::min)(
                remaining,
                static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
            DWORD written = 0;
            if (WriteFile(handle, cursor, chunk_size, &written, nullptr) == FALSE ||
                written == 0)
            {
                ok = false;
                break;
            }
            cursor += written;
            remaining -= written;
        }
        if (!ok)
        {
            break;
        }
    }

    ok = ok &&
         TryGetPhysicalFileIdentity(handle, identity) &&
         IsSafeWalPathHandle(handle) &&
         FlushFileBuffers(handle) != FALSE;
    if (!ok)
    {
        if (!DeleteOpenedFileDurably(handle, path) && handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
        return false;
    }
    return true;
}

bool TruncateFileHandleDurably(HANDLE handle, std::uint64_t complete_prefix_bytes)
{
    if (handle == nullptr ||
        handle == INVALID_HANDLE_VALUE ||
        complete_prefix_bytes >
            static_cast<std::uint64_t>((std::numeric_limits<LONGLONG>::max)()))
    {
        return false;
    }

    LARGE_INTEGER end{};
    end.QuadPart = static_cast<LONGLONG>(complete_prefix_bytes);
    return SetFilePointerEx(handle, end, nullptr, FILE_BEGIN) != FALSE &&
           SetEndOfFile(handle) != FALSE &&
           FlushFileBuffers(handle) != FALSE;
}

bool IsStrictCompactionIntentRecord(
    const WriteAheadLog::Record& record,
    std::string_view expected_volume_identity)
{
    return record.volume_identity == expected_volume_identity &&
           record.transaction_id == 0 &&
           record.sequence == 0 &&
           record.operation == WriteAheadLog::OperationKind::CompactionIndex &&
           (record.state == WriteAheadLog::RecordState::Prepared ||
            record.state == WriteAheadLog::RecordState::PublishArmed ||
            record.state == WriteAheadLog::RecordState::Checkpointed ||
            record.state == WriteAheadLog::RecordState::CleanupArmed ||
            record.state == WriteAheadLog::RecordState::Cleaned) &&
           record.parent_object_id <= (std::numeric_limits<DWORD>::max)() &&
           record.payload_spool_id == 0 &&
           record.payload_offset == 0 &&
           record.payload_length == 0 &&
           (record.state == WriteAheadLog::RecordState::Prepared || record.logical_offset != 0) &&
           record.logical_length == 0 &&
            (record.flags == 0 ||
             (record.state == WriteAheadLog::RecordState::Cleaned &&
              record.flags == kCompactionIntentNamespaceDurableFlag)) &&
           std::all_of(
               record.payload_sha256.begin(),
               record.payload_sha256.end(),
               [](std::uint8_t byte) { return byte == 0; }) &&
           record.inline_payload.empty() &&
           record.path_utf8 == kCompactionIntentTag &&
           record.secondary_path_utf8.empty();
}

bool IsValidCompactionIntentTransition(
    const WriteAheadLog::Record& previous,
    const WriteAheadLog::Record& next)
{
    if (previous.volume_identity != next.volume_identity ||
        previous.object_id != next.object_id ||
        previous.parent_object_id != next.parent_object_id ||
        previous.logical_offset != next.logical_offset)
    {
        return false;
    }

    using State = WriteAheadLog::RecordState;
    if (previous.state == State::Prepared)
    {
        return next.state == State::PublishArmed ||
               next.state == State::Checkpointed;
    }
    if (previous.state == State::PublishArmed)
    {
        return next.state == State::Checkpointed;
    }
    if (previous.state == State::Checkpointed)
    {
        return next.state == State::CleanupArmed && next.flags == 0;
    }
    if (previous.state == State::CleanupArmed)
    {
        return next.state == State::Cleaned && next.flags == 0;
    }
    return previous.state == State::Cleaned &&
           previous.flags == 0 &&
           next.state == State::Cleaned &&
           next.flags == kCompactionIntentNamespaceDurableFlag;
}

bool IsStrictCompactionIntentHistory(
    const std::vector<WriteAheadLog::Record>& records,
    std::string_view expected_volume_identity)
{
    if (records.empty())
    {
        return false;
    }
    for (std::size_t index = 0; index < records.size(); ++index)
    {
        if (!IsStrictCompactionIntentRecord(records[index], expected_volume_identity) ||
            (index != 0 &&
             !IsValidCompactionIntentTransition(records[index - 1], records[index])))
        {
            return false;
        }
    }
    return true;
}

template<class Buffer> void StoreU32(Buffer& buffer, std::size_t offset, std::uint32_t value)
{
    for (int shift = 0; shift < 32; shift += 8)
    {
        buffer[offset++] = static_cast<std::uint8_t>((value >> shift) & 0xffu);
    }
}

bool FlushPathToDisk(const std::filesystem::path& path)
{
    const auto wide_path = path.wstring();
    HANDLE handle = OpenWalFile(
        wide_path.c_str(),
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    const bool ok = FlushFileBuffers(handle) != FALSE;
    CloseHandle(handle);
    return ok;
}

bool ReadFileBytes(const std::filesystem::path& path, std::vector<std::uint8_t>& bytes,
    std::uint64_t limit, bool& limited)
{
    limited = false;
    bytes.clear();
    std::ifstream input(WalIoPath(path), std::ios::binary);
    if (!input.good())
    {
        return false;
    }

    // In large pieces up to the end, also when the file grows meanwhile: byte by byte took seconds after a crash.
    for (constexpr std::size_t kPiece = 4u << 20; input.good();)
    {
        const auto size = bytes.size();
        bytes.resize(size + kPiece);
        input.read(reinterpret_cast<char*>(bytes.data() + size), static_cast<std::streamsize>(kPiece));
        bytes.resize(size + static_cast<std::size_t>(input.gcount()));
        if (bytes.size() > limit) { bytes.clear(); limited = true; return false; }
    }
    return input.eof() && !input.bad();
}

bool ReadPinnedIntentBytes(HANDLE handle, std::vector<std::uint8_t>& bytes,
    std::optional<std::uint64_t> expected_size = {})
{
    LARGE_INTEGER size{};
    LARGE_INTEGER original_position{};
    LARGE_INTEGER zero{};
    if (handle == nullptr ||
        handle == INVALID_HANDLE_VALUE ||
        GetFileSizeEx(handle, &size) == FALSE ||
        size.QuadPart < 0 ||
        static_cast<std::uint64_t>(size.QuadPart) > kMaxRecordBytes ||
        (expected_size && static_cast<std::uint64_t>(size.QuadPart) != *expected_size))
    {
        return false;
    }

    bytes.resize(static_cast<std::size_t>(size.QuadPart));
    if (SetFilePointerEx(handle, zero, &original_position, FILE_CURRENT) == FALSE ||
        SetFilePointerEx(handle, zero, nullptr, FILE_BEGIN) == FALSE) return false;
    auto* cursor = bytes.data();
    auto remaining = bytes.size();
    bool read_all = true;
    while (remaining != 0)
    {
        const auto chunk_size = static_cast<DWORD>((std::min)(
            remaining,
            static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
        DWORD bytes_read = 0;
        if (ReadFile(handle, cursor, chunk_size, &bytes_read, nullptr) == FALSE ||
            bytes_read == 0)
        {
            read_all = false;
            break;
        }
        cursor += bytes_read;
        remaining -= bytes_read;
    }
    const bool position_restored =
        SetFilePointerEx(handle, original_position, nullptr, FILE_BEGIN) != FALSE;
    return read_all && position_restored;
}

bool TruncateTornTail(const std::filesystem::path& path, std::size_t complete_prefix_bytes)
{
    std::error_code ec;
    std::filesystem::resize_file(WalIoPath(path), complete_prefix_bytes, ec);
    return !ec && FlushPathToDisk(path);
}

bool DecodeRecord(
    std::span<const std::uint8_t> bytes,
    std::size_t offset,
    std::size_t record_size,
    std::uint16_t version,
    const std::string& expected_volume_identity,
    WriteAheadLog::Record& record,
    WriteAheadLog::ReadStatus& status)
{
    const auto record_bytes = bytes.subspan(offset, record_size);

    const auto expected_checksum = ReadU32(record_bytes, kChecksumOffset);
    if (ChecksumRecord(record_bytes) != expected_checksum)
    {
        status = WriteAheadLog::ReadStatus::ChecksumMismatch;
        return false;
    }

    std::size_t cursor = 16;
    record.transaction_id = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.sequence = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.operation = static_cast<WriteAheadLog::OperationKind>(ReadU32(record_bytes, cursor));
    cursor += sizeof(std::uint32_t);
    record.state = static_cast<WriteAheadLog::RecordState>(ReadU32(record_bytes, cursor));
    cursor += sizeof(std::uint32_t);
    record.object_id = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.parent_object_id = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.payload_spool_id = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.payload_offset = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.payload_length = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.logical_offset = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.logical_length = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    record.flags = ReadU64(record_bytes, cursor);
    cursor += sizeof(std::uint64_t);
    const auto path_length = ReadU32(record_bytes, cursor);
    cursor += sizeof(std::uint32_t);
    const auto secondary_path_length = ReadU32(record_bytes, cursor);
    cursor += sizeof(std::uint32_t);
    const auto volume_identity_length = ReadU32(record_bytes, cursor);
    cursor += sizeof(std::uint32_t);
    std::uint32_t inline_payload_length = 0;
    std::uint32_t unlink_path_length = 0;
    record.unlink_outcome.reset();
    if (version == kInlinePayloadVersion)
    {
        inline_payload_length = ReadU32(record_bytes, cursor);
        cursor += sizeof(std::uint32_t);
        if (inline_payload_length > WriteAheadLog::MaxInlinePayloadBytes)
        {
            status = WriteAheadLog::ReadStatus::Corrupt;
            return false;
        }
    }
    else if (version == kUnlinkOutcomeVersion)
    {
        auto& outcome = record.unlink_outcome.emplace();
        outcome.object_id = ReadU64(record_bytes, cursor); cursor += 8;
        outcome.generation_before = ReadU64(record_bytes, cursor); cursor += 8;
        outcome.generation_after = ReadU64(record_bytes, cursor); cursor += 8;
        outcome.parent_object_id = ReadU64(record_bytes, cursor); cursor += 8;
        outcome.links_before = ReadU32(record_bytes, cursor); cursor += 4;
        outcome.links_after = ReadU32(record_bytes, cursor); cursor += 4;
        unlink_path_length = ReadU32(record_bytes, cursor); cursor += 4;
    }

    if (cursor + WriteAheadLog::PayloadHashSize > record_bytes.size())
    {
        status = WriteAheadLog::ReadStatus::Corrupt;
        return false;
    }
    std::copy_n(record_bytes.begin() + static_cast<std::ptrdiff_t>(cursor), WriteAheadLog::PayloadHashSize, record.payload_sha256.begin());
    cursor += WriteAheadLog::PayloadHashSize;

    const auto variable_bytes =
        static_cast<std::uint64_t>(path_length) +
        static_cast<std::uint64_t>(secondary_path_length) +
        static_cast<std::uint64_t>(volume_identity_length) +
        static_cast<std::uint64_t>(inline_payload_length) +
        static_cast<std::uint64_t>(unlink_path_length);
    if (variable_bytes > record_bytes.size() ||
        cursor + static_cast<std::size_t>(variable_bytes) != record_bytes.size())
    {
        status = WriteAheadLog::ReadStatus::Corrupt;
        return false;
    }

    record.path_utf8.assign(
        reinterpret_cast<const char*>(record_bytes.data() + cursor),
        path_length);
    cursor += path_length;
    record.secondary_path_utf8.assign(
        reinterpret_cast<const char*>(record_bytes.data() + cursor),
        secondary_path_length);
    cursor += secondary_path_length;
    record.volume_identity.assign(
        reinterpret_cast<const char*>(record_bytes.data() + cursor),
        volume_identity_length);
    cursor += volume_identity_length;
    record.inline_payload.assign(
        reinterpret_cast<const std::byte*>(record_bytes.data() + cursor),
        reinterpret_cast<const std::byte*>(record_bytes.data() + cursor + inline_payload_length));
    cursor += inline_payload_length;
    if (record.unlink_outcome)
    {
        record.unlink_outcome->path_utf8.assign(
            reinterpret_cast<const char*>(record_bytes.data() + cursor), unlink_path_length);
    }

    const bool extended_attribute_version_is_valid =
        (record.operation != WriteAheadLog::OperationKind::SetExtendedAttribute ||
            version == kInlinePayloadVersion) &&
        (record.operation != WriteAheadLog::OperationKind::RemoveExtendedAttribute ||
            version == kLegacyVersion);
    if (!IsKnownOperation(record.operation) || !extended_attribute_version_is_valid ||
        ((record.operation == WriteAheadLog::OperationKind::RewriteCompressedContent || record.operation == WriteAheadLog::OperationKind::SetVolumeQuotaReserve || record.operation == WriteAheadLog::OperationKind::RenameVolume || record.operation == WriteAheadLog::OperationKind::CreateSnapshot || record.operation == WriteAheadLog::OperationKind::DeleteSnapshot) && version != kInlinePayloadVersion) ||
        (record.operation == WriteAheadLog::OperationKind::SetInodeMetadata && version != kInlinePayloadVersion) ||
        !InlinePayloadIsConsistentImpl(record) ||
        !ExtendedAttributeMutationIsConsistentImpl(record) ||
        !InodeMetadataMutationIsConsistentImpl(record) ||
        !AllocationSizeMutationIsConsistentImpl(record) ||
        !DirectoryRestoreMutationIsConsistentImpl(record) ||
        !UnlinkOutcomeIsConsistentImpl(record))
    {
        status = WriteAheadLog::ReadStatus::Corrupt;
        return false;
    }

    if (!expected_volume_identity.empty() && record.volume_identity != expected_volume_identity)
    {
        status = WriteAheadLog::ReadStatus::VolumeMismatch;
        return false;
    }

    status = WriteAheadLog::ReadStatus::Ok;
    return true;
}

bool IsProtectedWalPrefix(std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view magic = "\xe4" "APFSWAL";
    const auto prefix = (std::min)(magic.size(), bytes.size());
    return prefix && std::memcmp(bytes.data(), magic.data(), prefix) == 0;
}

struct WalFrameHeader
{
    std::uint16_t version = 0;
    std::uint32_t bytes = 0;
};

WriteAheadLog::ReadStatus DecodeWalFrameHeader(
    std::span<const std::uint8_t> bytes, WalFrameHeader& frame)
{
    using Status = WriteAheadLog::ReadStatus;
    if (bytes.size() < 12 || ReadU32(bytes, 0) != kMagic) return Status::Corrupt;
    frame.version = ReadU16(bytes, 4);
    if (frame.version != kLegacyVersion && frame.version != kInlinePayloadVersion &&
        frame.version != kUnlinkOutcomeVersion) return Status::VersionMismatch;
    const auto expected = frame.version == kUnlinkOutcomeVersion ? kUnlinkOutcomeHeaderSize :
        frame.version == kInlinePayloadVersion ? kInlinePayloadHeaderSize : kLegacyHeaderSize;
    frame.bytes = ReadU32(bytes, 8);
    return ReadU16(bytes, 6) == expected && frame.bytes >= expected && frame.bytes <= kMaxRecordBytes
        ? Status::Ok : Status::Corrupt;
}

// After a power loss Windows can leave a file at its new length with zeros where the last
// appends never reached the disk. That is a cut-off end, not damage: the bad record is the
// last thing in the file and the file stops in zeros. Anything written after it is damage.
bool EndsInUnwrittenSpace(std::span<const std::uint8_t> bytes, std::size_t cursor)
{
    constexpr std::size_t kMinimumGap = 64;
    const auto rest = bytes.subspan(cursor);
    std::size_t written = rest.size();
    while (written != 0 && rest[written - 1] == 0) --written;
    if (written == 0) return true;
    if (rest.size() < kMinimumGap || rest.size() - written < kMinimumGap) return false;
    if (written < 12) return true; // not even one frame header reached the disk
    WalFrameHeader frame;
    return DecodeWalFrameHeader(rest.first(12), frame) == WriteAheadLog::ReadStatus::Ok &&
        written < frame.bytes;
}

// A power loss can also lose a block in the middle of what was appended since the last flush
// while newer records reached the disk. Accepted markers say how far the journal was flushed when
// they were written: one behind the gap that does not claim the gap proves a cut-off end. A later
// record that builds on the gap, or no such marker at all, leaves it damage.
bool GapWasNeverFlushed(const std::vector<std::uint8_t>& bytes, std::size_t cursor,
    const std::string& expected_volume_identity, std::uint64_t last_sequence)
{
    std::array<std::uint8_t, 4> magic{};
    for (std::size_t n = 0; n < magic.size(); ++n) magic[n] = static_cast<std::uint8_t>(kMagic >> (8 * n));
    bool proven = false;
    for (std::size_t at = cursor + 1; at < bytes.size();)
    {
        const auto found = std::search(bytes.begin() + static_cast<std::ptrdiff_t>(at), bytes.end(), magic.begin(), magic.end());
        at = static_cast<std::size_t>(found - bytes.begin());
        if (bytes.size() - at < kLegacyHeaderSize) break;
        WalFrameHeader frame;
        WriteAheadLog::Record record{};
        auto status = WriteAheadLog::ReadStatus::Ok;
        if (DecodeWalFrameHeader(std::span(bytes).subspan(at, 12), frame) != WriteAheadLog::ReadStatus::Ok ||
            frame.bytes > bytes.size() - at ||
            !DecodeRecord(bytes, at, frame.bytes, frame.version, expected_volume_identity, record, status))
        {
            ++at;
            continue;
        }
        at += frame.bytes;
        if (record.sequence <= last_sequence) return false;
        if (record.operation == WriteAheadLog::OperationKind::DurabilityWatermark) return false;
        if (record.operation != WriteAheadLog::OperationKind::TransactionMarker) continue;
        if (record.state == WriteAheadLog::RecordState::Checkpointed) return false;
        if (record.state != WriteAheadLog::RecordState::Accepted) continue;
        if (record.logical_offset == 0 || record.logical_offset - 1 > last_sequence) return false;
        proven = true;
    }
    return proven;
}

WriteAheadLog::ReadResult DecodeWalBytes(
    const std::vector<std::uint8_t>& bytes,
    const std::string& expected_volume_identity,
    std::uint64_t* complete_prefix_bytes,
    WalReadLimits limits = {})
{
    WriteAheadLog::ReadResult result{};
    if (complete_prefix_bytes != nullptr)
    {
        *complete_prefix_bytes = 0;
    }
    if (bytes.size() > limits.bytes)
    {
        result.status = WriteAheadLog::ReadStatus::ResourceLimit;
        return result;
    }

    std::size_t cursor = 0;
    while (cursor < bytes.size())
    {
        // A protected anchor is shorter than a legacy header. Detect its domain
        // BEFORE legacy torn-tail handling, including a partially written magic.
        if (IsProtectedWalPrefix(std::span(bytes).subspan(cursor)))
        {
            result.status = WriteAheadLog::ReadStatus::VersionMismatch;
            result.records.clear();
            return result;
        }
        if (result.records.size() >= limits.records)
        {
            result.records.clear();
            result.status = WriteAheadLog::ReadStatus::ResourceLimit;
            return result;
        }
        if (bytes.size() - cursor < kLegacyHeaderSize)
        {
            result.recovered_torn_tail = true;
            if (complete_prefix_bytes != nullptr)
            {
                *complete_prefix_bytes = static_cast<std::uint64_t>(cursor);
            }
            return result;
        }

        WalFrameHeader frame;
        const auto frame_status = DecodeWalFrameHeader(std::span(bytes).subspan(cursor, 12), frame);
        const auto cut_off = [&]
        {
            return EndsInUnwrittenSpace(bytes, cursor) || GapWasNeverFlushed(bytes, cursor, expected_volume_identity,
                result.records.empty() ? 0 : result.records.back().sequence);
        };
        const bool unwritten = frame_status != WriteAheadLog::ReadStatus::Ok && cut_off();
        if (frame_status != WriteAheadLog::ReadStatus::Ok && !unwritten)
        {
            result.status = frame_status;
            return result;
        }
        if (unwritten || bytes.size() - cursor < frame.bytes)
        {
            result.recovered_torn_tail = true;
            if (complete_prefix_bytes != nullptr)
            {
                *complete_prefix_bytes = static_cast<std::uint64_t>(cursor);
            }
            return result;
        }

        WriteAheadLog::Record record{};
        WriteAheadLog::ReadStatus record_status = WriteAheadLog::ReadStatus::Ok;
        if (!DecodeRecord(
                bytes,
                cursor,
                frame.bytes,
                frame.version,
                expected_volume_identity,
                record,
                record_status))
        {
            if (record_status == WriteAheadLog::ReadStatus::ChecksumMismatch && cut_off())
            {
                result.recovered_torn_tail = true;
                if (complete_prefix_bytes != nullptr) *complete_prefix_bytes = static_cast<std::uint64_t>(cursor);
                return result;
            }
            result.status = record_status;
            return result;
        }
        result.records.push_back(std::move(record));
        cursor += frame.bytes;
    }

    if (complete_prefix_bytes != nullptr)
    {
        *complete_prefix_bytes = static_cast<std::uint64_t>(cursor);
    }
    return result;
}

} // namespace

// Pure observations for focused tests; no filesystem access or public header API.
std::array<std::wstring, 4> InspectWalPathsForTest(
    const std::filesystem::path& path, std::string_view volume_identity)
{
    return {WalIoPath(path).wstring(), WalRenameDestinationPath(path),
        WalRegistryKey(path), WriterLeaseName(volume_identity)};
}

WriteAheadLog::WriteAheadLog(Options options)
    : options_(std::move(options))
{
    RegisterPath();
}

WriteAheadLog::~WriteAheadLog()
{
    flush_payload_ = nullptr;
    held_.clear();
    UnregisterPath();
    (void)CloseAppendHandle();
}

void WriteAheadLog::Reconfigure(Options options)
{
    auto reconfigure = [&]()
    {
        UnregisterPath();
        (void)CloseAppendHandle();
        options_ = std::move(options);
        RegisterPath();
    };
    auto& current_mutex = WalOperationMutex(options_.path);
    auto& next_mutex = WalOperationMutex(options.path);
    if (&current_mutex == &next_mutex)
    {
        std::lock_guard<std::recursive_mutex> operation_lock(current_mutex);
        reconfigure();
    }
    else
    {
        std::scoped_lock operation_lock(current_mutex, next_mutex);
        reconfigure();
    }
}

void WriteAheadLog::RegisterPath()
{
    registered_path_ = WalRegistryKey(options_.path);
    if (registered_path_.empty())
    {
        return;
    }

    std::lock_guard<std::mutex> lock(GetWalRegistryMutex());
    GetWalRegistry()[registered_path_].insert(this);
}

void WriteAheadLog::UnregisterPath() noexcept
{
    if (registered_path_.empty())
    {
        return;
    }

    std::lock_guard<std::mutex> lock(GetWalRegistryMutex());
    const auto found = GetWalRegistry().find(registered_path_);
    if (found != GetWalRegistry().end())
    {
        found->second.erase(this);
        if (found->second.empty())
        {
            GetWalRegistry().erase(found);
        }
    }
    registered_path_.clear();
}

bool WriteAheadLog::TryTransferRegisteredHandlesForPath(
    const std::filesystem::path& path,
    const WriteAheadLog* successor)
{
    const auto key = WalRegistryKey(path);
    if (key.empty() || successor == nullptr || successor->append_handle_ != nullptr || successor->writer_lease_handle_ != nullptr)
    {
        return false;
    }

    std::lock_guard<std::mutex> lock(GetWalRegistryMutex());
    const auto found = GetWalRegistry().find(key);
    if (found == GetWalRegistry().end())
    {
        return false;
    }
    for (auto* owner : found->second)
    {
        if (owner == nullptr || owner == successor ||
            owner->append_handle_ == nullptr || owner->writer_lease_handle_ == nullptr ||
            owner->options_.volume_identity != successor->options_.volume_identity || !owner->WriteHeld())
        {
            continue;
        }

        PhysicalFileIdentity identity{};
        if (!IsSafeWalPathHandle(static_cast<HANDLE>(owner->append_handle_)) ||
            !TryGetPhysicalFileIdentity(static_cast<HANDLE>(owner->append_handle_), identity) ||
            !PathMatchesPhysicalFile(path, identity, true))
        {
            continue;
        }

        successor->append_handle_ = owner->append_handle_;
        successor->writer_lease_handle_ = owner->writer_lease_handle_;
        successor->writer_lease_name_ = std::move(owner->writer_lease_name_);
        successor->append_handle_size_ = owner->append_handle_size_;
        successor->append_handle_size_known_ = owner->append_handle_size_known_;
        ++successor->append_handle_open_count_;
        successor->writer_lease_generation_ = NextWriterLeaseGeneration();

        owner->append_handle_ = nullptr;
        owner->writer_lease_handle_ = nullptr;
        owner->append_handle_size_ = 0;
        owner->append_handle_size_known_ = false;
        owner->writer_lease_generation_ = 0;
        owner->writer_lease_name_.clear();
        return true;
    }
    return false;
}

bool WriteAheadLog::EnsureAppendHandle(
    bool resolve_compaction_intent,
    bool allow_create) const
{
    if (append_handle_ != nullptr)
    {
        return writer_lease_handle_ != nullptr;
    }
    if (!EnsureWriterLease())
    {
        return false;
    }

    const auto wide_path = options_.path.wstring();
    const auto intent_wide = CompactionIntentPath(options_.path).wstring();
    const auto intent_attributes = WalFileAttributes(intent_wide.c_str());
    const bool pending_compaction_intent = intent_attributes != INVALID_FILE_ATTRIBUTES;
    if (!pending_compaction_intent)
    {
        const auto intent_error = GetLastError();
        if (intent_error != ERROR_FILE_NOT_FOUND && intent_error != ERROR_PATH_NOT_FOUND)
        {
            (void)CloseWriterLeaseHandle();
            return false;
        }
    }
    HANDLE handle = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3 && handle == INVALID_HANDLE_VALUE; ++attempt)
    {
        auto* path_guard = OpenWalFile(
            wide_path.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (path_guard != INVALID_HANDLE_VALUE)
        {
            PhysicalFileIdentity guarded_identity{};
            if (!(pending_compaction_intent
                      ? IsRegularWalPathHandle(path_guard)
                      : IsSafeWalPathHandle(path_guard)) ||
                !TryGetPhysicalFileIdentity(path_guard, guarded_identity))
            {
                CloseHandle(path_guard);
                (void)CloseWriterLeaseHandle();
                return false;
            }

            const auto existing = ReadAllInternal(
                options_.path,
                options_.volume_identity,
                false,
                nullptr);
            if (existing.status != ReadStatus::Ok)
            {
                CloseHandle(path_guard);
                // Keep the volume writer lease while invalid WAL evidence is quarantined.
                (void)CloseAppendFileHandle();
                return false;
            }

            const auto append_share_mode =
                pending_compaction_intent && resolve_compaction_intent
                    ? FILE_SHARE_READ | FILE_SHARE_DELETE
                    : FILE_SHARE_READ;
            handle = OpenWalFile(
                wide_path.c_str(),
                GENERIC_WRITE,
                append_share_mode,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                nullptr);
            PhysicalFileIdentity opened_identity{};
            const bool stable_path =
                handle != INVALID_HANDLE_VALUE &&
                TryGetPhysicalFileIdentity(handle, opened_identity) &&
                opened_identity.volume_serial == guarded_identity.volume_serial &&
                opened_identity.file_id == guarded_identity.file_id;
            CloseHandle(path_guard);
            if (!stable_path ||
                !(pending_compaction_intent
                      ? IsRegularWalPathHandle(handle)
                      : HasSinglePhysicalLink(handle)))
            {
                if (handle != INVALID_HANDLE_VALUE)
                {
                    CloseHandle(handle);
                }
                (void)CloseWriterLeaseHandle();
                return false;
            }
            break;
        }

        const auto guard_error = GetLastError();
        if (guard_error != ERROR_FILE_NOT_FOUND && guard_error != ERROR_PATH_NOT_FOUND)
        {
            (void)CloseWriterLeaseHandle();
            return false;
        }
        if (pending_compaction_intent)
        {
            if (attempt == 0 && RestoreMissingCanonicalForPublishArmedIntent())
            {
                continue;
            }
            (void)CloseWriterLeaseHandle();
            return false;
        }
        if (!allow_create)
        {
            (void)CloseWriterLeaseHandle();
            return false;
        }

        handle = OpenWalFile(
            wide_path.c_str(),
            GENERIC_WRITE,
            FILE_SHARE_READ,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr);
        if (handle == INVALID_HANDLE_VALUE)
        {
            const auto create_error = GetLastError();
            if (create_error != ERROR_FILE_EXISTS && create_error != ERROR_ALREADY_EXISTS)
            {
                (void)CloseWriterLeaseHandle();
                return false;
            }
        }
    }
    if (handle == INVALID_HANDLE_VALUE)
    {
        (void)CloseWriterLeaseHandle();
        return false;
    }

    LARGE_INTEGER end{};
    if (!SetFilePointerEx(handle, {}, &end, FILE_END))
    {
        CloseHandle(handle);
        (void)CloseWriterLeaseHandle();
        return false;
    }
    if (!(pending_compaction_intent
              ? IsRegularWalPathHandle(handle)
              : HasSinglePhysicalLink(handle)))
    {
        CloseHandle(handle);
        (void)CloseWriterLeaseHandle();
        return false;
    }

    append_handle_ = handle;
    append_handle_size_ = static_cast<std::uint64_t>(end.QuadPart);
    append_handle_size_known_ = true;
    ++append_handle_open_count_;
    // A competing RID can obtain its own pipe lease. Namespace cleanup therefore
    // also requires ownership of the validated canonical file's write handle.
    if (!CleanupPreIntentCompactionOrphans())
    {
        (void)CloseAppendHandle();
        return false;
    }
    if (resolve_compaction_intent && !ResolvePendingCompactionIntent())
    {
        (void)CloseAppendHandle();
        return false;
    }
    if (resolve_compaction_intent && pending_compaction_intent)
    {
        if (!CloseAppendFileHandle())
        {
            (void)CloseWriterLeaseHandle();
            return false;
        }
        const bool reopened = EnsureAppendHandle(false, allow_create);
        if (!reopened ||
            append_handle_ == nullptr ||
            !IsSafeWalPathHandle(static_cast<HANDLE>(append_handle_)))
        {
            (void)CloseAppendHandle();
            return false;
        }
        return true;
    }
    return !resolve_compaction_intent || IsSafeWalPathHandle(handle);
}

bool WriteAheadLog::EnsureWriterLease() const
{
    if (writer_lease_handle_ != nullptr)
    {
        return true;
    }

    writer_lease_name_ = WriterLeaseName(options_.volume_identity);
    if (writer_lease_name_.empty())
    {
        return false;
    }

    auto* handle = CreateNamedPipeW(
        writer_lease_name_.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        sizeof(std::uint64_t),
        sizeof(std::uint64_t),
        0,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE)
    {
        writer_lease_name_.clear();
        return false;
    }

    writer_lease_handle_ = handle;
    writer_lease_generation_ = NextWriterLeaseGeneration();
    return true;
}

bool WriteAheadLog::CloseAppendFileHandle() const noexcept
{
    if (append_handle_ == nullptr)
    {
        return true;
    }

    const bool written = WriteHeld();
    auto* handle = static_cast<HANDLE>(append_handle_);
    append_handle_ = nullptr;
    if (!written)
    {
        held_.clear();
        held_batches_ = 0;
    }
    append_handle_size_ = 0;
    append_handle_size_known_ = false;
    return CloseHandle(handle) != FALSE && written;
}

bool WriteAheadLog::CloseWriterLeaseHandle() const noexcept
{
    if (writer_lease_handle_ == nullptr)
    {
        writer_lease_generation_ = 0;
        return true;
    }

    auto* handle = static_cast<HANDLE>(writer_lease_handle_);
    writer_lease_handle_ = nullptr;
    writer_lease_generation_ = 0;
    const bool closed = CloseHandle(handle) != FALSE;
    writer_lease_name_.clear();
    return closed;
}

bool WriteAheadLog::CloseAppendHandle() const noexcept
{
    const bool append_closed = CloseAppendFileHandle();
    const bool lease_closed = CloseWriterLeaseHandle();
    return append_closed && lease_closed;
}

bool WriteAheadLog::PersistCompactionIntent(
    std::uint32_t volume_serial,
    std::uint64_t file_id,
    RecordState state,
    std::uint64_t replacement_file_id,
    bool* bytes_may_have_persisted,
    bool namespace_durable) const
{
    validated_open_count_ = 0;
    if (bytes_may_have_persisted != nullptr)
    {
        *bytes_may_have_persisted = false;
    }
    if (namespace_durable && state != RecordState::Cleaned)
    {
        return false;
    }

    Record intent{};
    intent.volume_identity = options_.volume_identity;
    intent.operation = OperationKind::CompactionIndex;
    intent.state = state;
    intent.object_id = file_id;
    intent.parent_object_id = volume_serial;
    intent.logical_offset = replacement_file_id;
    intent.flags = namespace_durable ? kCompactionIntentNamespaceDurableFlag : 0;
    intent.path_utf8 = kCompactionIntentTag;

    const auto encoded = EncodeForTest(intent);
    if (encoded.empty())
    {
        return false;
    }

    const auto intent_path = CompactionIntentPath(options_.path);
    const auto intent_wide = intent_path.wstring();
    auto* existing_handle = OpenWalFile(
        intent_wide.c_str(),
        GENERIC_READ | GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
        nullptr);
    if (existing_handle != INVALID_HANDLE_VALUE)
    {
        PhysicalFileIdentity existing_identity{};
        Record previous{};
        const bool existing_is_safe =
            LockWholeFileExclusive(existing_handle) &&
            IsSafeWalPathHandle(existing_handle) &&
            TryGetPhysicalFileIdentity(existing_handle, existing_identity) &&
            ReadLatestCompactionIntent(
                existing_handle,
                existing_identity.volume_serial,
                existing_identity.file_id,
                previous) &&
            PathMatchesPhysicalFile(intent_path, existing_identity, true);
        if (!existing_is_safe)
        {
            CloseHandle(existing_handle);
            return false;
        }

        const bool already_persisted =
            previous.volume_identity == intent.volume_identity &&
            previous.object_id == intent.object_id &&
            previous.parent_object_id == intent.parent_object_id &&
            previous.logical_offset == intent.logical_offset &&
            previous.state == intent.state &&
            previous.flags == intent.flags;
        if (already_persisted)
        {
            return CloseHandle(existing_handle) != FALSE;
        }
        if (!IsValidCompactionIntentTransition(previous, intent) ||
            (fault_injection_hook_ &&
             fault_injection_hook_("compact-intent-state-append-handoff")) ||
            !PathMatchesPhysicalFile(intent_path, existing_identity, true))
        {
            CloseHandle(existing_handle);
            return false;
        }

        LARGE_INTEGER end{};
        bool write_started = false;
        bool written = SetFilePointerEx(existing_handle, end, nullptr, FILE_END) != FALSE;
        const auto* cursor = encoded.data();
        auto remaining = encoded.size();
        while (written && remaining != 0)
        {
            const auto chunk_size = static_cast<DWORD>((std::min)(
                remaining,
                static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
            DWORD chunk_written = 0;
            if (WriteFile(
                    existing_handle,
                    cursor,
                    chunk_size,
                    &chunk_written,
                    nullptr) == FALSE ||
                chunk_written == 0)
            {
                written = false;
                break;
            }
            write_started = true;
            cursor += chunk_written;
            remaining -= chunk_written;
        }
        const bool injected_ambiguous_append =
            written &&
            fault_injection_hook_ &&
            fault_injection_hook_("compact-intent-state-append-ambiguous");
        const bool flushed =
            written &&
            !injected_ambiguous_append &&
            FlushFileBuffers(existing_handle) != FALSE;
        const bool identity_retained =
            PathMatchesPhysicalFile(intent_path, existing_identity, true);
        const bool closed = CloseHandle(existing_handle) != FALSE;
        if ((!written || !flushed || !identity_retained || !closed) &&
            bytes_may_have_persisted != nullptr)
        {
            *bytes_may_have_persisted = write_started;
        }
        return written && flushed && identity_retained && closed;
    }
    const auto existing_error = GetLastError();
    if (existing_error != ERROR_FILE_NOT_FOUND && existing_error != ERROR_PATH_NOT_FOUND)
    {
        return false;
    }

    const auto temp_path = UniqueSiblingPath(intent_path, L".tmp");
    HANDLE temp_handle = INVALID_HANDLE_VALUE;
    PhysicalFileIdentity temp_identity{};
    if (!WriteFileBytesDurably(temp_path, encoded, temp_handle, temp_identity))
    {
        return false;
    }

    const bool injected_publication_handoff =
        fault_injection_hook_ &&
        fault_injection_hook_("compact-intent-publication-handoff");
    const bool moved =
        !injected_publication_handoff &&
        RenameOpenedFileWithoutReplacing(temp_handle, intent_path);
    const bool injected_ambiguous_publication =
        moved && fault_injection_hook_ &&
        fault_injection_hook_("compact-intent-publish-ambiguous");
    const bool intent_directory_flushed =
        moved &&
        !injected_ambiguous_publication &&
        !(fault_injection_hook_ &&
          fault_injection_hook_("compact-intent-directory-flush")) &&
        FlushContainingDirectory(intent_path);
    if (!moved || injected_ambiguous_publication || !intent_directory_flushed)
    {
        const bool published = PathMatchesPhysicalFile(intent_path, temp_identity, true);
        const bool source_retained = PathMatchesPhysicalFile(temp_path, temp_identity, true);
        bool source_removed = false;
        if (published)
        {
            source_removed = CloseHandle(temp_handle) != FALSE;
            temp_handle = INVALID_HANDLE_VALUE;
        }
        else if (source_retained)
        {
            source_removed = DeleteOpenedFileDurably(temp_handle, temp_path);
        }
        else if (temp_handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(temp_handle);
            temp_handle = INVALID_HANDLE_VALUE;
        }
        if (bytes_may_have_persisted != nullptr)
        {
            *bytes_may_have_persisted = published || !source_retained || !source_removed;
        }
        return false;
    }
    const bool published = PathMatchesPhysicalFile(intent_path, temp_identity, true);
    const bool closed = CloseHandle(temp_handle) != FALSE;
    if ((!published || !closed) && bytes_may_have_persisted != nullptr)
    {
        *bytes_may_have_persisted = true;
    }
    return published && closed && intent_directory_flushed;
}

bool WriteAheadLog::ReadLatestCompactionIntent(
    void* intent_handle,
    std::uint32_t intent_volume_serial,
    std::uint64_t intent_file_id,
    Record& latest_intent) const
{
    auto* handle = static_cast<HANDLE>(intent_handle);
    const PhysicalFileIdentity expected_identity{
        intent_volume_serial,
        intent_file_id,
    };
    if (handle == nullptr ||
        handle == INVALID_HANDLE_VALUE ||
        !IsSafeWalPathHandle(handle) ||
        !PathMatchesPhysicalFile(
            CompactionIntentPath(options_.path),
            expected_identity,
            true))
    {
        return false;
    }

    std::uint64_t complete_prefix_bytes = 0;
    std::vector<std::uint8_t> bytes;
    if (!ReadPinnedIntentBytes(handle, bytes))
    {
        return false;
    }
    auto read = DecodeWalBytes(
        bytes,
        options_.volume_identity,
        &complete_prefix_bytes);
    if (read.status != ReadStatus::Ok ||
        !IsStrictCompactionIntentHistory(read.records, options_.volume_identity) ||
        !PathMatchesPhysicalFile(
            CompactionIntentPath(options_.path),
            expected_identity,
            true))
    {
        return false;
    }
    if (read.recovered_torn_tail)
    {
        if ((fault_injection_hook_ &&
             fault_injection_hook_("compact-intent-tail-truncate")) ||
            !TruncateFileHandleDurably(handle, complete_prefix_bytes) ||
            !PathMatchesPhysicalFile(
                CompactionIntentPath(options_.path),
                expected_identity,
                true))
        {
            return false;
        }
        if (!ReadPinnedIntentBytes(handle, bytes))
        {
            return false;
        }
        read = DecodeWalBytes(bytes, options_.volume_identity, nullptr);
        if (read.status != ReadStatus::Ok ||
            read.recovered_torn_tail ||
            !IsStrictCompactionIntentHistory(read.records, options_.volume_identity))
        {
            return false;
        }
    }

    latest_intent = read.records.back();
    return PathMatchesPhysicalFile(
        CompactionIntentPath(options_.path),
        expected_identity,
        true);
}

bool WriteAheadLog::DeleteRetainedCompactionTemp(
    std::uint32_t volume_serial,
    std::uint64_t replacement_file_id) const
{
    if (replacement_file_id == 0 || options_.path.empty())
    {
        return replacement_file_id == 0;
    }

    std::error_code ec;
    const auto absolute_wal = AbsoluteWalFilesystemPath(options_.path, ec);
    if (ec || absolute_wal.parent_path().empty())
    {
        return false;
    }
    const auto prefix = absolute_wal.filename().wstring() + L".compact.";
    bool removed = false;
    std::filesystem::directory_iterator entry(WalIoPath(absolute_wal.parent_path()), ec);
    const std::filesystem::directory_iterator end;
    while (!ec && entry != end)
    {
        const auto candidate = absolute_wal.parent_path() / entry->path().filename();
        const auto filename = candidate.filename().wstring();
        if (HasExactNumericPairSuffix(filename, prefix))
        {
            auto* candidate_handle = OpenWalFile(
                candidate.wstring().c_str(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            PhysicalFileIdentity candidate_identity{};
            const bool identity_matches =
                candidate_handle != INVALID_HANDLE_VALUE &&
                IsRegularWalPathHandle(candidate_handle) &&
                TryGetPhysicalFileIdentity(candidate_handle, candidate_identity) &&
                candidate_identity.volume_serial == volume_serial &&
                candidate_identity.file_id == replacement_file_id;
            if (identity_matches)
            {
                if (!IsSafeWalPathHandle(candidate_handle) ||
                    !PathMatchesPhysicalFile(candidate, candidate_identity, true) ||
                    !SetOpenedFileDeletePending(candidate_handle, true))
                {
                    CloseHandle(candidate_handle);
                    return false;
                }
                const bool handoff_failed =
                    fault_injection_hook_ &&
                    fault_injection_hook_("compact-retained-temp-delete-handoff");
                DWORD links_at_delete = 0;
                const bool delete_is_safe =
                    !handoff_failed &&
                    TryGetPhysicalLinkCount(candidate_handle, links_at_delete) &&
                    links_at_delete == 0;
                if (!delete_is_safe)
                {
                    const bool deletion_cancelled =
                        SetOpenedFileDeletePending(candidate_handle, false);
                    const bool closed = CloseHandle(candidate_handle) != FALSE;
                    if (!deletion_cancelled || !closed)
                    {
                        return false;
                    }
                    return false;
                }
                const bool closed = CloseHandle(candidate_handle) != FALSE;
                candidate_handle = INVALID_HANDLE_VALUE;
                if (!closed || !PathIsAbsent(candidate))
                {
                    return false;
                }
                removed = true;
            }
            else if (candidate_handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(candidate_handle);
            }
        }
        entry.increment(ec);
    }
    if (ec)
    {
        return false;
    }
    return !removed || FlushContainingDirectory(absolute_wal);
}

bool WriteAheadLog::CleanupPreIntentCompactionOrphans() const
{
    if (options_.path.empty())
    {
        return true;
    }

    std::error_code ec;
    const auto absolute_wal = AbsoluteWalFilesystemPath(options_.path, ec);
    if (ec || absolute_wal.parent_path().empty())
    {
        return false;
    }
    const auto intent_path = CompactionIntentPath(absolute_wal);
    const auto intent_attributes = WalFileAttributes(intent_path.wstring().c_str());
    if (intent_attributes != INVALID_FILE_ATTRIBUTES)
    {
        return true;
    }
    const auto intent_error = GetLastError();
    if (intent_error != ERROR_FILE_NOT_FOUND && intent_error != ERROR_PATH_NOT_FOUND)
    {
        return false;
    }

    const std::array prefixes{
        absolute_wal.filename().wstring() + L".compact.",
        absolute_wal.filename().wstring() + L".compact.intent.tmp.",
    };
    std::vector<std::filesystem::path> candidates;
    for (std::filesystem::directory_iterator entry(WalIoPath(absolute_wal.parent_path()), ec), end;
         !ec && entry != end;
         entry.increment(ec))
    {
        const auto filename = entry->path().filename().wstring();
        if (std::any_of(prefixes.begin(), prefixes.end(), [&](const auto& prefix)
            {
                return HasExactNumericPairSuffix(filename, prefix);
            }))
        {
            candidates.push_back(absolute_wal.parent_path() / entry->path().filename());
        }
    }
    if (ec || candidates.empty())
    {
        return !ec;
    }

    struct PinnedCandidate
    {
        std::filesystem::path path;
        HANDLE handle = INVALID_HANDLE_VALUE;
        PhysicalFileIdentity identity{};
    };
    std::vector<PinnedCandidate> pinned;
    pinned.reserve(candidates.size());
    const auto close_pinned = [&]()
    {
        for (auto& candidate : pinned)
        {
            if (candidate.handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(candidate.handle);
                candidate.handle = INVALID_HANDLE_VALUE;
            }
        }
    };
    for (const auto& candidate : candidates)
    {
        PinnedCandidate opened{};
        opened.path = candidate;
        opened.handle = OpenWalFile(
            candidate.wstring().c_str(),
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (opened.handle == INVALID_HANDLE_VALUE ||
            !IsSafeWalPathHandle(opened.handle) ||
            !TryGetPhysicalFileIdentity(opened.handle, opened.identity) ||
            !PathMatchesPhysicalFile(candidate, opened.identity, true))
        {
            if (opened.handle != INVALID_HANDLE_VALUE)
            {
                CloseHandle(opened.handle);
            }
            close_pinned();
            return false;
        }
        pinned.push_back(std::move(opened));
    }

    const auto intent_before_delete = WalFileAttributes(intent_path.wstring().c_str());
    if (intent_before_delete != INVALID_FILE_ATTRIBUTES)
    {
        close_pinned();
        return true;
    }
    const auto intent_before_delete_error = GetLastError();
    if (intent_before_delete_error != ERROR_FILE_NOT_FOUND &&
        intent_before_delete_error != ERROR_PATH_NOT_FOUND)
    {
        close_pinned();
        return false;
    }

    bool removed = false;
    for (auto& candidate : pinned)
    {
        if (!IsSafeWalPathHandle(candidate.handle) ||
            !PathMatchesPhysicalFile(candidate.path, candidate.identity, true) ||
            !SetOpenedFileDeletePending(candidate.handle, true))
        {
            close_pinned();
            return false;
        }

        const bool handoff_failed =
            fault_injection_hook_ &&
            fault_injection_hook_("compact-orphan-delete-handoff");
        DWORD links_at_delete = 0;
        const bool delete_is_safe =
            !handoff_failed &&
            TryGetPhysicalLinkCount(candidate.handle, links_at_delete) &&
            links_at_delete == 0;
        if (!delete_is_safe)
        {
            const bool deletion_cancelled =
                SetOpenedFileDeletePending(candidate.handle, false);
            const bool closed = CloseHandle(candidate.handle) != FALSE;
            candidate.handle = INVALID_HANDLE_VALUE;
            close_pinned();
            if (!deletion_cancelled || !closed)
            {
                return false;
            }
            return false;
        }

        const bool closed = CloseHandle(candidate.handle) != FALSE;
        candidate.handle = INVALID_HANDLE_VALUE;
        if (!closed || !PathIsAbsent(candidate.path))
        {
            close_pinned();
            return false;
        }
        removed = true;
    }
    close_pinned();
    return !removed || FlushContainingDirectory(absolute_wal);
}

bool WriteAheadLog::DeleteCompletedCompactionPredecessorTombstone(
    std::uint32_t volume_serial,
    std::uint64_t predecessor_file_id) const
{
    const auto guard_path = CompactionPredecessorGuardPath(
        options_.path,
        predecessor_file_id);
    auto* guard_handle = OpenWalFile(
        guard_path.wstring().c_str(),
        DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (guard_handle == INVALID_HANDLE_VALUE)
    {
        const auto error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }

    PhysicalFileIdentity identity{};
    std::uint64_t size = 0;
    const bool is_completed_tombstone =
        IsSafeWalPathHandle(guard_handle) &&
        TryGetPhysicalFileIdentity(guard_handle, identity) &&
        identity.volume_serial == volume_serial &&
        identity.file_id == predecessor_file_id &&
        TryGetPhysicalFileSize(guard_handle, size) &&
        size == 0 &&
        PathMatchesPhysicalFile(guard_path, identity, true);
    if (!is_completed_tombstone)
    {
        CloseHandle(guard_handle);
        return false;
    }
    return DeleteOpenedFileDurably(guard_handle, guard_path);
}

bool WriteAheadLog::ClearCompletedCompactionIntentForNewCompaction() const
{
    const auto intent_path = CompactionIntentPath(options_.path);
    auto* intent_handle = OpenWalFile(
        intent_path.wstring().c_str(),
        GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (intent_handle == INVALID_HANDLE_VALUE)
    {
        const auto error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }

    PhysicalFileIdentity intent_identity{};
    PhysicalFileIdentity current_identity{};
    Record completed{};
    const bool can_clear =
        LockWholeFileExclusive(intent_handle) &&
        IsSafeWalPathHandle(intent_handle) &&
        TryGetPhysicalFileIdentity(intent_handle, intent_identity) &&
        ReadLatestCompactionIntent(
            intent_handle,
            intent_identity.volume_serial,
            intent_identity.file_id,
            completed) &&
        completed.state == RecordState::Cleaned &&
        completed.flags == kCompactionIntentNamespaceDurableFlag &&
        append_handle_ != nullptr &&
        TryGetPhysicalFileIdentity(static_cast<HANDLE>(append_handle_), current_identity) &&
        current_identity.volume_serial ==
            static_cast<DWORD>(completed.parent_object_id) &&
        current_identity.file_id == completed.logical_offset &&
        PathMatchesPhysicalFile(options_.path, current_identity, true);
    const bool closed = CloseHandle(intent_handle) != FALSE;
    return can_clear &&
           closed &&
           DeleteCompletedCompactionPredecessorTombstone(
               static_cast<std::uint32_t>(completed.parent_object_id),
               completed.object_id) &&
           ClearCompactionIntent(
               completed,
               intent_identity.volume_serial,
               intent_identity.file_id);
}

bool WriteAheadLog::RestoreMissingCanonicalForPublishArmedIntent() const
{
    if (append_handle_ != nullptr || writer_lease_handle_ == nullptr)
    {
        return false;
    }

    const auto intent_path = CompactionIntentPath(options_.path);
    auto* intent_guard = OpenWalFile(
        intent_path.wstring().c_str(),
        GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    PhysicalFileIdentity intent_identity{};
    if (intent_guard == INVALID_HANDLE_VALUE ||
        !LockWholeFileExclusive(intent_guard) ||
        !IsSafeWalPathHandle(intent_guard) ||
        !TryGetPhysicalFileIdentity(intent_guard, intent_identity))
    {
        if (intent_guard != INVALID_HANDLE_VALUE)
        {
            CloseHandle(intent_guard);
        }
        return false;
    }

    Record intent{};
    const bool valid_intent =
        ReadLatestCompactionIntent(
            intent_guard,
            intent_identity.volume_serial,
            intent_identity.file_id,
            intent) &&
        intent.state == RecordState::PublishArmed &&
        intent.logical_offset != 0 &&
        PathMatchesPhysicalFile(intent_path, intent_identity, true);
    if (!valid_intent)
    {
        CloseHandle(intent_guard);
        return false;
    }

    const PhysicalFileIdentity predecessor_identity{
        static_cast<DWORD>(intent.parent_object_id),
        intent.object_id,
    };
    const auto predecessor_guard_path = CompactionPredecessorGuardPath(
        options_.path,
        predecessor_identity.file_id);
    auto* predecessor_guard = OpenWalFile(
        predecessor_guard_path.wstring().c_str(),
        GENERIC_READ | DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    PhysicalFileIdentity guarded_identity{};
    const bool guarded_predecessor_is_safe =
        predecessor_guard != INVALID_HANDLE_VALUE &&
        LockWholeFileExclusive(predecessor_guard) &&
        IsSafeWalPathHandle(predecessor_guard) &&
        TryGetPhysicalFileIdentity(predecessor_guard, guarded_identity) &&
        guarded_identity.volume_serial == predecessor_identity.volume_serial &&
        guarded_identity.file_id == predecessor_identity.file_id;
    if (!guarded_predecessor_is_safe)
    {
        if (predecessor_guard != INVALID_HANDLE_VALUE)
        {
            CloseHandle(predecessor_guard);
        }
        CloseHandle(intent_guard);
        return false;
    }

    const auto canonical_wide = options_.path.wstring();
    const auto canonical_attributes = WalFileAttributes(canonical_wide.c_str());
    const auto canonical_error =
        canonical_attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    const bool canonical_is_absent =
        canonical_attributes == INVALID_FILE_ATTRIBUTES &&
        (canonical_error == ERROR_FILE_NOT_FOUND || canonical_error == ERROR_PATH_NOT_FOUND);
    const bool injected_restore_failure =
        fault_injection_hook_ && fault_injection_hook_("compact-missing-canonical-restore-call");
    const bool renamed =
        canonical_is_absent &&
        !injected_restore_failure &&
        RenameOpenedFileWithoutReplacing(predecessor_guard, options_.path);
    const bool predecessor_restored =
        (renamed || PathMatchesPhysicalFile(options_.path, predecessor_identity, true)) &&
        PathMatchesPhysicalFile(options_.path, predecessor_identity, true);
    const auto guard_attributes = WalFileAttributes(predecessor_guard_path.wstring().c_str());
    const auto guard_error = guard_attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    const bool guard_is_absent =
        guard_attributes == INVALID_FILE_ATTRIBUTES &&
        (guard_error == ERROR_FILE_NOT_FOUND || guard_error == ERROR_PATH_NOT_FOUND);
    const bool directory_flushed =
        predecessor_restored &&
        guard_is_absent &&
        !(fault_injection_hook_ &&
          fault_injection_hook_("compact-missing-canonical-restore-directory-flush")) &&
        FlushContainingDirectory(options_.path);
    const bool predecessor_closed = CloseHandle(predecessor_guard) != FALSE;
    const bool intent_closed = CloseHandle(intent_guard) != FALSE;
    return predecessor_restored &&
           guard_is_absent &&
           directory_flushed &&
           predecessor_closed &&
           intent_closed;
}

bool WriteAheadLog::ResolvePendingCompactionIntent() const
{
    const auto intent_path = CompactionIntentPath(options_.path);
    const auto intent_wide = intent_path.wstring();
    auto* intent_guard = OpenWalFile(
        intent_wide.c_str(),
        GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (intent_guard == INVALID_HANDLE_VALUE)
    {
        const auto error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }
    PhysicalFileIdentity intent_identity{};
    if (!LockWholeFileExclusive(intent_guard) ||
        !IsSafeWalPathHandle(intent_guard) ||
        !TryGetPhysicalFileIdentity(intent_guard, intent_identity))
    {
        CloseHandle(intent_guard);
        return false;
    }

    Record intent{};
    const bool valid_record =
        ReadLatestCompactionIntent(
            intent_guard,
            intent_identity.volume_serial,
            intent_identity.file_id,
            intent) &&
        PathMatchesPhysicalFile(intent_path, intent_identity, true);
    if (!valid_record || append_handle_ == nullptr)
    {
        CloseHandle(intent_guard);
        return false;
    }

    const PhysicalFileIdentity replaced_identity{
        static_cast<DWORD>(intent.parent_object_id),
        intent.object_id,
    };
    PhysicalFileIdentity current_identity{};
    const bool current_identity_valid =
        TryGetPhysicalFileIdentity(static_cast<HANDLE>(append_handle_), current_identity) &&
        current_identity.volume_serial == replaced_identity.volume_serial;
    const bool current_is_predecessor =
        current_identity_valid && current_identity.file_id == replaced_identity.file_id;
    const bool current_is_replacement =
        current_identity_valid &&
        intent.logical_offset != 0 &&
        current_identity.file_id == intent.logical_offset;
    const bool state_allows_predecessor =
        intent.state == RecordState::Prepared ||
        intent.state == RecordState::PublishArmed;
    if (!current_identity_valid ||
        (state_allows_predecessor
             ? (!current_is_predecessor && !current_is_replacement)
             : !current_is_replacement))
    {
        CloseHandle(intent_guard);
        return false;
    }

    const auto predecessor_guard_path = CompactionPredecessorGuardPath(
        options_.path,
        replaced_identity.file_id);
    const auto predecessor_guard_wide = predecessor_guard_path.wstring();
    const auto predecessor_guard_access =
        state_allows_predecessor && current_is_predecessor
            ? DELETE | FILE_READ_ATTRIBUTES
            : GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES;
    auto* predecessor_guard = OpenWalFile(
        predecessor_guard_wide.c_str(),
        predecessor_guard_access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (predecessor_guard == INVALID_HANDLE_VALUE)
    {
        const auto error = GetLastError();
        const bool guard_missing =
            error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
        const bool canonical_is_safe =
            IsSafeWalPathHandle(static_cast<HANDLE>(append_handle_)) &&
            PathMatchesPhysicalFile(options_.path, current_identity, true);
        CloseHandle(intent_guard);
        if (!guard_missing || !canonical_is_safe)
        {
            return false;
        }
        if (intent.state == RecordState::Cleaned && current_is_replacement)
        {
            if (intent.flags == kCompactionIntentNamespaceDurableFlag)
            {
                return true;
            }
            if ((fault_injection_hook_ &&
                 fault_injection_hook_("compact-predecessor-unlink-directory-flush")) ||
                !FlushContainingDirectory(predecessor_guard_path) ||
                !PersistCompactionIntent(
                    replaced_identity.volume_serial,
                    replaced_identity.file_id,
                    RecordState::Cleaned,
                    current_identity.file_id,
                    nullptr,
                    true))
            {
                return false;
            }
            return ResolvePendingCompactionIntent();
        }
        if (state_allows_predecessor && current_is_predecessor)
        {
            const bool predecessor_directory_flushed =
                !(fault_injection_hook_ &&
                  fault_injection_hook_("compact-predecessor-unlink-directory-flush")) &&
                FlushContainingDirectory(predecessor_guard_path);
            return predecessor_directory_flushed &&
                   DeleteRetainedCompactionTemp(
                       replaced_identity.volume_serial,
                       intent.logical_offset) &&
                   ClearCompactionIntent(
                       intent,
                       intent_identity.volume_serial,
                       intent_identity.file_id);
        }
        return false;
    }

    PhysicalFileIdentity guarded_predecessor_identity{};
    DWORD predecessor_links = 0;
    DWORD current_links = 0;
    const bool cleanup_phase =
        intent.state == RecordState::Checkpointed ||
        intent.state == RecordState::CleanupArmed ||
        intent.state == RecordState::Cleaned;
    const bool predecessor_lock_held =
        !cleanup_phase || LockWholeFileExclusive(predecessor_guard);
    const bool link_counts_are_valid =
        TryGetPhysicalLinkCount(predecessor_guard, predecessor_links) &&
        TryGetPhysicalLinkCount(static_cast<HANDLE>(append_handle_), current_links) &&
        (current_is_predecessor
             ? predecessor_links == 2 && current_links == 2
             : predecessor_links == 1 && current_links == 1);
    const bool guard_is_safe =
        predecessor_lock_held &&
        IsRegularWalPathHandle(predecessor_guard) &&
        TryGetPhysicalFileIdentity(predecessor_guard, guarded_predecessor_identity) &&
        guarded_predecessor_identity.volume_serial == replaced_identity.volume_serial &&
        guarded_predecessor_identity.file_id == replaced_identity.file_id &&
        link_counts_are_valid &&
        IsRegularWalPathHandle(static_cast<HANDLE>(append_handle_));
    if (!guard_is_safe)
    {
        CloseHandle(predecessor_guard);
        CloseHandle(intent_guard);
        return false;
    }

    if (intent.state == RecordState::Checkpointed)
    {
        CloseHandle(predecessor_guard);
        CloseHandle(intent_guard);
        if (!current_is_replacement ||
            !PersistCompactionIntent(
                replaced_identity.volume_serial,
                replaced_identity.file_id,
                RecordState::CleanupArmed,
                current_identity.file_id))
        {
            return false;
        }
        if (fault_injection_hook_ && fault_injection_hook_("compact-after-cleanup-armed"))
        {
            return false;
        }
        return ResolvePendingCompactionIntent();
    }

    if (state_allows_predecessor && current_is_replacement)
    {
        const bool replacement_directory_flushed =
            !(fault_injection_hook_ &&
              fault_injection_hook_("compact-replacement-directory-flush")) &&
            FlushContainingDirectory(options_.path);
        CloseHandle(predecessor_guard);
        CloseHandle(intent_guard);
        if (!replacement_directory_flushed ||
            !PersistCompactionIntent(
                replaced_identity.volume_serial,
                replaced_identity.file_id,
                RecordState::Checkpointed,
                current_identity.file_id))
        {
            return false;
        }
        if (fault_injection_hook_ && fault_injection_hook_("compact-after-resolution-proof"))
        {
            return false;
        }
        return ResolvePendingCompactionIntent();
    }

    if (state_allows_predecessor)
    {
        if (!current_is_predecessor ||
            (fault_injection_hook_ &&
             fault_injection_hook_("compact-before-predecessor-unlink")) ||
            !MarkOpenedFileForPosixDeletion(predecessor_guard))
        {
            CloseHandle(predecessor_guard);
            CloseHandle(intent_guard);
            return false;
        }
        DWORD remaining_links = 0;
        const bool rollback_guard_removed =
            TryGetPhysicalLinkCount(predecessor_guard, remaining_links) &&
            remaining_links == 1 &&
            IsSafeWalPathHandle(static_cast<HANDLE>(append_handle_)) &&
            PathMatchesPhysicalFile(options_.path, current_identity, true);
        const bool guard_closed = CloseHandle(predecessor_guard) != FALSE;
        const bool guard_path_absent = PathIsAbsent(predecessor_guard_path);
        CloseHandle(intent_guard);
        if (!rollback_guard_removed ||
            !guard_closed ||
            !guard_path_absent ||
            !FlushContainingDirectory(predecessor_guard_path) ||
            !PathIsAbsent(predecessor_guard_path))
        {
            return false;
        }
        return DeleteRetainedCompactionTemp(
                   replaced_identity.volume_serial,
                   intent.logical_offset) &&
               ClearCompactionIntent(
                   intent,
                   intent_identity.volume_serial,
                   intent_identity.file_id);
    }

    if (intent.state == RecordState::CleanupArmed)
    {
        std::uint64_t predecessor_size = 0;
        if ((fault_injection_hook_ &&
             fault_injection_hook_("compact-before-predecessor-unlink")) ||
            !TryGetPhysicalFileSize(predecessor_guard, predecessor_size) ||
            !TruncateFileHandleDurably(predecessor_guard, 0))
        {
            CloseHandle(predecessor_guard);
            CloseHandle(intent_guard);
            return false;
        }
        if (fault_injection_hook_ &&
            fault_injection_hook_("compact-after-predecessor-disposition"))
        {
            CloseHandle(predecessor_guard);
            CloseHandle(intent_guard);
            return false;
        }
        DWORD tombstone_links = 0;
        const bool tombstone_proven =
            TryGetPhysicalFileSize(predecessor_guard, predecessor_size) &&
            predecessor_size == 0 &&
            TryGetPhysicalLinkCount(predecessor_guard, tombstone_links) &&
            tombstone_links == 1 &&
            IsSafeWalPathHandle(static_cast<HANDLE>(append_handle_)) &&
            PathMatchesPhysicalFile(options_.path, current_identity, true) &&
            PathMatchesPhysicalFile(
                predecessor_guard_path,
                guarded_predecessor_identity,
                false);
        if (!tombstone_proven ||
            (fault_injection_hook_ &&
             fault_injection_hook_("compact-after-predecessor-zero-link-proof")))
        {
            CloseHandle(predecessor_guard);
            CloseHandle(intent_guard);
            return false;
        }

        const bool intent_guard_closed = CloseHandle(intent_guard) != FALSE;
        intent_guard = INVALID_HANDLE_VALUE;
        if (!intent_guard_closed ||
            !PersistCompactionIntent(
                replaced_identity.volume_serial,
                replaced_identity.file_id,
                RecordState::Cleaned,
                current_identity.file_id))
        {
            CloseHandle(predecessor_guard);
            return false;
        }
        const bool predecessor_guard_closed = CloseHandle(predecessor_guard) != FALSE;
        if (!predecessor_guard_closed ||
            (fault_injection_hook_ &&
             fault_injection_hook_("compact-after-predecessor-unlink")))
        {
            return false;
        }
        return ResolvePendingCompactionIntent();
    }

    if (intent.state != RecordState::Cleaned)
    {
        CloseHandle(predecessor_guard);
        CloseHandle(intent_guard);
        return false;
    }

    std::uint64_t tombstone_size = 0;
    const bool tombstone_is_safe =
        TryGetPhysicalFileSize(predecessor_guard, tombstone_size) &&
        tombstone_size == 0 &&
        PathMatchesPhysicalFile(
            predecessor_guard_path,
            guarded_predecessor_identity,
            false) &&
        IsSafeWalPathHandle(static_cast<HANDLE>(append_handle_)) &&
        PathMatchesPhysicalFile(options_.path, current_identity, true);
    const bool predecessor_guard_closed = CloseHandle(predecessor_guard) != FALSE;
    const bool intent_guard_closed = CloseHandle(intent_guard) != FALSE;
    if (!tombstone_is_safe || !predecessor_guard_closed || !intent_guard_closed)
    {
        return false;
    }
    if (intent.flags == kCompactionIntentNamespaceDurableFlag)
    {
        return true;
    }
    if ((fault_injection_hook_ &&
         fault_injection_hook_("compact-predecessor-unlink-directory-flush")) ||
        !FlushContainingDirectory(predecessor_guard_path) ||
        (fault_injection_hook_ &&
         fault_injection_hook_("compact-after-predecessor-directory-flush")) ||
        !PersistCompactionIntent(
            replaced_identity.volume_serial,
            replaced_identity.file_id,
            RecordState::Cleaned,
            current_identity.file_id,
            nullptr,
            true))
    {
        return false;
    }
    return ResolvePendingCompactionIntent();
}

bool WriteAheadLog::ClearCompactionIntent(
    const Record& intent,
    std::uint32_t intent_volume_serial,
    std::uint64_t intent_file_id) const
{
    const auto intent_path = CompactionIntentPath(options_.path);
    const auto intent_wide = intent_path.wstring();
    auto* intent_handle = OpenWalFile(
        intent_wide.c_str(),
        DELETE | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    PhysicalFileIdentity identity{};
    if (intent_handle == INVALID_HANDLE_VALUE ||
        !IsSafeWalPathHandle(intent_handle) ||
        !TryGetPhysicalFileIdentity(intent_handle, identity) ||
        identity.volume_serial != intent_volume_serial ||
        identity.file_id != intent_file_id)
    {
        if (intent_handle != INVALID_HANDLE_VALUE)
        {
            CloseHandle(intent_handle);
        }
        return false;
    }

    if ((fault_injection_hook_ && fault_injection_hook_("compact-before-intent-delete")) ||
        !MarkOpenedFileForPosixDeletion(intent_handle))
    {
        CloseHandle(intent_handle);
        return false;
    }
    DWORD remaining_links = 0;
    const bool zero_links =
        TryGetPhysicalLinkCount(intent_handle, remaining_links) &&
        remaining_links == 0;
    const bool closed = CloseHandle(intent_handle) != FALSE;
    intent_handle = INVALID_HANDLE_VALUE;
    const auto attributes = WalFileAttributes(intent_wide.c_str());
    const auto error = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    const bool path_absent = attributes == INVALID_FILE_ATTRIBUTES &&
                             (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND);
    const bool directory_flushed =
        !(fault_injection_hook_ &&
          fault_injection_hook_("compact-intent-clear-directory-flush")) &&
        FlushContainingDirectory(intent_path);
    const bool cleared = zero_links && closed && path_absent && directory_flushed;
    if (!cleared && path_absent)
    {
        (void)PersistCompactionIntent(
            static_cast<std::uint32_t>(intent.parent_object_id),
            intent.object_id,
            intent.state,
            intent.logical_offset);
    }
    return cleared;
}

bool WriteAheadLog::AcquireExclusiveWriterLease() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (options_.path.empty())
    {
        return true;
    }

    if (append_handle_ != nullptr && writer_lease_handle_ != nullptr)
    {
        return true;
    }

    std::error_code ec;
    const auto parent = options_.path.parent_path();
    if (!parent.empty())
    {
        std::filesystem::create_directories(WalIoPath(parent), ec);
        if (ec)
        {
            return false;
        }
    }
    if (TryTransferRegisteredHandlesForPath(options_.path, this))
    {
        if (!CleanupPreIntentCompactionOrphans())
        {
            (void)CloseAppendHandle();
            return false;
        }
        return true;
    }
    return EnsureAppendHandle();
}

bool WriteAheadLog::TruncateAppendHandle(std::uint64_t complete_prefix_bytes) const
{
    if (append_handle_ == nullptr ||
        complete_prefix_bytes > static_cast<std::uint64_t>((std::numeric_limits<LONGLONG>::max)()))
    {
        return false;
    }

    LARGE_INTEGER end{};
    end.QuadPart = static_cast<LONGLONG>(complete_prefix_bytes);
    auto* handle = static_cast<HANDLE>(append_handle_);
    if (SetFilePointerEx(handle, end, nullptr, FILE_BEGIN) == FALSE ||
        SetEndOfFile(handle) == FALSE ||
        FlushFileBuffers(handle) == FALSE)
    {
        return false;
    }
    append_handle_size_ = complete_prefix_bytes;
    append_handle_size_known_ = true;
    return true;
}

bool WriteAheadLog::FlushAppendHandle() const
{
    if (append_handle_ == nullptr || !WriteHeld() ||
        (fault_injection_hook_ && fault_injection_hook_("durable-flush")) ||
        FlushFileBuffers(static_cast<HANDLE>(append_handle_)) == FALSE)
    {
        return false;
    }

    ++append_handle_flush_count_;
    return true;
}

WriteAheadLog::EncodedAppendResult WriteAheadLog::AppendEncoded(
    const std::vector<std::uint8_t>& encoded) const
{
    if (!EnsureAppendHandle())
    {
        return EncodedAppendResult::RejectedBeforeWrite;
    }
    if (!WriteHeld())
    {
        return EncodedAppendResult::BytesMayHavePersisted;
    }

    auto* handle = static_cast<HANDLE>(append_handle_);
    const auto* cursor = encoded.data();
    auto remaining = encoded.size();
    std::size_t written_total = 0;
    while (remaining > 0)
    {
        const auto chunk_bytes = static_cast<DWORD>(
            (std::min)(remaining, static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())));
        DWORD written = 0;
        if (!WriteFile(handle, cursor, chunk_bytes, &written, nullptr) ||
            written == 0 ||
            written != chunk_bytes)
        {
            (void)CloseAppendHandle();
            return written_total == 0 && written == 0
                ? EncodedAppendResult::RejectedBeforeWrite
                : EncodedAppendResult::BytesMayHavePersisted;
        }
        cursor += written;
        remaining -= written;
        written_total += written;
    }
    if (append_handle_size_known_ &&
        encoded.size() <= (std::numeric_limits<std::uint64_t>::max)() - append_handle_size_)
    {
        append_handle_size_ += static_cast<std::uint64_t>(encoded.size());
    }
    else
    {
        append_handle_size_known_ = false;
    }
    return EncodedAppendResult::Succeeded;
}

bool WriteAheadLog::Append(const Record& record, bool durable_flush) const
{
    return AppendWithResult(record, durable_flush, 0) == AppendResult::Succeeded;
}

WriteAheadLog::AppendResult WriteAheadLog::AppendWithResult(
    const Record& record,
    bool durable_flush,
    std::uint64_t expected_writer_generation) const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (options_.path.empty())
    {
        return AppendResult::Succeeded;
    }
    if (expected_writer_generation != 0 &&
        (writer_lease_handle_ == nullptr || writer_lease_generation_ != expected_writer_generation))
    {
        return AppendResult::RejectedBeforeWrite;
    }

    std::error_code ec;
    if (!append_handle_)
        std::filesystem::create_directories(WalIoPath(options_.path.parent_path()), ec);
    if (ec)
    {
        return AppendResult::RejectedBeforeWrite;
    }

    Record writable_record = record;
    if (writable_record.volume_identity.empty())
    {
        writable_record.volume_identity = options_.volume_identity;
    }
    else if (writable_record.volume_identity != options_.volume_identity)
    {
        return AppendResult::RejectedBeforeWrite;
    }
    const auto encoded = EncodeForTest(writable_record);
    if (encoded.empty())
    {
        return AppendResult::RejectedBeforeWrite;
    }
    if (options_.max_bytes > 0)
    {
        const auto existing_size = append_handle_ != nullptr && append_handle_size_known_
            ? append_handle_size_ + held_.size()
            : (std::filesystem::exists(WalIoPath(options_.path), ec)
                ? std::filesystem::file_size(WalIoPath(options_.path), ec)
                : 0);
        if (ec || existing_size + encoded.size() > options_.max_bytes)
        {
            return AppendResult::RejectedBeforeWrite;
        }
    }

    const auto append_result = AppendEncoded(encoded);
    if (append_result != EncodedAppendResult::Succeeded)
    {
        return append_result == EncodedAppendResult::RejectedBeforeWrite
            ? AppendResult::RejectedBeforeWrite
            : AppendResult::BytesMayHavePersisted;
    }

    if (!durable_flush)
    {
        return AppendResult::Succeeded;
    }
    if (!FlushAppendHandle())
    {
        (void)CloseAppendHandle();
        return AppendResult::BytesMayHavePersisted;
    }
    return AppendResult::Succeeded;
}

bool WriteAheadLog::AppendBatch(const std::vector<Record>& records, bool durable_flush) const
{
    return AppendBatchWithResult(records, durable_flush, 0) == AppendResult::Succeeded;
}

WriteAheadLog::AppendResult WriteAheadLog::AppendBatchWithResult(
    const std::vector<Record>& records,
    bool durable_flush,
    std::uint64_t expected_writer_generation,
    bool hold) const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (records.empty() || options_.path.empty())
    {
        return AppendResult::Succeeded;
    }
    if (expected_writer_generation != 0 &&
        (writer_lease_handle_ == nullptr || writer_lease_generation_ != expected_writer_generation))
    {
        return AppendResult::RejectedBeforeWrite;
    }

    std::error_code ec;
    if (!append_handle_)
        std::filesystem::create_directories(WalIoPath(options_.path.parent_path()), ec);
    if (ec)
    {
        return AppendResult::RejectedBeforeWrite;
    }

    std::vector<std::uint8_t> encoded_batch;
    std::uint64_t encoded_bytes = 0;
    for (const auto& record : records)
    {
        Record writable_record = record;
        if (writable_record.volume_identity.empty())
        {
            writable_record.volume_identity = options_.volume_identity;
        }
        else if (writable_record.volume_identity != options_.volume_identity)
        {
            return AppendResult::RejectedBeforeWrite;
        }
        auto encoded = EncodeForTest(writable_record);
        if (encoded.empty())
        {
            return AppendResult::RejectedBeforeWrite;
        }
        if (encoded_bytes > (std::numeric_limits<std::uint64_t>::max)() - encoded.size())
        {
            return AppendResult::RejectedBeforeWrite;
        }
        encoded_bytes += static_cast<std::uint64_t>(encoded.size());
        if (encoded.size() > (std::numeric_limits<std::size_t>::max)() - encoded_batch.size())
        {
            return AppendResult::RejectedBeforeWrite;
        }
        encoded_batch.insert(encoded_batch.end(), encoded.begin(), encoded.end());
    }

    if (options_.max_bytes > 0)
    {
        const auto existing_size = append_handle_ != nullptr && append_handle_size_known_
            ? append_handle_size_ + held_.size()
            : (std::filesystem::exists(WalIoPath(options_.path), ec)
                ? std::filesystem::file_size(WalIoPath(options_.path), ec)
                : 0);
        if (ec ||
            existing_size > options_.max_bytes ||
            encoded_bytes > options_.max_bytes - existing_size)
        {
            return AppendResult::RejectedBeforeWrite;
        }
    }

    if (hold && !durable_flush && flush_payload_ && append_handle_size_known_ && append_handle_ != nullptr)
    {
        held_.insert(held_.end(), encoded_batch.begin(), encoded_batch.end());
        return ++held_batches_ < kMaxHeldBatches || WriteHeld()
            ? AppendResult::Succeeded : AppendResult::BytesMayHavePersisted;
    }
    // Without a journal that is open already the bytes this batch names have to be on the disk first.
    if (hold && !(flush_payload_ && flush_payload_())) return AppendResult::RejectedBeforeWrite;

    const auto append_result = AppendEncoded(encoded_batch);
    if (append_result != EncodedAppendResult::Succeeded)
    {
        return append_result == EncodedAppendResult::RejectedBeforeWrite
            ? AppendResult::RejectedBeforeWrite
            : AppendResult::BytesMayHavePersisted;
    }

    if (!durable_flush)
    {
        return AppendResult::Succeeded;
    }
    if (!FlushAppendHandle())
    {
        (void)CloseAppendHandle();
        return AppendResult::BytesMayHavePersisted;
    }
    return AppendResult::Succeeded;
}

bool WriteAheadLog::WriteHeld() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (held_.empty()) return true;
    if (!flush_payload_ || !flush_payload_()) return false;
    const auto held = std::exchange(held_, {});
    held_batches_ = 0;
    return AppendEncoded(held) == EncodedAppendResult::Succeeded;
}

bool WriteAheadLog::FlushPendingAppends() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (options_.path.empty())
    {
        return true;
    }
    if (append_handle_ == nullptr || writer_lease_handle_ == nullptr)
    {
        return false;
    }
    return FlushAppendHandle();
}

bool WriteAheadLog::Compact(std::uint64_t minimum_sequence_to_keep) const
{
    return CompactWithResult(minimum_sequence_to_keep, 0) == CompactionResult::Succeeded;
}

bool WriteAheadLog::RemoveCompactionLeftovers() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (options_.path.empty() || WalFileAttributes(CompactionIntentPath(options_.path).wstring().c_str()) == INVALID_FILE_ATTRIBUTES) return true;
    return AcquireExclusiveWriterLease() && EnsureAppendHandle() && ResolvePendingCompactionIntent() &&
        ClearCompletedCompactionIntentForNewCompaction();
}

WriteAheadLog::CompactionResult WriteAheadLog::CompactWithResult(
    std::uint64_t minimum_sequence_to_keep,
    std::uint64_t expected_writer_generation) const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (options_.path.empty())
    {
        return CompactionResult::Succeeded;
    }
    if (!WriteHeld()) return CompactionResult::BytesMayHavePersisted;
    if (expected_writer_generation == 0)
    {
        if (!AcquireExclusiveWriterLease())
        {
            return CompactionResult::RejectedBeforeWrite;
        }
    }
    else if (writer_lease_handle_ == nullptr ||
             writer_lease_generation_ != expected_writer_generation)
    {
        return CompactionResult::RejectedBeforeWrite;
    }
    if (!EnsureAppendHandle() || !ResolvePendingCompactionIntent())
    {
        (void)CloseAppendHandle();
        return CompactionResult::RejectedBeforeWrite;
    }
    if (!ClearCompletedCompactionIntentForNewCompaction())
    {
        (void)CloseAppendHandle();
        return CompactionResult::RejectedBeforeWrite;
    }

    std::uint64_t complete_prefix_bytes = 0;
    auto read = ReadAllInternal(
        options_.path,
        options_.volume_identity,
        false,
        &complete_prefix_bytes);
    if (read.status != ReadStatus::Ok)
    {
        return CompactionResult::RejectedBeforeWrite;
    }
    if (read.recovered_torn_tail && !TruncateAppendHandle(complete_prefix_bytes))
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (read.recovered_torn_tail)
    {
        read = ReadAllInternal(
            options_.path,
            options_.volume_identity,
            false,
            nullptr);
        if (read.status != ReadStatus::Ok || read.recovered_torn_tail)
        {
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
    }
    std::vector<Record> kept;
    kept.reserve(read.records.size() + 1);
    for (const auto& record : read.records)
    {
        if (record.sequence >= minimum_sequence_to_keep ||
            record.operation == OperationKind::CompactionIndex)
        {
            kept.push_back(record);
        }
    }

    Record index{};
    index.volume_identity = options_.volume_identity;
    index.transaction_id = 0;
    index.sequence = minimum_sequence_to_keep;
    index.operation = OperationKind::CompactionIndex;
    index.state = RecordState::Cleaned;
    kept.push_back(index);

    std::error_code ec;
    std::filesystem::create_directories(WalIoPath(options_.path.parent_path()), ec);
    if (ec)
    {
        return CompactionResult::RejectedBeforeWrite;
    }

    const auto temp_path = UniqueSiblingPath(options_.path, L".compact");
    HANDLE temp_guard = INVALID_HANDLE_VALUE;
    PhysicalFileIdentity temp_identity{};
    if (!WriteWalRecordsDurably(temp_path, kept, temp_guard, temp_identity))
    {
        return CompactionResult::RejectedBeforeWrite;
    }
    const auto abandon_temp = [&]()
    {
        if (temp_guard == INVALID_HANDLE_VALUE)
        {
            return true;
        }
        if (DeleteOpenedFileDurably(temp_guard, temp_path))
        {
            return true;
        }
        CloseHandle(temp_guard);
        temp_guard = INVALID_HANDLE_VALUE;
        return false;
    };
    const auto close_published_temp = [&]()
    {
        if (temp_guard == INVALID_HANDLE_VALUE)
        {
            return true;
        }
        const bool closed = CloseHandle(temp_guard) != FALSE;
        temp_guard = INVALID_HANDLE_VALUE;
        return closed;
    };
    if (fault_injection_hook_ && fault_injection_hook_("compact-after-temp-write"))
    {
        const bool temp_removed = abandon_temp();
        (void)CloseAppendHandle();
        return temp_removed
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    const auto temp_wide = temp_path.wstring();
    PhysicalFileIdentity guarded_temp_identity{};
    const bool stable_temp =
        temp_guard != INVALID_HANDLE_VALUE &&
        IsSafeWalPathHandle(temp_guard) &&
        TryGetPhysicalFileIdentity(temp_guard, guarded_temp_identity) &&
        guarded_temp_identity.volume_serial == temp_identity.volume_serial &&
        guarded_temp_identity.file_id == temp_identity.file_id &&
        PathMatchesPhysicalFile(temp_path, temp_identity, true);
    if (!stable_temp)
    {
        return abandon_temp()
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    const auto target_wide = options_.path.wstring();
    auto* link_guard = OpenWalFile(
        target_wide.c_str(),
        GENERIC_READ | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    PhysicalFileIdentity append_identity{};
    PhysicalFileIdentity replaced_identity{};
    if (link_guard == INVALID_HANDLE_VALUE ||
        !LockWholeFileExclusive(link_guard) ||
        !IsSafeWalPathHandle(link_guard) ||
        !TryGetPhysicalFileIdentity(static_cast<HANDLE>(append_handle_), append_identity) ||
        !TryGetPhysicalFileIdentity(link_guard, replaced_identity) ||
        append_identity.volume_serial != replaced_identity.volume_serial ||
        append_identity.file_id != replaced_identity.file_id ||
        temp_identity.volume_serial != replaced_identity.volume_serial)
    {
        if (link_guard != INVALID_HANDLE_VALUE)
        {
            CloseHandle(link_guard);
        }
        const bool temp_removed = abandon_temp();
        (void)CloseAppendHandle();
        return temp_removed
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    bool intent_bytes_may_have_persisted = false;
    if (!PersistCompactionIntent(
            replaced_identity.volume_serial,
            replaced_identity.file_id,
            RecordState::Prepared,
            temp_identity.file_id,
            &intent_bytes_may_have_persisted))
    {
        CloseHandle(link_guard);
        const bool temp_removed = abandon_temp();
        (void)CloseAppendHandle();
        return temp_removed && !intent_bytes_may_have_persisted
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    if (fault_injection_hook_ && fault_injection_hook_("compact-after-intent-publish"))
    {
        CloseHandle(link_guard);
        (void)close_published_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    const auto predecessor_guard_path = CompactionPredecessorGuardPath(
        options_.path,
        replaced_identity.file_id);
    const auto predecessor_guard_wide = predecessor_guard_path.wstring();
    if (CreateHardLinkW(
            WalIoPath(predecessor_guard_wide).c_str(),
            WalIoPath(target_wide).c_str(),
            nullptr) == FALSE)
    {
        CloseHandle(link_guard);
        const bool temp_removed = abandon_temp();
        const bool intent_resolved = ResolvePendingCompactionIntent();
        if (!intent_resolved)
        {
            (void)CloseAppendHandle();
        }
        return temp_removed && intent_resolved
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    if ((fault_injection_hook_ &&
         fault_injection_hook_("compact-predecessor-directory-flush")) ||
        !FlushContainingDirectory(predecessor_guard_path))
    {
        CloseHandle(link_guard);
        (void)abandon_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    auto* predecessor_guard = OpenWalFile(
        predecessor_guard_wide.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    PhysicalFileIdentity guarded_predecessor_identity{};
    DWORD guarded_predecessor_links = 0;
    const bool predecessor_guard_is_safe =
        predecessor_guard != INVALID_HANDLE_VALUE &&
        IsRegularWalPathHandle(predecessor_guard) &&
        TryGetPhysicalFileIdentity(predecessor_guard, guarded_predecessor_identity) &&
        guarded_predecessor_identity.volume_serial == replaced_identity.volume_serial &&
        guarded_predecessor_identity.file_id == replaced_identity.file_id &&
        TryGetPhysicalLinkCount(predecessor_guard, guarded_predecessor_links) &&
        guarded_predecessor_links == 2 &&
        FlushFileBuffers(static_cast<HANDLE>(append_handle_)) != FALSE;
    if (!predecessor_guard_is_safe)
    {
        if (predecessor_guard != INVALID_HANDLE_VALUE)
        {
            CloseHandle(predecessor_guard);
        }
        CloseHandle(link_guard);
        (void)abandon_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    bool publish_armed_bytes_may_have_persisted = false;
    if (!PersistCompactionIntent(
            replaced_identity.volume_serial,
            replaced_identity.file_id,
            RecordState::PublishArmed,
            temp_identity.file_id,
            &publish_armed_bytes_may_have_persisted))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        (void)close_published_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (fault_injection_hook_ && fault_injection_hook_("compact-after-publish-armed"))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        (void)close_published_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (!CloseAppendFileHandle())
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        (void)abandon_temp();
        (void)CloseWriterLeaseHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (fault_injection_hook_ && fault_injection_hook_("compact-before-replace"))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        const bool temp_removed = abandon_temp();
        const bool handle_reopened = EnsureAppendHandle(true, false);
        if (!handle_reopened)
        {
            (void)CloseAppendHandle();
        }
        return temp_removed && handle_reopened
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    DWORD links_before_replace = 0;
    DWORD guard_links_before_replace = 0;
    if (!IsRegularWalPathHandle(link_guard) ||
        !TryGetPhysicalLinkCount(link_guard, links_before_replace) ||
        links_before_replace != 2 ||
        !IsRegularWalPathHandle(predecessor_guard) ||
        !TryGetPhysicalLinkCount(predecessor_guard, guard_links_before_replace) ||
        guard_links_before_replace != 2 ||
        !IsSafeWalPathHandle(temp_guard) ||
        !PathMatchesPhysicalFile(options_.path, replaced_identity, false) ||
        !PathMatchesPhysicalFile(temp_path, temp_identity, true))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        (void)abandon_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (fault_injection_hook_ && fault_injection_hook_("compact-replace-handoff"))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        const bool temp_removed = abandon_temp();
        const bool handle_reopened = EnsureAppendHandle(true, false);
        if (!handle_reopened)
        {
            (void)CloseAppendHandle();
        }
        return temp_removed && handle_reopened
            ? CompactionResult::RejectedBeforeWrite
            : CompactionResult::BytesMayHavePersisted;
    }
    DWORD links_at_replace = 0;
    DWORD guard_links_at_replace = 0;
    if (!IsRegularWalPathHandle(link_guard) ||
        !TryGetPhysicalLinkCount(link_guard, links_at_replace) ||
        links_at_replace != 2 ||
        !IsRegularWalPathHandle(predecessor_guard) ||
        !TryGetPhysicalLinkCount(predecessor_guard, guard_links_at_replace) ||
        guard_links_at_replace != 2 ||
        !IsSafeWalPathHandle(temp_guard) ||
        !PathMatchesPhysicalFile(options_.path, replaced_identity, false) ||
        !PathMatchesPhysicalFile(temp_path, temp_identity, true))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        (void)abandon_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }

    const bool injected_replace_failure =
        fault_injection_hook_ && fault_injection_hook_("compact-replace-call");
    bool canonical_unlinked = false;
    if (!injected_replace_failure)
    {
        auto* unlink_guard = OpenWalFile(
            target_wide.c_str(),
            DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        PhysicalFileIdentity unlink_identity{};
        DWORD unlink_links = 0;
        const bool unlink_guard_is_predecessor =
            unlink_guard != INVALID_HANDLE_VALUE &&
            IsRegularWalPathHandle(unlink_guard) &&
            TryGetPhysicalFileIdentity(unlink_guard, unlink_identity) &&
            unlink_identity.volume_serial == replaced_identity.volume_serial &&
            unlink_identity.file_id == replaced_identity.file_id &&
            TryGetPhysicalLinkCount(unlink_guard, unlink_links) &&
            unlink_links == 2;
        if (!unlink_guard_is_predecessor ||
            !MarkOpenedFileForPosixDeletion(unlink_guard))
        {
            if (unlink_guard != INVALID_HANDLE_VALUE)
            {
                CloseHandle(unlink_guard);
            }
            CloseHandle(predecessor_guard);
            CloseHandle(link_guard);
            (void)close_published_temp();
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        if (fault_injection_hook_ && fault_injection_hook_("compact-after-canonical-unlink"))
        {
            CloseHandle(unlink_guard);
            CloseHandle(predecessor_guard);
            CloseHandle(link_guard);
            (void)close_published_temp();
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }

        DWORD predecessor_links_after_unlink = 0;
        DWORD guard_links_after_unlink = 0;
        const bool predecessor_retained_after_unlink =
            IsRegularWalPathHandle(unlink_guard) &&
            IsRegularWalPathHandle(link_guard) &&
            IsRegularWalPathHandle(predecessor_guard) &&
            TryGetPhysicalLinkCount(link_guard, predecessor_links_after_unlink) &&
            TryGetPhysicalLinkCount(predecessor_guard, guard_links_after_unlink) &&
            predecessor_links_after_unlink == 1 &&
            guard_links_after_unlink == 1 &&
            PathMatchesPhysicalFile(predecessor_guard_path, replaced_identity, true);
        const bool unlink_guard_closed = CloseHandle(unlink_guard) != FALSE;
        unlink_guard = INVALID_HANDLE_VALUE;
        const auto canonical_attributes = WalFileAttributes(target_wide.c_str());
        const auto canonical_error =
            canonical_attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
        canonical_unlinked =
            predecessor_retained_after_unlink &&
            unlink_guard_closed &&
            canonical_attributes == INVALID_FILE_ATTRIBUTES &&
            (canonical_error == ERROR_FILE_NOT_FOUND || canonical_error == ERROR_PATH_NOT_FOUND);
        if (!canonical_unlinked ||
            (fault_injection_hook_ &&
             fault_injection_hook_("compact-canonical-unlink-directory-flush")) ||
            !FlushContainingDirectory(options_.path))
        {
            CloseHandle(predecessor_guard);
            CloseHandle(link_guard);
            (void)close_published_temp();
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
    }

    const bool injected_publication_handoff =
        canonical_unlinked && fault_injection_hook_ &&
        fault_injection_hook_("compact-publication-handoff");
    const bool replacement_renamed =
        canonical_unlinked &&
        !injected_publication_handoff &&
        RenameOpenedFileWithoutReplacing(temp_guard, options_.path);
    const bool injected_ambiguous_replace_result =
        replacement_renamed && fault_injection_hook_ &&
        fault_injection_hook_("compact-replace-result-ambiguous");
    if (!replacement_renamed || injected_ambiguous_replace_result)
    {
        const bool replacement_visible =
            PathMatchesPhysicalFile(options_.path, temp_identity, false);
        const bool temp_retained =
            PathMatchesPhysicalFile(temp_path, temp_identity, false);
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        if (replacement_visible)
        {
            (void)close_published_temp();
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        if (!temp_retained)
        {
            (void)close_published_temp();
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        const bool predecessor_is_still_canonical =
            !canonical_unlinked &&
            PathMatchesPhysicalFile(options_.path, replaced_identity, false);
        if (!predecessor_is_still_canonical)
        {
            (void)close_published_temp();
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        const bool temp_removed = abandon_temp();
        if (!temp_removed)
        {
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        const bool handle_reopened = EnsureAppendHandle(false, false);
        PhysicalFileIdentity reopened_identity{};
        const bool predecessor_preserved =
            handle_reopened &&
            TryGetPhysicalFileIdentity(static_cast<HANDLE>(append_handle_), reopened_identity) &&
            reopened_identity.volume_serial == replaced_identity.volume_serial &&
            reopened_identity.file_id == replaced_identity.file_id;
        if (!predecessor_preserved)
        {
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        if (!ResolvePendingCompactionIntent())
        {
            (void)CloseAppendHandle();
            return CompactionResult::BytesMayHavePersisted;
        }
        return CompactionResult::RejectedBeforeWrite;
    }
    if ((fault_injection_hook_ &&
         fault_injection_hook_("compact-replacement-directory-flush")) ||
        !FlushContainingDirectory(options_.path))
    {
        CloseHandle(predecessor_guard);
        CloseHandle(link_guard);
        (void)close_published_temp();
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }

    PhysicalFileIdentity moved_temp_identity{};
    DWORD predecessor_links_after_replace = 0;
    DWORD guard_links_after_replace = 0;
    const bool replacement_is_pinned =
        IsSafeWalPathHandle(temp_guard) &&
        TryGetPhysicalFileIdentity(temp_guard, moved_temp_identity) &&
        moved_temp_identity.volume_serial == temp_identity.volume_serial &&
        moved_temp_identity.file_id == temp_identity.file_id &&
        PathMatchesPhysicalFile(options_.path, temp_identity, true) &&
        FlushFileBuffers(temp_guard) != FALSE;
    const bool predecessor_is_pinned =
        IsRegularWalPathHandle(link_guard) &&
        IsRegularWalPathHandle(predecessor_guard) &&
        TryGetPhysicalLinkCount(link_guard, predecessor_links_after_replace) &&
        TryGetPhysicalLinkCount(predecessor_guard, guard_links_after_replace) &&
        predecessor_links_after_replace == 1 &&
        guard_links_after_replace == 1 &&
        PathMatchesPhysicalFile(predecessor_guard_path, replaced_identity, true);
    CloseHandle(predecessor_guard);
    CloseHandle(link_guard);
    const bool replacement_handle_closed = close_published_temp();
    if (!replacement_is_pinned || !predecessor_is_pinned || !replacement_handle_closed)
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (fault_injection_hook_ && fault_injection_hook_("compact-after-replace"))
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (!EnsureAppendHandle(false, false))
    {
        return CompactionResult::BytesMayHavePersisted;
    }
    PhysicalFileIdentity reopened_identity{};
    if (!TryGetPhysicalFileIdentity(static_cast<HANDLE>(append_handle_), reopened_identity) ||
        reopened_identity.volume_serial != temp_identity.volume_serial ||
        reopened_identity.file_id != temp_identity.file_id)
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if ((fault_injection_hook_ && fault_injection_hook_("compact-target-flush")) ||
        !FlushAppendHandle())
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if ((fault_injection_hook_ && fault_injection_hook_("compact-before-intent-clear")) ||
        !IsSafeWalPathHandle(static_cast<HANDLE>(append_handle_)))
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    if (!ResolvePendingCompactionIntent())
    {
        (void)CloseAppendHandle();
        return CompactionResult::BytesMayHavePersisted;
    }
    return CompactionResult::Succeeded;
}

WriteAheadLog::ReadResult WriteAheadLog::ReadAll() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (!WriteHeld()) return {ReadStatus::IoError};
    return ReadAllInternal(options_.path, options_.volume_identity, false, nullptr);
}

WriteAheadLog::ReadResult WriteAheadLog::ReadAllWithExclusiveWriterLease(WalReadLimits limits) const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (!AcquireExclusiveWriterLease() || !WriteHeld())
    {
        ReadResult failed{};
        failed.status = ReadStatus::IoError;
        return failed;
    }
    if (fault_injection_hook_ && fault_injection_hook_("read-all-exclusive"))
    {
        ReadResult failed{};
        failed.status = ReadStatus::IoError;
        return failed;
    }

    std::uint64_t complete_prefix_bytes = 0;
    auto inspected = ReadAllInternal(
        options_.path,
        options_.volume_identity,
        false,
        &complete_prefix_bytes, limits);
    if (inspected.status != ReadStatus::Ok)
    {
        if (inspected.status != ReadStatus::ResourceLimit) (void)CloseAppendFileHandle();
        return inspected;
    }
    if (inspected.recovered_torn_tail &&
        ((fault_injection_hook_ && fault_injection_hook_("read-all-exclusive-truncate")) ||
         !TruncateAppendHandle(complete_prefix_bytes)))
    {
        inspected.status = ReadStatus::IoError;
        inspected.records.clear();
        (void)CloseAppendFileHandle();
        return inspected;
    }

    // Nobody else can write while this lease is held: only a tail cut off just now asks for another look.
    const bool refused = fault_injection_hook_ && fault_injection_hook_("read-all-exclusive-revalidate");
    if (!refused && !inspected.recovered_torn_tail) return inspected;
    auto verified = ReadAllInternal(
        options_.path,
        options_.volume_identity,
        false,
        nullptr, limits);
    if (refused ||
        verified.status != ReadStatus::Ok || verified.recovered_torn_tail)
    {
        verified.status = ReadStatus::IoError;
        verified.records.clear();
        (void)CloseAppendFileHandle();
        return verified;
    }
    verified.recovered_torn_tail = inspected.recovered_torn_tail;
    return verified;
}

WriteAheadLog::Counters WriteAheadLog::SnapshotCounters() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    return {
        append_handle_open_count_,
        append_handle_flush_count_,
    };
}

bool WriteAheadLog::HasExclusiveWriterLease() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    return writer_lease_handle_ != nullptr;
}

std::uint64_t WriteAheadLog::ExclusiveWriterLeaseGeneration() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    return writer_lease_handle_ == nullptr ? 0 : writer_lease_generation_;
}

std::uint64_t WriteAheadLog::HeldAppendLeaseGeneration() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    std::uint64_t size = 0;
    if (validated_open_count_ && validated_open_count_ == append_handle_open_count_ && append_handle_ && writer_lease_handle_ &&
        append_handle_size_known_ && TryGetPhysicalFileSize(static_cast<HANDLE>(append_handle_), size) && size == append_handle_size_)
        return writer_lease_generation_;
    const auto generation = ValidatedAppendLeaseGeneration();
    validated_open_count_ = generation ? append_handle_open_count_ : 0;
    return generation;
}

std::uint64_t WriteAheadLog::ValidatedAppendLeaseGeneration() const
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(options_.path));
    if (writer_lease_handle_ == nullptr || append_handle_ == nullptr ||
        !append_handle_size_known_) return 0;
    auto handle = static_cast<HANDLE>(append_handle_);
    std::uint64_t size = 0;
    PhysicalFileIdentity owned{}, current{};
    if (!IsSafeWalPathHandle(handle) || !TryGetPhysicalFileSize(handle, size) ||
        size != append_handle_size_ || !TryGetPhysicalFileIdentity(handle, owned)) return 0;
    const auto intent = CompactionIntentPath(options_.path);
    auto receipt = OpenWalFile(intent.c_str(), GENERIC_READ | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (receipt != INVALID_HANDLE_VALUE)
    {
        PhysicalFileIdentity receipt_identity{};
        std::vector<std::uint8_t> bytes;
        bool completed = IsSafeWalPathHandle(receipt) &&
            TryGetPhysicalFileIdentity(receipt, receipt_identity) &&
            PathMatchesPhysicalFile(intent, receipt_identity, true);
        if (completed)
        {
            auto history = ReadPinnedIntentBytes(receipt, bytes)
                ? DecodeWalBytes(bytes, options_.volume_identity, nullptr) : ReadResult{};
            if (bytes.empty()) history.status = ReadStatus::IoError;
            completed = history.status == ReadStatus::Ok && !history.recovered_torn_tail &&
                IsStrictCompactionIntentHistory(history.records, options_.volume_identity);
            if (completed)
            {
                const auto& terminal = history.records.back();
                completed = terminal.state == RecordState::Cleaned &&
                    terminal.flags == kCompactionIntentNamespaceDurableFlag &&
                    terminal.parent_object_id == owned.volume_serial && terminal.logical_offset == owned.file_id;
                if (completed)
                {
                    const auto predecessor = CompactionPredecessorGuardPath(options_.path, terminal.object_id);
                    auto tombstone = OpenWalFile(predecessor.c_str(), GENERIC_READ | FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
                    if (tombstone == INVALID_HANDLE_VALUE)
                    {
                        const auto error = GetLastError();
                        completed = error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
                    }
                    else
                    {
                        PhysicalFileIdentity identity{};
                        std::uint64_t predecessor_size = 0;
                        completed = IsSafeWalPathHandle(tombstone) &&
                            TryGetPhysicalFileIdentity(tombstone, identity) &&
                            identity.volume_serial == owned.volume_serial && identity.file_id == terminal.object_id &&
                            TryGetPhysicalFileSize(tombstone, predecessor_size) && predecessor_size == 0 &&
                            PathMatchesPhysicalFile(predecessor, identity, true);
                        completed = CloseHandle(tombstone) != FALSE && completed;
                    }
                }
            }
        }
        completed = PathMatchesPhysicalFile(intent, receipt_identity, true) && completed;
        const bool closed = CloseHandle(receipt) != FALSE;
        if (!completed || !closed) return 0;
    }
    else
    {
        const auto error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) return 0;
    }
    auto path_handle = OpenWalFile(options_.path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (path_handle == INVALID_HANDLE_VALUE) return 0;
    const bool retained = IsSafeWalPathHandle(path_handle) &&
        TryGetPhysicalFileIdentity(path_handle, current) &&
        owned.volume_serial == current.volume_serial && owned.file_id == current.file_id;
    const bool closed = CloseHandle(path_handle) != FALSE;
    return retained && closed ? writer_lease_generation_ : 0;
}

void WriteAheadLog::SetFaultInjectionHook(FaultInjectionHook hook)
{
    fault_injection_hook_ = std::move(hook);
}

WriteAheadLog::ReadResult WriteAheadLog::ReadAll(
    const std::filesystem::path& path,
    const std::string& expected_volume_identity)
{
    std::lock_guard<std::recursive_mutex> operation_lock(WalOperationMutex(path));
    return ReadAllInternal(path, expected_volume_identity, false, nullptr);
}

namespace
{

}

WriteAheadLog::ReadResult WriteAheadLog::ReadAllInternal(
    const std::filesystem::path& path,
    const std::string& expected_volume_identity,
    bool repair_torn_tail,
    std::uint64_t* complete_prefix_bytes,
    WalReadLimits limits)
{
    ReadResult result{};
    if (complete_prefix_bytes)
    {
        *complete_prefix_bytes = 0;
    }
    if (path.empty() || !std::filesystem::exists(WalIoPath(path)))
    {
        return result;
    }

    std::vector<std::uint8_t> bytes;
    bool limited = false;
    if (!ReadFileBytes(path, bytes, limits.bytes, limited))
    {
        result.status = limited ? ReadStatus::ResourceLimit : ReadStatus::IoError;
        return result;
    }

    std::uint64_t prefix = 0;
    auto* decoded_prefix = complete_prefix_bytes ? complete_prefix_bytes : &prefix;
    result = DecodeWalBytes(bytes, expected_volume_identity, decoded_prefix, limits);
    if (result.recovered_torn_tail && repair_torn_tail &&
        !TruncateTornTail(path, static_cast<std::size_t>(*decoded_prefix)))
        result.status = ReadStatus::IoError;
    return result;
}

namespace
{
template<class Buffer> bool EncodeWalRecord(const WriteAheadLog::Record& record,
    std::uint16_t version_override, Buffer& buffer)
{
    using OperationKind = WriteAheadLog::OperationKind;
    const auto version = version_override == 0
        ? (record.unlink_outcome ? kUnlinkOutcomeVersion :
            record.operation == OperationKind::SetExtendedAttribute || !record.inline_payload.empty()
                ? kInlinePayloadVersion
                : kLegacyVersion)
        : version_override;
    if ((record.operation == OperationKind::SetExtendedAttribute && version != kInlinePayloadVersion) ||
        ((record.operation == OperationKind::RewriteCompressedContent || record.operation == OperationKind::SetVolumeQuotaReserve || record.operation == OperationKind::RenameVolume || record.operation == OperationKind::CreateSnapshot || record.operation == OperationKind::DeleteSnapshot) && version != kInlinePayloadVersion) ||
        (record.operation == OperationKind::RemoveExtendedAttribute && version != kLegacyVersion) ||
        (!record.inline_payload.empty() && version != kInlinePayloadVersion) ||
        (record.unlink_outcome.has_value() != (version == kUnlinkOutcomeVersion)) ||
        !InodeMetadataMutationIsConsistentImpl(record) ||
        !AllocationSizeMutationIsConsistentImpl(record) ||
        !DirectoryRestoreMutationIsConsistentImpl(record) ||
        !InlinePayloadIsConsistentImpl(record) ||
        !ExtendedAttributeMutationIsConsistentImpl(record) ||
        !UnlinkOutcomeIsConsistentImpl(record))
    {
        return {};
    }
    const auto header_size = version == kUnlinkOutcomeVersion
        ? kUnlinkOutcomeHeaderSize
        : version == kInlinePayloadVersion ? kInlinePayloadHeaderSize : kLegacyHeaderSize;
    const auto record_size =
        static_cast<std::uint64_t>(header_size) +
        record.path_utf8.size() +
        record.secondary_path_utf8.size() +
        record.volume_identity.size() +
        record.inline_payload.size() +
        (record.unlink_outcome ? record.unlink_outcome->path_utf8.size() : 0);
    if (record_size > (std::numeric_limits<std::uint32_t>::max)())
    {
        return {};
    }

    buffer.reserve(static_cast<std::size_t>(record_size));
    AppendU32(buffer, kMagic);
    AppendU16(buffer, version);
    AppendU16(buffer, header_size);
    AppendU32(buffer, static_cast<std::uint32_t>(record_size));
    AppendU32(buffer, 0);
    AppendU64(buffer, record.transaction_id);
    AppendU64(buffer, record.sequence);
    AppendU32(buffer, static_cast<std::uint32_t>(record.operation));
    AppendU32(buffer, static_cast<std::uint32_t>(record.state));
    AppendU64(buffer, record.object_id);
    AppendU64(buffer, record.parent_object_id);
    AppendU64(buffer, record.payload_spool_id);
    AppendU64(buffer, record.payload_offset);
    AppendU64(buffer, record.payload_length);
    AppendU64(buffer, record.logical_offset);
    AppendU64(buffer, record.logical_length);
    AppendU64(buffer, record.flags);
    AppendU32(buffer, static_cast<std::uint32_t>(record.path_utf8.size()));
    AppendU32(buffer, static_cast<std::uint32_t>(record.secondary_path_utf8.size()));
    AppendU32(buffer, static_cast<std::uint32_t>(record.volume_identity.size()));
    if (version == kInlinePayloadVersion)
    {
        AppendU32(buffer, static_cast<std::uint32_t>(record.inline_payload.size()));
    }
    else if (record.unlink_outcome)
    {
        const auto& outcome = *record.unlink_outcome;
        AppendU64(buffer, outcome.object_id);
        AppendU64(buffer, outcome.generation_before);
        AppendU64(buffer, outcome.generation_after);
        AppendU64(buffer, outcome.parent_object_id);
        AppendU32(buffer, outcome.links_before);
        AppendU32(buffer, outcome.links_after);
        AppendU32(buffer, static_cast<std::uint32_t>(outcome.path_utf8.size()));
    }
    buffer.insert(buffer.end(), record.payload_sha256.begin(), record.payload_sha256.end());
    buffer.insert(buffer.end(), record.path_utf8.begin(), record.path_utf8.end());
    buffer.insert(buffer.end(), record.secondary_path_utf8.begin(), record.secondary_path_utf8.end());
    buffer.insert(buffer.end(), record.volume_identity.begin(), record.volume_identity.end());
    if (!record.inline_payload.empty())
    {
        buffer.insert(
            buffer.end(),
            reinterpret_cast<const std::uint8_t*>(record.inline_payload.data()),
            reinterpret_cast<const std::uint8_t*>(record.inline_payload.data() + record.inline_payload.size()));
    }
    if (record.unlink_outcome)
    {
        const auto& path = record.unlink_outcome->path_utf8;
        buffer.insert(buffer.end(), path.begin(), path.end());
    }

    StoreU32(buffer, kChecksumOffset, ChecksumRecord(buffer));
    return true;
}

} // namespace

void WriteAheadLog::SetWriterLeaseScopeForTest(std::string scope)
{
    WriterLeaseScope() = std::move(scope);
}

std::vector<std::uint8_t> WriteAheadLog::EncodeForTest(const Record& record, std::uint16_t version_override)
{
    std::vector<std::uint8_t> bytes;
    if (!EncodeWalRecord(record, version_override, bytes)) return {};
    return bytes;
}

bool WriteAheadLog::InlinePayloadIsConsistent(const Record& record)
{
    return InlinePayloadIsConsistentImpl(record);
}

bool WriteAheadLog::AllocationSizeMutationIsConsistent(const Record& record)
{
    return AllocationSizeMutationIsConsistentImpl(record);
}

bool WriteAheadLog::DirectoryRestoreMutationIsConsistent(const Record& record)
{
    return DirectoryRestoreMutationIsConsistentImpl(record);
}

bool WriteAheadLog::InodeMetadataMutationIsConsistent(const Record& record)
{
    return InodeMetadataMutationIsConsistentImpl(record);
}

bool WriteAheadLog::SnapshotIntentIsConsistent(const Record& record)
{ return (record.operation != OperationKind::CreateSnapshot && record.operation != OperationKind::DeleteSnapshot) || InlinePayloadIsConsistentImpl(record); }

bool WriteAheadLog::VolumeRenameIsConsistent(const Record& record)
{ return record.operation != OperationKind::RenameVolume || InlinePayloadIsConsistentImpl(record); }

bool WriteAheadLog::CompressionRewriteIsConsistent(const Record& record)
{
    return record.operation != OperationKind::RewriteCompressedContent || InlinePayloadIsConsistentImpl(record);
}

bool WriteAheadLog::ExtendedAttributeMutationIsConsistent(const Record& record)
{
    return ExtendedAttributeMutationIsConsistentImpl(record);
}

bool WriteAheadLog::UnlinkOutcomeIsConsistent(const Record& record)
{
    return UnlinkOutcomeIsConsistentImpl(record);
}
} // namespace apfsaccess::rw

namespace apfsaccess::rw { bool WriteAheadLog::VolumeQuotaReserveIsConsistent(const Record& record)
{ return record.operation != OperationKind::SetVolumeQuotaReserve || InlinePayloadIsConsistentImpl(record); } }

