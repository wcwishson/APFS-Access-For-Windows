#include "FreshTestVolume.h"
#include "MetadataStore.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace
{
constexpr std::size_t kContainerBytes = 64 * 1024 * 1024;
constexpr std::uint32_t kBlockSize = 4096;
constexpr std::uint64_t kTotalBlocks = 16384;
constexpr std::uint64_t kInitialCheckpointXid = 1;
constexpr std::uint64_t kSpacemanObjectId = 0x2A;
constexpr std::uint64_t kVolumeRootObject = 0x54;
constexpr std::uint32_t kNxsbMagic = 0x4253584E; // NXSB
constexpr std::uint64_t kNativeCheckpointBandStartBlock = kTotalBlocks - 128;
constexpr std::uint64_t kNativeSpacemanCheckpointStartBlock = kNativeCheckpointBandStartBlock + 4;

bool CreateSyntheticContainer(const std::filesystem::path& image_path)
{
    return apfsaccess::rw::fresh_test::Create(image_path);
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

struct MutationStateSnapshot
{
    std::size_t pending_mutations = 0;
    std::size_t pending_object_map_updates = 0;
    std::size_t pending_allocations = 0;
    std::size_t pending_deallocations = 0;
    apfsaccess::rw::MetadataStore::PendingState pending;
    std::size_t working_inodes = 0;
    std::size_t working_free_extents = 0;
    std::uint64_t working_free_extent_bytes = 0;
};

MutationStateSnapshot SnapshotMutationState(const apfsaccess::rw::MetadataStore& store)
{
    return MutationStateSnapshot
    {
        store.PendingMutationCount(),
        store.PendingObjectMapUpdateCount(),
        store.PendingAllocationCount(),
        store.PendingDeallocationCount(),
        store.CapturePendingState(),
        store.DebugWorkingInodeCount(),
        store.DebugWorkingFreeExtentCount(),
        store.DebugWorkingFreeExtentTotalBytes(),
    };
}

bool MutationStateMatches(
    const apfsaccess::rw::MetadataStore& store,
    const MutationStateSnapshot& expected,
    const std::string& label)
{
    const auto actual = SnapshotMutationState(store);
    return Require(
        actual.pending_mutations == expected.pending_mutations &&
            actual.pending_object_map_updates == expected.pending_object_map_updates &&
            actual.pending_allocations == expected.pending_allocations &&
            actual.pending_deallocations == expected.pending_deallocations &&
            actual.pending == expected.pending &&
            actual.working_inodes == expected.working_inodes &&
            actual.working_free_extents == expected.working_free_extents &&
            actual.working_free_extent_bytes == expected.working_free_extent_bytes,
        label);
}

bool TestRenameReplaceRollbackBeforePersist(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "rename_replace_fault.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "RenameReplaceFault: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"RenameReplaceFault",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "RenameReplaceFault: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "RenameReplaceFault: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "RenameReplaceFault: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "RenameReplaceFault: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_docs{};
    create_docs.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_docs.path = L"\\docs";
    ok &= ExpectMutationStatus(
        store,
        create_docs,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplaceFault: create docs should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_source{};
    create_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_source.path = L"\\docs\\source.txt";
    ok &= ExpectMutationStatus(
        store,
        create_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplaceFault: create source should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_source{};
    write_source.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_source.path = L"\\docs\\source.txt";
    write_source.length = 1536;
    ok &= ExpectMutationStatus(
        store,
        write_source,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplaceFault: write source should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_target{};
    create_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_target.path = L"\\docs\\target.txt";
    ok &= ExpectMutationStatus(
        store,
        create_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplaceFault: create target should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_target{};
    write_target.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_target.path = L"\\docs\\target.txt";
    write_target.length = 640;
    ok &= ExpectMutationStatus(
        store,
        write_target,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplaceFault: write target should apply");

    const auto source_payload = BuildPatternPayload(1536, 0x12);
    const auto target_payload = BuildPatternPayload(640, 0xA5);
    staged_payloads[L"\\docs\\source.txt"] = source_payload;
    staged_payloads[L"\\docs\\target.txt"] = target_payload;

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "RenameReplaceFault: baseline commit should succeed");
    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 1),
        "RenameReplaceFault: baseline commit should advance xid");

    const auto source_before = store.LookupCommittedInodeByPath(L"\\docs\\source.txt");
    const auto target_before = store.LookupCommittedInodeByPath(L"\\docs\\target.txt");
    ok &= Require(source_before.has_value(), "RenameReplaceFault: source inode should exist before replacement");
    ok &= Require(target_before.has_value(), "RenameReplaceFault: target inode should exist before replacement");
    if (!source_before.has_value() || !target_before.has_value())
    {
        return false;
    }

    apfsaccess::rw::MetadataStore::MutationRequest rename_replace{};
    rename_replace.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    rename_replace.path = L"\\docs\\source.txt";
    rename_replace.secondary_path = L"\\docs\\target.txt";
    rename_replace.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        rename_replace,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "RenameReplaceFault: replacement rename mutation should apply");
    staged_payloads[L"\\docs\\target.txt"] = source_payload;

    store.SetCommitStageHook([](std::string_view stage)
    {
        return stage != "before-apple-publish";
    });
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::PersistFailed,
        "RenameReplaceFault: commit should fail before-apple-publish");
    store.SetCommitStageHook({});

    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 1),
        "RenameReplaceFault: failed persist should not advance xid");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\docs\\source.txt").has_value(),
        "RenameReplaceFault: source path should remain visible after rollback");
    const auto target_after_failure = store.LookupCommittedInodeByPath(L"\\docs\\target.txt");
    ok &= Require(target_after_failure.has_value(), "RenameReplaceFault: target should remain visible after rollback");
    if (target_after_failure.has_value())
    {
        ok &= Require(
            target_after_failure->object_id == target_before->object_id,
            "RenameReplaceFault: target object should not change on before-apple-publish rollback");
        ok &= Require(
            target_after_failure->logical_size == target_before->logical_size,
            "RenameReplaceFault: target size should be unchanged on rollback");
    }

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "RenameReplaceFault: retry commit should succeed after rollback");
    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 2),
        "RenameReplaceFault: retry commit should advance xid");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\docs\\source.txt").has_value(),
        "RenameReplaceFault: source path should be gone after replacement success");

    const auto target_after_success = store.LookupCommittedInodeByPath(L"\\docs\\target.txt");
    ok &= Require(target_after_success.has_value(), "RenameReplaceFault: target should exist after replacement success");
    if (target_after_success.has_value())
    {
        ok &= Require(
            target_after_success->object_id == source_before->object_id,
            "RenameReplaceFault: target path should adopt source object after replacement");
        ok &= Require(
            target_after_success->logical_size == static_cast<std::uint64_t>(source_payload.size()),
            "RenameReplaceFault: target size should match source payload after replacement");
    }

    return ok;
}

bool TestDeleteDirectoryRollbackOnDeviceWriteFault(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "delete_directory_fault.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "DeleteDirectoryFault: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"DeleteDirectoryFault",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "DeleteDirectoryFault: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "DeleteDirectoryFault: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "DeleteDirectoryFault: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "DeleteDirectoryFault: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_tree{};
    create_tree.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_tree.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        create_tree,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DeleteDirectoryFault: create tree should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_leaf{};
    create_leaf.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_leaf.path = L"\\tree\\leaf.bin";
    ok &= ExpectMutationStatus(
        store,
        create_leaf,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DeleteDirectoryFault: create leaf should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_leaf{};
    write_leaf.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_leaf.path = L"\\tree\\leaf.bin";
    write_leaf.length = 512;
    ok &= ExpectMutationStatus(
        store,
        write_leaf,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DeleteDirectoryFault: write leaf should apply");
    staged_payloads[L"\\tree\\leaf.bin"] = BuildPatternPayload(512, 0x73);

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DeleteDirectoryFault: baseline commit should succeed");
    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 1),
        "DeleteDirectoryFault: baseline commit should advance xid");

    apfsaccess::rw::MetadataStore::MutationRequest delete_tree{};
    delete_tree.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_tree.path = L"\\tree";
    ok &= ExpectMutationStatus(
        store,
        delete_tree,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "DeleteDirectoryFault: deleting non-empty tree should fail");

    apfsaccess::rw::MetadataStore::MutationRequest delete_leaf{};
    delete_leaf.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_leaf.path = L"\\tree\\leaf.bin";
    ok &= ExpectMutationStatus(
        store,
        delete_leaf,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DeleteDirectoryFault: deleting leaf should apply");

    ok &= ExpectMutationStatus(
        store,
        delete_tree,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "DeleteDirectoryFault: deleting now-empty tree should apply");

    store.SetCommitStageHook([](std::string_view stage)
    {
        return stage != "before-apple-publish";
    });
    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::PersistFailed,
        "DeleteDirectoryFault: commit should fail before-apple-publish");
    store.SetCommitStageHook({});

    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 1),
        "DeleteDirectoryFault: before-device-write failure should not advance xid");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\tree").has_value(),
        "DeleteDirectoryFault: tree should remain after rollback");
    ok &= Require(
        store.LookupCommittedInodeByPath(L"\\tree\\leaf.bin").has_value(),
        "DeleteDirectoryFault: leaf should remain after rollback");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "DeleteDirectoryFault: retry commit should succeed");
    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 2),
        "DeleteDirectoryFault: retry commit should advance xid");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\tree").has_value(),
        "DeleteDirectoryFault: tree should be removed after successful retry");
    ok &= Require(
        !store.LookupCommittedInodeByPath(L"\\tree\\leaf.bin").has_value(),
        "DeleteDirectoryFault: leaf should be removed after successful retry");

    return ok;
}

bool TestOversizedWriteMutationIsAtomic(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "oversized_write_atomic.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "OversizedWriteAtomic: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"OversizedWriteAtomic",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "OversizedWriteAtomic: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "OversizedWriteAtomic: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "OversizedWriteAtomic: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "OversizedWriteAtomic: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_baseline{};
    create_baseline.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_baseline.path = L"\\baseline.bin";
    ok &= ExpectMutationStatus(
        store,
        create_baseline,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "OversizedWriteAtomic: create baseline file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_baseline{};
    write_baseline.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_baseline.path = L"\\baseline.bin";
    write_baseline.length = 1024;
    ok &= ExpectMutationStatus(
        store,
        write_baseline,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "OversizedWriteAtomic: write baseline file should apply");
    staged_payloads[L"\\baseline.bin"] = BuildPatternPayload(1024, 0x48);

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "OversizedWriteAtomic: baseline commit should succeed");
    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 1),
        "OversizedWriteAtomic: baseline commit should advance xid");

    apfsaccess::rw::MetadataStore::MutationRequest create_pending{};
    create_pending.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_pending.path = L"\\pending.bin";
    ok &= ExpectMutationStatus(
        store,
        create_pending,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "OversizedWriteAtomic: create pending file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_pending{};
    write_pending.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_pending.path = L"\\pending.bin";
    write_pending.length = 2048;
    ok &= ExpectMutationStatus(
        store,
        write_pending,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "OversizedWriteAtomic: write pending file should apply");
    staged_payloads[L"\\pending.bin"] = BuildPatternPayload(2048, 0x6B);
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == 1,
        "OversizedWriteAtomic: pending write should add one payload object before failed mutation");
    ok &= Require(
        store.PendingPayloadByteEstimate() == 2048,
        "OversizedWriteAtomic: pending write should add payload bytes before failed mutation");

    const auto pending_mutations_before = store.PendingMutationCount();
    const auto pending_omap_before = store.PendingObjectMapUpdateCount();
    const auto pending_alloc_before = store.PendingAllocationCount();
    const auto pending_dealloc_before = store.PendingDeallocationCount();
    const auto pending_state_before = store.CapturePendingState();
    const auto pending_payload_objects_before = store.PendingPayloadObjectSummaryCount();
    const auto pending_payload_bytes_before = store.PendingPayloadByteEstimate();

    apfsaccess::rw::MetadataStore::MutationRequest oversized_write{};
    oversized_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    oversized_write.path = L"\\pending.bin";
    oversized_write.length = static_cast<std::uint64_t>(kContainerBytes) + (2ull * static_cast<std::uint64_t>(kBlockSize));
    ok &= ExpectMutationStatus(
        store,
        oversized_write,
        apfsaccess::rw::MetadataStore::MutationStatus::AllocationFailed,
        "OversizedWriteAtomic: oversized write should fail with allocation failure");

    ok &= Require(
        store.PendingMutationCount() == pending_mutations_before &&
            store.PendingObjectMapUpdateCount() == pending_omap_before &&
            store.PendingAllocationCount() == pending_alloc_before &&
            store.PendingDeallocationCount() == pending_dealloc_before &&
            store.CapturePendingState() == pending_state_before,
        "OversizedWriteAtomic: failed oversized write should not mutate pending state");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == pending_payload_objects_before &&
            store.PendingPayloadByteEstimate() == pending_payload_bytes_before,
        "OversizedWriteAtomic: failed oversized write should preserve pending payload summary");

    const auto pending_mutations_before_overflow = store.PendingMutationCount();
    const auto pending_omap_before_overflow = store.PendingObjectMapUpdateCount();
    const auto pending_alloc_before_overflow = store.PendingAllocationCount();
    const auto pending_dealloc_before_overflow = store.PendingDeallocationCount();
    const auto pending_state_before_overflow = store.CapturePendingState();
    const auto pending_payload_objects_before_overflow = store.PendingPayloadObjectSummaryCount();
    const auto pending_payload_bytes_before_overflow = store.PendingPayloadByteEstimate();

    apfsaccess::rw::MetadataStore::MutationRequest overflow_write{};
    overflow_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    overflow_write.path = L"\\pending.bin";
    overflow_write.offset = (std::numeric_limits<std::uint64_t>::max() - 2048ull);
    overflow_write.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        overflow_write,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "OversizedWriteAtomic: overflowed write should fail with invalid request");

    ok &= Require(
        store.PendingMutationCount() == pending_mutations_before_overflow &&
            store.PendingObjectMapUpdateCount() == pending_omap_before_overflow &&
            store.PendingAllocationCount() == pending_alloc_before_overflow &&
            store.PendingDeallocationCount() == pending_dealloc_before_overflow &&
            store.CapturePendingState() == pending_state_before_overflow,
        "OversizedWriteAtomic: failed overflowed write should not mutate pending state");
    ok &= Require(
        store.PendingPayloadObjectSummaryCount() == pending_payload_objects_before_overflow &&
            store.PendingPayloadByteEstimate() == pending_payload_bytes_before_overflow,
        "OversizedWriteAtomic: failed overflowed write should preserve pending payload summary");

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "OversizedWriteAtomic: commit after oversized-write failure should still succeed for prior staged mutation");
    ok &= Require(
        store.LastCommittedXid().value_or(0) == (kInitialCheckpointXid + 2),
        "OversizedWriteAtomic: commit should advance xid after applying prior staged mutation");

    const auto pending_inode = store.LookupCommittedInodeByPath(L"\\pending.bin");
    ok &= Require(
        pending_inode.has_value(),
        "OversizedWriteAtomic: pending file should exist after commit");
    if (pending_inode.has_value())
    {
        ok &= Require(
            !pending_inode->is_directory,
            "OversizedWriteAtomic: pending inode should be a file");
        ok &= Require(
            pending_inode->logical_size == 2048 && pending_inode->data_physical_address != 0,
            "OversizedWriteAtomic: failed oversized write should preserve earlier valid payload extent");
    }

    std::vector<std::byte> pending_payload;
    ok &= Require(
        store.ReadCommittedFileRange(L"\\pending.bin", 0, 2048, pending_payload),
        "OversizedWriteAtomic: pending payload should be readable after failed oversized writes");
    ok &= Require(
        pending_payload == staged_payloads[L"\\pending.bin"],
        "OversizedWriteAtomic: pending payload should match earlier valid bytes");

    return ok;
}

bool TestFailedMutationRollbackStateEquivalence(const std::filesystem::path& run_root)
{
    const auto image_path = run_root / "failed_mutation_rollback.apfs.img";
    if (!CreateSyntheticContainer(image_path))
    {
        return Require(false, "FailedMutationRollback: unable to create synthetic container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        image_path.wstring(),
        L"FailedMutationRollback",
    };
    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(store.LoadContainerSuperblocks(), "FailedMutationRollback: LoadContainerSuperblocks should succeed");
    ok &= Require(store.LoadObjectMap(), "FailedMutationRollback: LoadObjectMap should succeed");
    ok &= Require(store.LoadSpacemanState(), "FailedMutationRollback: LoadSpacemanState should succeed");
    ok &= Require(store.PrepareNativeWritePath(), "FailedMutationRollback: PrepareNativeWritePath should succeed");

    std::unordered_map<std::wstring, std::vector<std::byte>> staged_payloads;
    ConfigurePayloadProvider(store, staged_payloads);

    apfsaccess::rw::MetadataStore::MutationRequest create_dir{};
    create_dir.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    create_dir.path = L"\\dir";
    ok &= ExpectMutationStatus(
        store,
        create_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FailedMutationRollback: create dir should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_child_dir = create_dir;
    create_child_dir.path = L"\\dir\\child";
    ok &= ExpectMutationStatus(
        store,
        create_child_dir,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FailedMutationRollback: create child dir should apply");

    apfsaccess::rw::MetadataStore::MutationRequest create_file{};
    create_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    create_file.path = L"\\file.bin";
    ok &= ExpectMutationStatus(
        store,
        create_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FailedMutationRollback: create file should apply");

    apfsaccess::rw::MetadataStore::MutationRequest write_file{};
    write_file.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    write_file.path = L"\\file.bin";
    write_file.length = 4096;
    ok &= ExpectMutationStatus(
        store,
        write_file,
        apfsaccess::rw::MetadataStore::MutationStatus::Applied,
        "FailedMutationRollback: write file should apply");
    staged_payloads[L"\\file.bin"] = BuildPatternPayload(4096, 0x3A);

    ok &= ExpectCommitStatus(
        store,
        apfsaccess::rw::MetadataStore::CommitStatus::Committed,
        "FailedMutationRollback: baseline commit should succeed");

    const auto root = store.LookupCommittedInodeByPath(L"\\");
    const auto dir = store.LookupCommittedInodeByPath(L"\\dir");
    const auto file_before = store.LookupCommittedInodeByPath(L"\\file.bin");
    if (!Require(root.has_value() && dir.has_value() && file_before.has_value(), "FailedMutationRollback: baseline paths should exist"))
    {
        return false;
    }

    auto state = SnapshotMutationState(store);
    apfsaccess::rw::MetadataStore::MutationRequest duplicate_create{};
    duplicate_create.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateFile;
    duplicate_create.path = L"\\file.bin";
    ok &= ExpectMutationStatus(
        store,
        duplicate_create,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "FailedMutationRollback: duplicate create should fail");
    ok &= MutationStateMatches(store, state, "FailedMutationRollback: duplicate create should preserve mutation state");
    ok &= Require(
        store.DebugLookupWorkingInodeByPath(L"\\file.bin").has_value(),
        "FailedMutationRollback: duplicate create should preserve working file");

    state = SnapshotMutationState(store);
    apfsaccess::rw::MetadataStore::MutationRequest replace_non_empty{};
    replace_non_empty.operation = apfsaccess::rw::MetadataStore::MutationOperation::CreateDirectory;
    replace_non_empty.path = L"\\dir";
    replace_non_empty.replace_if_exists = true;
    ok &= ExpectMutationStatus(
        store,
        replace_non_empty,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "FailedMutationRollback: replacing non-empty directory should fail");
    ok &= MutationStateMatches(store, state, "FailedMutationRollback: non-empty replace should preserve mutation state");
    ok &= Require(
        store.DebugWorkingDirectoryChildCount(dir->object_id) == 1,
        "FailedMutationRollback: non-empty replace should preserve directory child count");

    state = SnapshotMutationState(store);
    apfsaccess::rw::MetadataStore::MutationRequest missing_parent_rename{};
    missing_parent_rename.operation = apfsaccess::rw::MetadataStore::MutationOperation::Rename;
    missing_parent_rename.path = L"\\file.bin";
    missing_parent_rename.secondary_path = L"\\missing\\file.bin";
    ok &= ExpectMutationStatus(
        store,
        missing_parent_rename,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "FailedMutationRollback: rename into missing parent should fail");
    ok &= MutationStateMatches(store, state, "FailedMutationRollback: missing-parent rename should preserve mutation state");
    ok &= Require(
        store.DebugLookupWorkingInodeByPath(L"\\file.bin").has_value() &&
            !store.DebugLookupWorkingInodeByPath(L"\\missing\\file.bin").has_value(),
        "FailedMutationRollback: missing-parent rename should preserve source and destination paths");

    state = SnapshotMutationState(store);
    apfsaccess::rw::MetadataStore::MutationRequest delete_non_empty{};
    delete_non_empty.operation = apfsaccess::rw::MetadataStore::MutationOperation::Delete;
    delete_non_empty.path = L"\\dir";
    ok &= ExpectMutationStatus(
        store,
        delete_non_empty,
        apfsaccess::rw::MetadataStore::MutationStatus::InvalidRequest,
        "FailedMutationRollback: delete non-empty directory should fail");
    ok &= MutationStateMatches(store, state, "FailedMutationRollback: delete non-empty directory should preserve mutation state");
    ok &= Require(
        store.DebugWorkingDirectoryChildCount(dir->object_id) == 1,
        "FailedMutationRollback: delete non-empty directory should preserve child count");

    state = SnapshotMutationState(store);
    const auto file_size_before = file_before->logical_size;
    const auto file_physical_before = file_before->data_physical_address;
    apfsaccess::rw::MetadataStore::MutationRequest oversized_write{};
    oversized_write.operation = apfsaccess::rw::MetadataStore::MutationOperation::Write;
    oversized_write.path = L"\\file.bin";
    oversized_write.length = static_cast<std::uint64_t>(kContainerBytes) + (2ull * static_cast<std::uint64_t>(kBlockSize));
    ok &= ExpectMutationStatus(
        store,
        oversized_write,
        apfsaccess::rw::MetadataStore::MutationStatus::AllocationFailed,
        "FailedMutationRollback: oversized write should fail");
    ok &= MutationStateMatches(store, state, "FailedMutationRollback: oversized write should preserve mutation state");
    const auto working_file_after_write = store.DebugLookupWorkingInodeByPath(L"\\file.bin");
    ok &= Require(
        working_file_after_write.has_value() &&
            working_file_after_write->logical_size == file_size_before &&
            working_file_after_write->data_physical_address == file_physical_before,
        "FailedMutationRollback: oversized write should preserve working inode extent");

    state = SnapshotMutationState(store);
    apfsaccess::rw::MetadataStore::MutationRequest oversized_set_size{};
    oversized_set_size.operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    oversized_set_size.path = L"\\file.bin";
    oversized_set_size.length = static_cast<std::uint64_t>(kContainerBytes) + (2ull * static_cast<std::uint64_t>(kBlockSize));
    ok &= ExpectMutationStatus(
        store,
        oversized_set_size,
        apfsaccess::rw::MetadataStore::MutationStatus::AllocationFailed,
        "FailedMutationRollback: oversized SetFileSize should fail");
    ok &= MutationStateMatches(store, state, "FailedMutationRollback: oversized SetFileSize should preserve mutation state");
    const auto working_file_after_set_size = store.DebugLookupWorkingInodeByPath(L"\\file.bin");
    ok &= Require(
        working_file_after_set_size.has_value() &&
            working_file_after_set_size->logical_size == file_size_before &&
            working_file_after_set_size->data_physical_address == file_physical_before,
        "FailedMutationRollback: oversized SetFileSize should preserve working inode extent");

    return ok;
}

bool TestNonFixtureBootstrapTelemetryDefaults(const std::filesystem::path& run_root)
{
    const auto non_fixture_path = run_root / "bootstrap_commit_mode_defaults.bin";
    if (!CreateSyntheticContainer(non_fixture_path))
    {
        return Require(false, "NonFixtureBootstrapTelemetry: unable to create synthetic non-fixture container");
    }

    apfsaccess::rw::fresh_test::Context context
    {
        non_fixture_path.wstring(),
        L"NonFixtureBootstrapTelemetry",
    };

    apfsaccess::rw::MetadataStore store(context);
    bool ok = true;
    ok &= Require(
        store.ActiveCommitModel() == apfsaccess::rw::MetadataStore::NativeWriteCommitModel::CanonicalApfsCheckpoint,
        "NonFixtureBootstrapTelemetry: non-fixture constructor state should report canonical commit model independent of readiness");
    ok &= Require(
        store.LastCommitBlobMagic() == "APFSRWCANON3",
        "NonFixtureBootstrapTelemetry: non-fixture constructor state should default commit-blob telemetry to canonical magic");
    return ok;
}

} // namespace

// Interrupts an ordinary save at each of its stages, or tears the first disk write after it. Reopened, the volume holds either
// all of the old state or all of the new one, and takes the next save.
bool TestInterruptedSaveReopensWhole(const std::filesystem::path& run_root)
{
    using Store = apfsaccess::rw::MetadataStore;
    using Operation = Store::MutationOperation;
    struct Case { std::string_view stage; bool saved; const wchar_t* tear = nullptr; };
    bool ok = true;
    std::vector<Case> cases{{"before-apple-publish", false}, {"before-apple-checkpoint-switch", false},
        {"before-apple-final-flush", true}, {"after-apple-publish", true}};
    for (const auto* tear : {L"zero-bytes", L"first-sector", L"first-half", L"all-except-last-sector", L"corrupt-one-byte"})
        for (const auto* stage : {"before-apple-publish", "before-apple-checkpoint-switch"}) cases.push_back({stage, false, tear});
    for (const auto& [stage, stage_saves, tear] : cases)
    {
        const auto image_path = run_root / (std::string(stage) + (tear ? std::filesystem::path(tear).string() : "") + ".img");
        if (!CreateSyntheticContainer(image_path)) return Require(false, "InterruptedSave: unable to create a volume");
        apfsaccess::rw::fresh_test::Context context(image_path.wstring(), L"InterruptedSave");
        context.crash_replay_mode = L"ReplayIfSafe";
        const auto apply = [&](Store& store, Operation operation, const wchar_t* path, std::uint64_t length) {
            Store::MutationRequest request{};
            request.operation = operation;
            request.path = path;
            request.length = length;
            return Require(store.ApplyMutation(request) == Store::MutationStatus::Applied, "InterruptedSave: change should apply");
        };
        const auto old_bytes = BuildPatternPayload(9000, 0x2E), new_bytes = BuildPatternPayload(5000, 0x71);
        std::unordered_map<std::wstring, std::vector<std::byte>> payloads;
        {
            Store store(context);
            ok &= Require(store.PrepareNativeWritePath(), "InterruptedSave: volume should open");
            ConfigurePayloadProvider(store, payloads);
            payloads[L"\\kept.bin"] = old_bytes;
            ok &= apply(store, Operation::CreateFile, L"\\kept.bin", 0) && apply(store, Operation::Write, L"\\kept.bin", old_bytes.size());
            ok &= ExpectCommitStatus(store, Store::CommitStatus::Committed, "InterruptedSave: first save should succeed");
            payloads[L"\\kept.bin"] = new_bytes;
            payloads[L"\\second.bin"] = old_bytes;
            ok &= apply(store, Operation::SetFileSize, L"\\kept.bin", new_bytes.size()) && apply(store, Operation::Write, L"\\kept.bin", new_bytes.size());
            ok &= apply(store, Operation::CreateFile, L"\\second.bin", 0) && apply(store, Operation::Write, L"\\second.bin", old_bytes.size());
            bool reached = false;
            store.SetCommitStageHook([&, stop = stage, how = tear](std::string_view at) {
                if (at != stop) return true;
                reached = true;
                if (how) SetEnvironmentVariableW(L"APFSACCESS_RW_FAULT_WRITE", how);
                return how != nullptr;
            });
            ok &= Require(store.CommitPendingMutations() != Store::CommitStatus::Committed && reached && store.PendingMutationCount() != 0,
                "InterruptedSave: the save should stop at the stage and keep its changes");
            SetEnvironmentVariableW(L"APFSACCESS_RW_FAULT_WRITE", nullptr);
        }
        Store reopened(context);
        std::vector<std::byte> bytes;
        ok &= Require(reopened.PrepareNativeWritePath() && reopened.IsCommitPathReady() && !reopened.IsRecoveryRequired(), "InterruptedSave: volume should reopen for writing");
        // A superblock ends well before its block does, so a torn one can still be complete.
        const bool saved = tear && stage == "before-apple-checkpoint-switch" ? reopened.LastCommittedXid() == kInitialCheckpointXid + 2 : stage_saves;
        ok &= Require(reopened.LastCommittedXid().value_or(0) == kInitialCheckpointXid + (saved ? 2 : 1), "InterruptedSave: the reopened save number should be the last complete one");
        const auto& kept = saved ? new_bytes : old_bytes;
        ok &= Require(reopened.LookupCommittedInodeByPath(L"\\kept.bin").value_or(Store::InodeRecord{}).logical_size == kept.size() &&
            reopened.ReadCommittedFileRange(L"\\kept.bin", 0, static_cast<std::uint32_t>(kept.size()), bytes) && bytes == kept, "InterruptedSave: the changed file should be wholly old or wholly new");
        ok &= Require(reopened.LookupCommittedInodeByPath(L"\\second.bin").has_value() == saved, "InterruptedSave: the new file should exist only in the new state");
        ConfigurePayloadProvider(reopened, payloads);
        ok &= apply(reopened, Operation::CreateDirectory, L"\\after", 0);
        ok &= ExpectCommitStatus(reopened, Store::CommitStatus::Committed, "InterruptedSave: the next save should succeed");
    }
    return ok;
}

int main()
{
    apfsaccess::rw::MetadataStore::VerifyAdoptedChangesForTest();
    bool ok = true;
    std::error_code ec;
    const auto unique_id = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto run_root = std::filesystem::temp_directory_path(ec) / ("ApfsAccessRwConformanceFaultTests_" + std::to_string(unique_id));
    if (ec)
    {
        std::cerr << "[FAIL] unable to access temporary directory for conformance-fault tests" << std::endl;
        return 1;
    }

    std::filesystem::remove_all(run_root, ec);
    ec.clear();
    std::filesystem::create_directories(run_root, ec);
    if (ec)
    {
        std::cerr << "[FAIL] unable to create conformance-fault test directory" << std::endl;
        return 1;
    }

    ok &= TestRenameReplaceRollbackBeforePersist(run_root);
    ok &= TestInterruptedSaveReopensWhole(run_root);
    ok &= TestDeleteDirectoryRollbackOnDeviceWriteFault(run_root);
    ok &= TestOversizedWriteMutationIsAtomic(run_root);
    ok &= TestFailedMutationRollbackStateEquivalence(run_root);
    ok &= TestNonFixtureBootstrapTelemetryDefaults(run_root);

    std::filesystem::remove_all(run_root, ec);
    if (!ok)
    {
        return 1;
    }

    std::cout << "[PASS] MetadataStoreConformanceFaultTests" << std::endl;
    return 0;
}
