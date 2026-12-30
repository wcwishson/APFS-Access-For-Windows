#pragma once
// Snapshots for tests: takes and removes them, and changes a volume that has some, from its complete list of records.
#include "SnapshotTestFixture.h"
#include "AppleVolumeTransaction.h"
#include "../src/SnapshotPlanningSource.h"

#include <algorithm>

namespace apfsaccess::rw
{
struct AppleSnapshotCreateRequest
{
    std::uint64_t volume_object_id = 0;
    std::string name_utf8;
    std::uint64_t creation_time_ns = 0;
    std::vector<std::uint64_t> required_checkpoint_xids;
};
struct AppleSnapshotDeleteRequest
{
    catalog::ApfsSnapshotIdentity expected;
    std::vector<std::uint64_t> required_checkpoint_xids;
};
struct AppleSnapshotPlan
{
    AppleTransactionCommitPlan commit;
    catalog::ApfsSnapshotIdentity identity;
};

inline bool PlanAppleSnapshotCreate(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& checkpoint,
    const AppleSnapshotCreateRequest& request, AppleSnapshotPlan& plan, std::string& error)
{
    plan = {};
    if (!PlanVolumeSnapshot(source, checkpoint, {request.volume_object_id, request.name_utf8, request.creation_time_ns,
            request.required_checkpoint_xids}, plan.commit, error)) return false;
    const SnapshotPublicationSource after(source, plan.commit.publication);
    const auto next = catalog::LoadAppleCheckpointView(after, 0, after.SizeBytes(), error);
    if (!next) return false;
    const auto volume = std::find_if(next->volumes.begin(), next->volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == request.volume_object_id; });
    std::vector<catalog::ApfsSnapshotInfo> all;
    if (volume == next->volumes.end() || !testfixture::EnumerateFully(after, {0, after.SizeBytes(),
            next->container.superblock.uuid_hex, volume->superblock.uuid_hex, request.volume_object_id,
            next->container.superblock.xid}, all, error) || all.empty()) return false;
    plan.identity = all.back().identity;
    return true;
}

inline bool PlanAppleSnapshotDelete(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& checkpoint,
    const AppleSnapshotDeleteRequest& request, AppleSnapshotPlan& plan, std::string& error)
{
    plan = {};
    return PlanVolumeSnapshot(source, checkpoint, {request.expected.scope.volume_oid, {}, 0, request.required_checkpoint_xids,
        request.expected.snapshot_xid}, plan.commit, error);
}

// request.filesystem_records: every record of the volume after the change.
inline bool PlanWholeVolumeSave(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& checkpoint,
    const AppleVolumeTransactionRequest& request, AppleVolumeTransactionPlan& plan, std::string& error)
{
    plan = {};
    const auto volume = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == request.volume_object_id; });
    if (volume == checkpoint.volumes.end()) { error = "AppleVolumeTransactionVolumeMissing"; return false; }
    catalog::BtreeReadPolicy policy;
    policy.enforce_object_identity = true;
    policy.root_object_id = volume->root_tree.object_id;
    policy.storage_type = volume->root_tree.type;
    policy.subtype = volume->root_tree.subtype;
    std::vector<catalog::BtreeRecord> before;
    if (!catalog::ReadBtreeLeafRecords(source, checkpoint.container.superblock.block_size, volume->root_tree.physical_block, false,
            volume->superblock.omap_oid, checkpoint.container.superblock.xid, policy, before, error)) return false;
    const auto result = PlanPlainVolumeSave(source, checkpoint, request, before, plan, error);
    if (result == PlainVolumeSaveResult::Unsupported && error.empty()) error = "PlainVolumeSaveUnsupported";
    return result == PlainVolumeSaveResult::Planned;
}
}
