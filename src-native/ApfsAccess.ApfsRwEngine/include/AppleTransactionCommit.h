#pragma once

#include "AppleCheckpointPublisher.h"
#include "AppleSpacemanAllocator.h"
#include "ApfsTransactionWriter.h"
#include "ApfsSnapshotStore.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace apfsaccess::rw
{

struct AppleTransactionCommitRequest
{
    AppleSpacemanAllocationPlan allocation_plan;
    std::uint64_t next_object_id = 0;
    std::uint64_t container_object_map_oid = 0;
    std::vector<std::uint64_t> required_checkpoint_xids;
    // Every main-pool block reserved by allocation_plan must be covered once,
    // and no other main-pool block may be supplied here.
    std::vector<AppleCheckpointPhysicalWrite> allocated_main_writes;
    std::vector<AppleCheckpointFileData> file_data;
    // Optional replacements for non-spaceman ephemeral objects.
    std::vector<AppleCheckpointEphemeralObject> additional_ephemeral_objects;
    // The planner knows that nothing it releases belongs to a snapshot, so the snapshots need not be read here.
    bool keeps_snapshots = false;
};

struct AppleTransactionCommitPlan
{
    AppleCheckpointPublicationPlan publication;
};

struct AppleRecoveryCheckpointView
{
    catalog::AppleCheckpointView checkpoint;
    std::vector<std::uint64_t> metadata_blocks;
    std::vector<ApplePhysicalExtentRecord> payload_extents;
};

// Read-only ownership census. Chronological NEW/UPDATE layers are resolved
// against exact per-snapshot mappings; the current live layer is checked too.
// Metadata includes shared/live inventory roots conservatively. Payload may
// overlap between snapshot views and is never summed into live refcounts.
// Source must remain stable, store-relative, and bound to this current
// authoritative checkpoint. Failure clears the entire output. A supplied read
// budget is shared; otherwise a bounded default is installed for this walk.
struct AppleSnapshotRetentionView
{
    std::vector<catalog::ApfsSnapshotIdentity> identities;
    std::vector<std::uint64_t> metadata_blocks;
    std::vector<ApplePhysicalExtentRecord> payload_extents;
};
bool LoadAppleSnapshotRetention(const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    AppleSnapshotRetentionView& out_retention, std::string& out_error);

// source and payload blocks are relative to the same store as the exact,
// authoritative checkpoint. Traverses every volume's current metadata and
// requires allocated, non-queued payload outside metadata/reserved ranges.
bool ValidateAppleCheckpointPayloadOwnership(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const std::vector<ApplePhysicalExtentRecord>& payload_extents,
    std::string& out_error);

// Reloads and traverses exact historical metadata, proving current ownership
// before allocation. Payload ranges require complete extent ownership and
// continuous allocation/queue history. Current XID is already protected.
bool LoadAppleRecoveryCheckpoints(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const std::vector<std::uint64_t>& required_checkpoint_xids,
    std::vector<AppleRecoveryCheckpointView>& out_checkpoints,
    std::string& out_error);

struct AppleVolumeReplayBoundary
{
    std::uint64_t preimage_checkpoint_xid = 0;
    // Present when this volume first changed after the accepted preimage.
    // The caller must still prove that change matches its accepted mutations.
    std::optional<std::uint64_t> first_changed_checkpoint_xid;
};

// Follows the retained checkpoint chain from the original WAL preimage. Only
// checkpoints with identical selected-volume roots can advance the preimage.
// This is a read-only boundary proof, not an applied-transaction receipt.
bool FindAppleVolumeReplayBoundary(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    std::uint64_t volume_object_id,
    std::uint64_t accepted_preimage_xid,
    AppleVolumeReplayBoundary& out_boundary,
    std::string& out_error);

// Complete snapshot/live/sibling graph for runtime preimage hashing.
bool LoadAppleSnapshotCheckpointOwners(const catalog::RandomAccessSource&,
    const catalog::AppleCheckpointView&,std::vector<std::uint64_t>&,
    std::vector<ApplePhysicalExtentRecord>&,std::string&);

// Composes a verified spaceman allocation with staged payload/metadata and a
// complete checkpoint-data generation. This function performs no writes.
// A container with snapshots needs request.keeps_snapshots.
bool PlanAppleTransactionCommit(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const AppleTransactionCommitRequest& request,
    AppleTransactionCommitPlan& out_plan,
    std::string& out_error);

// The complete ephemeral object set of the next checkpoint: the updated space
// manager and free-queue nodes, every other object carried over, and the queue
// nodes they replace retired. Allocator writes join the publication as well.
bool PlanCheckpointEphemeralObjects(const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint, const catalog::AppleSpacemanView& updated_spaceman,
    const std::vector<AppleSpacemanPlannedWrite>& writes, const std::vector<AppleCheckpointEphemeralObject>& additional,
    std::uint64_t transaction_xid, AppleCheckpointPublicationRequest& publication, std::string& out_error);

// Explicit snapshot-aware read-only recovery census. Includes every historical
// snapshot owner and resolved live UPDATE layer, then uses the same allocation,
// retirement-queue and bitmap-rotation continuity proof as ordinary pins.
// This is not WAL acceptance, a receipt, or authorization to retire any pin.
bool LoadAppleSnapshotRecoveryCheckpoints(const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const std::vector<std::uint64_t>& required_checkpoint_xids,
    std::vector<AppleRecoveryCheckpointView>& out_checkpoints, std::string& out_error);

} // namespace apfsaccess::rw
