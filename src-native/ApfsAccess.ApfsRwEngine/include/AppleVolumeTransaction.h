#pragma once

#include "AppleTransactionCommit.h"
#include "CompressionRewrite.h"

#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace apfsaccess::rw
{

struct AppleVolumeDataWrite
{
    std::uint64_t file_private_id = 0;
    std::uint64_t logical_address = 0;
    std::uint64_t crypto_id = 0;
    std::vector<std::byte> bytes;
    // Instead of `bytes`: how much there is, and what copies a part of it once the drive is written.
    std::uint64_t waiting_bytes = 0;
    std::function<bool(std::uint64_t at, std::span<std::byte> destination)> read;
    std::uint64_t Size() const { return read ? waiting_bytes : bytes.size(); }
};

struct AppleVolumeTransactionRequest
{
    // Native metadata planner only: atomic reserve/quota pair in APFS blocks.
    // Zero reserve means none; zero quota means no configured maximum.
    std::optional<std::pair<std::uint64_t, std::uint64_t>> volume_reserve_quota;
    std::uint64_t volume_object_id = 0;
    std::vector<std::uint64_t> required_checkpoint_xids;
    // Complete replacement record set for the filesystem tree, excluding
    // extents generated for data_writes. Data-stream ID records are checked
    // and normalized against the old tree and data_writes.
    std::vector<catalog::BtreeRecord> filesystem_records;
    std::vector<AppleVolumeDataWrite> data_writes;
    // Exact source evidence from the dedicated MetadataStore transition.
    std::vector<CompressionRewrite> compression_rewrites;
    // Exact multiset of relinquished file-extent mappings, not allocator frees.
    // Clone mappings can overlap; the planner derives the zero-reference ranges.
    std::vector<AppleSpacemanReleaseRequest> released_data_blocks;
    std::int64_t file_count_delta = 0;
    std::int64_t directory_count_delta = 0;
    std::int64_t symlink_count_delta = 0;
    std::int64_t other_object_count_delta = 0;
    // Zero preserves the existing APSB modification time.
    std::uint64_t last_modification_time = 0;
    // Conservative metadata-only COW: retain source tree/OMAP/APSB blocks,
    // charge all new volume metadata, and disable eligible queue reclamation.
    // Refuses data mutations and queues at XID 1 (the lowest retention floor).
    bool preserve_source_metadata = false;
};

struct AppleVolumeTransactionPlan
{
    AppleSpacemanAllocationPlan allocation;
    AppleTransactionCommitPlan commit;
    std::vector<std::uint64_t> payload_blocks;
    std::vector<catalog::BtreeRecord> filesystem_records;
};

// Takes a snapshot, or removes the one with the number `remove_xid`.
struct VolumeSnapshotRequest
{
    std::uint64_t volume_object_id = 0;
    std::string name_utf8;
    std::uint64_t created_ns = 0;
    std::vector<std::uint64_t> required_checkpoint_xids;
    std::uint64_t remove_xid = 0;
};
bool PlanVolumeSnapshot(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& checkpoint,
    const VolumeSnapshotRequest& request, AppleTransactionCommitPlan& out_plan, std::string& out_error);

bool CheckAppleVolumeWriteFeatures(
    const catalog::NxSuperblock& container,
    const catalog::ApsbVolume& volume,
    std::string& out_error);

// Builds a complete single-volume Apple APFS copy-on-write transaction without
// performing I/O. A volume with snapshots is refused: PlanPlainVolumeSave handles those.
bool PlanAppleVolumeTransaction(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const AppleVolumeTransactionRequest& request,
    AppleVolumeTransactionPlan& out_plan,
    std::string& out_error);

// Forward ordinary ingest uses allocation-run records. Legacy/replay callers
// retain the entry above; both paths perform identical ownership validation.
bool PlanApplePlainCompactTransaction(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const AppleVolumeTransactionRequest& request,
    AppleVolumeTransactionPlan& out_plan,
    std::string& out_error);

enum class PlainVolumeSaveResult { Planned, Unsupported, Refused };

// Plans the change of an ordinary volume from the changed objects alone. `before` holds every
// present record of those objects: inodes, directory entries, sibling records, attributes, and all
// records of each data stream they own; request.filesystem_records holds the same set afterwards.
// Unsupported (encryption and the like) leaves the change to the planners above.
// With `capacity_bytes` (the length of each data write) no data is needed and nothing can be published.
PlainVolumeSaveResult PlanPlainVolumeSave(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const AppleVolumeTransactionRequest& request,
    const std::vector<catalog::BtreeRecord>& before,
    AppleVolumeTransactionPlan& out_plan, std::string& out_error,
    const std::span<const std::uint64_t>* capacity_bytes = nullptr);

// Reads the `before` of PlanPlainVolumeSave: every record of `objects` (inodes and data streams), the directory
// entries with the keys in `entries`, and the references to all blocks the objects use. False: read everything.
bool ReadPlainVolumeObjects(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint, std::uint64_t volume_object_id,
    const std::set<std::uint64_t>& objects, const std::vector<catalog::BtreeRecord>& entries,
    std::vector<catalog::BtreeRecord>& out_records, std::vector<catalog::BtreeRecord>& out_references,
    std::string& out_error);

enum class AppleCapacityPreviewResult { Planned, Unsupported, Refused };

// Deliberately has no publication plan or conversion to one.
struct AppleVolumeCapacityPreview
{
    AppleSpacemanAllocationPlan allocation;
    std::vector<std::uint64_t> payload_blocks;
    std::vector<catalog::BtreeRecord> filesystem_records;
    std::size_t metadata_write_count = 0;
    std::uint64_t metadata_write_bytes = 0;
};

// Each data_writes entry supplies identity/offset/crypto only, with empty bytes;
// payload_bytes supplies its exact length. Content-dependent and nonplain
// profiles return Unsupported so the caller can retain full byte validation.
AppleCapacityPreviewResult PreviewApplePlainCompactCapacity(
    const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint,
    const AppleVolumeTransactionRequest& request,
    std::span<const std::uint64_t> payload_bytes,
    AppleVolumeCapacityPreview& out_preview, std::string& out_error);

} // namespace apfsaccess::rw
