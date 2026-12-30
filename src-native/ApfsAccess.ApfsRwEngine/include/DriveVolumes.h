#pragma once
#include "AppleCheckpointPublisher.h"
#include "ApfsSnapshotStore.h"
#include "RandomAccessSource.h"
#include <functional>
#include <string>
#include <vector>

// Adds a volume to an APFS container or deletes one with everything in it, takes or deletes a
// snapshot of a volume, and changes the name or the size limit of one.
// Both are one checkpoint: all new blocks are written and flushed first, then the container's
// superblock switches over, and last its copy in block zero. Interrupted at any point, the container is the old one or the
// finished new one; there is no journal and nothing to repair. Files are never read: an add
// needs a few blocks, a delete the volume's lists of blocks in use.
namespace apfsaccess::rw
{
enum class DriveVolumesChange { Add, Delete, TakeSnapshot, DeleteSnapshot, Rename, Limit };
struct DriveVolumesRequest
{
    DriveVolumesChange change = DriveVolumesChange::Add;
    std::string container_uuid; // Lower-case hex, no dashes.
    std::string identity; // Names the drive or image; the preview is only valid for it.
    std::string volume_uuid; // All but Add.
    std::string name_utf8; // Add, TakeSnapshot, Rename.
    bool case_sensitive = false; // Add.
    std::uint64_t quota_bytes = 0; // Add, Limit. None: 0.
    std::uint64_t snapshot_xid = 0; // DeleteSnapshot.
};
struct DriveVolumesResult
{
    std::string error; // Empty: it can be done, or it is done.
    bool unknown = false; // Apply: the last write failed, so the container is either the old or the new one.
    std::string volume_uuid, name_utf8; std::uint64_t volume_oid = 0, files = 0, folders = 0;
    std::uint64_t block_size = 0, container_blocks = 0, free_before = 0, free_after = 0, volumes_after = 0, checkpoint = 0;
    std::uint64_t expires_unix = 0; std::string confirm; // Preview.
};
// done of total, in blocks of the volume that is deleted. Return false to stop; nothing has been written then.
using DriveVolumesProgress = std::function<bool(std::uint64_t done, std::uint64_t total)>;
// `source` starts at the container's first block and is held against other writers.
DriveVolumesResult PrepareDriveVolumes(const catalog::RandomAccessSource& source, const DriveVolumesRequest&,
    std::uint64_t now_unix, const DriveVolumesProgress& = {});
// `target` writes to the same container.
DriveVolumesResult ApplyDriveVolumes(const catalog::RandomAccessSource& source, AppleCheckpointWriteTarget& target,
    const DriveVolumesRequest&, std::string_view confirm, std::uint64_t now_unix, const DriveVolumesProgress& = {});

// The snapshots of a volume, oldest first. Throws what stands in the way.
std::vector<catalog::AppleSnapshotRecord> DriveSnapshots(const catalog::RandomAccessSource& source, const std::string& container_uuid, const std::string& volume_uuid);

// Makes a container larger or smaller. What lies behind a new end moves first, in checkpoints of
// their own, so a stop leaves the old size with everything in place and the same request goes on
// from there. The partition is not touched here: the caller makes it larger before, or smaller after.
struct DriveResizeRequest
{
    std::string container_uuid, identity; // As above.
    std::uint64_t target_bytes = 0; // 0: only look what is possible.
    std::uint64_t partition_bytes = 0; // The partition's present size; part of what is confirmed.
};
struct DriveResizeResult
{
    std::string error; bool unknown = false; // As above.
    std::uint64_t block_size = 0, container_blocks = 0, target_blocks = 0, smallest = 0; // Sizes in blocks.
    std::uint64_t move_blocks = 0, moved_blocks = 0; // What is in the way; what has moved.
    std::uint64_t free_before = 0, free_after = 0, checkpoint = 0, expires_unix = 0; std::string confirm;
};
// Progress is in blocks that have to move; 0 of 0 while it looks. Stopping keeps what has moved.
DriveResizeResult PrepareDriveResize(const catalog::RandomAccessSource& source, const DriveResizeRequest&, std::uint64_t now_unix, const DriveVolumesProgress& = {});
// Whether the confirmation is for this drive as it is now. Empty: yes.
std::string CheckDriveResize(const catalog::RandomAccessSource& source, const DriveResizeRequest&, std::string_view confirm, std::uint64_t now_unix);
// For a larger size `source` and `target` already reach to the new end.
DriveResizeResult ApplyDriveResize(const catalog::RandomAccessSource& source, AppleCheckpointWriteTarget& target,
    const DriveResizeRequest&, std::string_view confirm, std::uint64_t now_unix, const DriveVolumesProgress& = {});
}
