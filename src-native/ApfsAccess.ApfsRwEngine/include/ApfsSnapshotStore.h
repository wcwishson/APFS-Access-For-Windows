#pragma once

#include "ApfsFormat.h"

namespace apfsaccess::catalog
{
// All fields are exact. UUIDs are the existing opaque 32-lowercase-hex format.
// A caller must hold a stable source for the complete operation. No latest-XID
// fallback, name normalization, proximity scan, or implicit volume selection.
struct ApfsSnapshotScope
{
    std::uint64_t store_offset_bytes = 0;
    std::uint64_t store_size_bytes = 0;
    std::string container_uuid_hex;
    std::string volume_uuid_hex;
    std::uint64_t volume_oid = 0;
    std::uint64_t checkpoint_xid = 0;
    bool operator==(const ApfsSnapshotScope& other) const;
};

struct ApfsSnapshotIdentity
{
    ApfsSnapshotScope scope;
    std::uint64_t snapshot_xid = 0;
    std::string name_utf8;
    std::uint64_t superblock_physical_block = 0;
    std::uint64_t omap_physical_block = 0;
    std::uint64_t omap_tree_physical_block = 0;
    std::uint64_t root_oid = 0;
    std::uint64_t root_physical_block = 0;
    std::uint64_t extentref_physical_block = 0;
    bool operator==(const ApfsSnapshotIdentity& other) const;
};

struct ApfsSnapshotInfo
{
    ApfsSnapshotIdentity identity;
    // No UUID exists in the base metadata/name records. Extended metadata is
    // refused explicitly in this slice, so this optional remains disengaged.
    std::optional<std::string> snapshot_uuid_hex;
    AppleSnapshotRecord metadata;
};

class ApfsSnapshotStore final
{
public:
    // The snapshots of one volume read from its snapshot list alone: the list and,
    // for each snapshot, its superblock. No object map or file record
    // is read, so it takes a few blocks for each snapshot at any volume size. For
    // showing a list and for telling whether snapshots exist; an operation that
    // removes or reads a snapshot reads it completely. Ordered by XID;
    // metadata.volume.superblock.space holds the volume's size at that moment.
    // `store` holds the container from its first block, as `checkpoint` was read.
    static bool List(const RandomAccessSource& store, const AppleCheckpointView& checkpoint,
        std::uint64_t volume_oid, std::vector<AppleSnapshotRecord>& out_snapshots, std::string& out_error);
    // The same list for an exact scope. The object map and root addresses of each
    // identity stay zero: Apple keeps no object map in a snapshot superblock.
    static bool List(const RandomAccessSource& source, const ApfsSnapshotScope& scope,
        std::vector<ApfsSnapshotInfo>& out_snapshots, std::string& out_error);

};
} // namespace apfsaccess::catalog
