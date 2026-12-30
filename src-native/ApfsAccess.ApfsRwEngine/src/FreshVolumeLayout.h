#pragma once
#include "ApfsTransactionWriter.h"
#include "DriveErase.h"
#include <array>
#include <map>
#include <string_view>

// Catalog and APSB fields every from-scratch volume (format, erase, create)
// shares, laid out as newfs_apfs/mkapfs write them. The bytes are part of the
// deterministic redo of format/create journals: rebuilding the same journal
// must keep producing them.
namespace apfsaccess::rw::fresh_volume
{
// apfs_formatted_by.id: NUL-padded and shorter than APFS_MODIFIED_NAMELEN (32).
inline constexpr std::string_view kFormattedBy = "APFS Access 2.0";
static_assert(kFormattedBy.size() < 32);
// APFS_MIN_DOC_ID: the first document id a new volume may hand out.
inline constexpr std::uint32_t kMinDocumentId = 3;
inline constexpr std::uint64_t kInodeNoResourceFork = 0x8000;
inline constexpr std::uint64_t kFeatureHardlinkMapRecords = 0x2;

// Root (2) and private-dir (3) both have parent ROOT_DIR_PARENT (1), carry
// their primary name (INO_EXT_TYPE_NAME, XF_DO_NOT_COPY) and are reached by
// the "root"/"private-dir" records under ROOT_DIR_PARENT. Root starts with
// no children: private-dir is not one of them.
// A Mac writes case-sensitive volumes this way too: names that differ only in how an accent is stored stay one name.
constexpr std::uint64_t NameFeatures(bool case_sensitive)
{ return case_sensitive ? catalog::kIncompatNormalizationInsensitive : catalog::kIncompatCaseInsensitive; }

inline bool AppendSpecialDirectories(std::vector<catalog::BtreeRecord>& records, bool case_sensitive,
    std::uint64_t created_ns, std::string& error)
{
    const auto policy = ApfsNamePolicy::FromIncompatibleFeatures(NameFeatures(case_sensitive));
    for (const auto id : {2ull, 3ull}) {
        const std::string_view name = id == 2 ? "root" : "private-dir";
        AppleInodeRecord inode; inode.object_id = inode.private_id = id; inode.parent_id = 1; inode.mode = 0040755;
        inode.internal_flags = kInodeNoResourceFork;
        inode.create_time = inode.modification_time = inode.change_time = inode.access_time = created_ns;
        AppleExtendedField primary{4, 2, {}};
        for (const auto c : name) primary.data.push_back(std::byte(static_cast<unsigned char>(c)));
        primary.data.push_back(std::byte{});
        inode.extended_fields.push_back(std::move(primary));
        AppleDirectoryRecord anchor; anchor.parent_id = 1; anchor.file_id = id; anchor.flags = 4; anchor.name_utf8 = name;
        anchor.date_added = created_ns;
        catalog::BtreeRecord inode_record, anchor_record;
        if (!EncodeAppleInodeRecord(inode, inode_record, error) ||
            !EncodeAppleDirectoryRecord(anchor, policy, anchor_record, error)) return false;
        records.push_back(std::move(inode_record)); records.push_back(std::move(anchor_record));
    }
    return true;
}

// apfs_features (APSB 0x28): APFS_FEATURE_HARDLINK_MAP_RECORDS, as every
// current Apple volume; the engine writes sibling maps for each hard link.
// apfs_formatted_by (0x110: id[32], timestamp, last_xid) and apfs_next_doc_id
// (0x3c0). No apfs_modified_by entry is invented.
inline void StampCreation(std::vector<std::byte>& apsb, std::uint64_t created_ns, std::uint64_t xid)
{
    const auto put = [&](std::size_t at, std::uint64_t value, unsigned width) {
        for (unsigned i = 0; i < width; ++i) apsb.at(at + i) = std::byte((value >> (8 * i)) & 255);
    };
    put(0x28, kFeatureHardlinkMapRecords, 8);
    for (std::size_t i = 0; i < 32; ++i)
        apsb.at(0x110 + i) = i < kFormattedBy.size() ? std::byte(static_cast<unsigned char>(kFormattedBy[i])) : std::byte{};
    put(0x130, created_ns, 8); put(0x138, xid, 8); put(0x3c0, kMinDocumentId, 4);
}

// Variable-size volume trees (catalog 14, extent references 15, snapshot
// metadata 16) carry BTREE_KV_NONALIGNED as Apple writes them; object maps
// and free queues stay aligned.
inline std::uint32_t TreeAlignmentFlags(std::uint32_t subtype)
{
    return subtype == 14 || subtype == 15 || subtype == 16 ? kAppleBtreeKvNonAligned : 0;
}
// om_snapshot_tree_type (OMAP 0x2c) is set even while no snapshot tree exists.
inline constexpr std::uint32_t kOmapSnapshotTreeType = catalog::kObjectPhysical | 2;

// apfs_fs_alloc_count of a fresh volume: object map, its tree, catalog,
// extent-reference and snapshot-metadata roots. The volume superblock itself
// is not charged.
inline constexpr std::uint64_t kFreshVolumeAllocatedBlocks = 5;

// An empty volume: superblock, object map and its tree, file tree, extent list, snapshot list.
struct NewVolume
{
    FreshVolume volume;
    std::uint64_t oid = 0, xid = 0; // The file tree takes oid + 1.
    std::uint32_t slot = 0;
    std::uint64_t quota_blocks = 0, created_ns = 0;
    std::array<std::uint64_t, 6> blocks{};
};
std::map<std::uint64_t, std::vector<std::byte>> BuildNewVolume(const NewVolume&); // Throws when the request is invalid.

// Container geometry newfs_apfs derives from the device size (the values
// apfsck requires; see apfsprogs lib/parameters.c and mkapfs).
inline std::uint16_t InternalPoolFreeQueueNodeLimit(std::uint64_t chunks)
{
    const auto limit = static_cast<std::uint16_t>(3 * (chunks + 751) / 1127 - 1);
    return limit == 2 ? 3 : limit; // leave room for a new root node
}
inline std::uint16_t MainFreeQueueNodeLimit(std::uint64_t blocks)
{
    const auto limit = blocks < 0x40000 ? static_cast<std::uint16_t>(1 + (blocks - 1) / 4544) :
        blocks < 0x100000 ? static_cast<std::uint16_t>(116 + (blocks - 261281) / 2272) : std::uint16_t{512};
    return limit == 2 ? 3 : limit;
}
// nx_ephemeral_info[0]: minimum block count, APFS_NX_MAX_FILE_SYSTEM_EPH_STRUCTS
// and APFS_NX_EPH_INFO_VERSION_1.
inline std::uint64_t EphemeralInfo(std::uint64_t blocks, std::uint32_t block_size)
{
    const std::uint64_t minimum = blocks * block_size < 128ull * 1024 * 1024 ? MainFreeQueueNodeLimit(blocks) : 8;
    return (minimum << 32) | (4ull << 16) | 1;
}
// nx_max_file_systems: one volume slot per started 512 MiB of container, at
// most 100 (the APFS reference rule). Never lowered below `current`, so an
// existing volume's slot always stays inside the count.
inline std::uint32_t MaximumFileSystems(std::uint64_t container_bytes, std::uint32_t current = 0)
{
    const auto slots = (std::min<std::uint64_t>)((container_bytes + (512ull << 20) - 1) >> 29, 100);
    return (std::max)(static_cast<std::uint32_t>((std::max<std::uint64_t>)(slots, 1)), current);
}
// Internal pool: three blocks per chunk, chunk-info block and CIB address block.
inline std::uint64_t InternalPoolBlocks(std::uint64_t chunks, std::uint64_t cibs, std::uint64_t cabs = 0)
{
    return (chunks + cibs + cabs) * 3;
}
// sm_struct_size of a versioned (SM_FLAG_VERSIONED) spaceman: the fixed
// structure including the datazone; variable arrays must start at or after it.
inline constexpr std::uint32_t kSpacemanStructSize = 0x9d8;
// nr_state_buffer_size: the block after the fixed nx_reaper_phys (0x70 bytes).
inline constexpr std::size_t kReaperStateBufferSizeOffset = 0x6c, kReaperFixedBytes = 0x70;

// Journals record their preparation time only as expiry = prepared + 300 s.
inline std::uint64_t CreationTimeFromExpiry(std::uint64_t expiry_unix_seconds)
{
    return expiry_unix_seconds > 300 ? (expiry_unix_seconds - 300) * 1000000000ull : 0;
}
}
