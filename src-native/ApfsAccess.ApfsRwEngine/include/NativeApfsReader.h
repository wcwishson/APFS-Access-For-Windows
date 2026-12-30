#pragma once

#include "BlockDevice.h"
#include "MetadataStore.h"
#include "ApfsNameCodec.h"
#include "RandomAccessSource.h"
#include "ApfsSnapshotStore.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace apfsaccess::rw
{
struct NativeApfsVolumeProjection
{
    std::uint64_t checkpoint_xid = 0;
    std::uint64_t volume_object_id = 0;
    std::uint64_t volume_superblock_block = 0;
    std::uint64_t volume_object_map_oid = 0;
    std::uint64_t root_tree_oid = 0;
    std::uint64_t root_tree_block = 0;
    std::uint64_t file_extent_tree_oid = 0;
    std::uint64_t file_extent_tree_block = 0;
    std::uint64_t root_directory_inode = 0;
    std::uint64_t highest_file_system_object_id = 0;
    std::uint64_t total_blocks = 0;
    std::uint32_t block_size = 0;
    std::uint64_t incompatible_features = 0;
    ApfsNamePolicy name_policy{};
    std::vector<MetadataStore::InodeRecord> inodes;
    std::vector<MetadataStore::DirectoryLink> directory_links;
    std::unordered_map<std::uint64_t, std::map<std::string, AppleXattrRecord>> extended_attributes_by_inode;
    std::unordered_map<std::uint64_t, std::shared_ptr<const std::vector<MetadataStore::FileExtent>>> attribute_stream_extents;
    std::unordered_map<std::uint64_t, std::vector<MetadataStore::FileExtent>> read_extents_by_inode;
};

// Which snapshot to read: by its number or, when that is zero, by its name. The rest is filled in when it is found.
struct NativeSnapshotSelection
{
    std::string container_uuid_hex;
    std::uint64_t volume_object_id = 0;
    std::uint64_t xid = 0;
    std::string name_utf8;
    std::string volume_name_utf8;
    std::uint64_t store_offset_bytes = 0; // Found: where the container starts on the device.
};

class NativeApfsReader
{
public:
    // One snapshot, read as its volume is read: the file tree it kept, found through the volume's object
    // map as it was then. What a snapshot shows never changes, so the volume may be in use.
    [[nodiscard]] static bool TryLoadSnapshotProjection(
        const BlockDevice& device,
        NativeSnapshotSelection& snapshot,
        NativeApfsVolumeProjection& out_projection,
        std::wstring& out_error);

    // Optional shared cumulative parser allowance, attached before cataloging.
    // Budgeted calls require complete namespace and attribute ownership walks.
    // Any failure clears out_projection; no unbudgeted retry occurs.
    [[nodiscard]] static bool TryLoadVolumeProjection(
        const BlockDevice& device,
        std::uint64_t volume_object_id,
        NativeApfsVolumeProjection& out_projection,
        std::wstring& out_error,
        std::optional<std::uint64_t> exact_checkpoint_xid = std::nullopt,
        std::shared_ptr<catalog::ApfsReadBudget> budget = {});

private:
    static bool ProjectFileSystemTreeWithAdmission(const std::vector<catalog::BtreeRecord>& records,
        std::uint32_t block_size, std::uint64_t total_blocks, std::uint64_t xid,
        const ApfsNamePolicy& name_policy, NativeApfsVolumeProjection& projection,
        bool require_complete_namespace, const std::shared_ptr<catalog::ApfsReadBudget>& budget,
        std::uint64_t routed_address_blocks, std::string* ordinary_record_error, bool observational);
    friend class MetadataStore;
    friend struct NativeCheckpointHandoffTestAccess;
    struct ValidatedCheckpointProjection
    {
        const BlockDevice& device;
        const catalog::RandomAccessSource& source;
        const catalog::AppleCheckpointView& checkpoint;
        const MetadataStore::VolumeContext& expected;
        std::uint64_t checkpoint_xid;
        std::optional<BlockDevice::StableImageIdentity> image_identity;
        std::string raw_identity;
        bool consumed = false;

        ValidatedCheckpointProjection(const BlockDevice& device,
            const catalog::RandomAccessSource& source,
            const catalog::AppleCheckpointView& checkpoint,
            const MetadataStore::VolumeContext& expected, std::uint64_t xid,
            std::optional<BlockDevice::StableImageIdentity> image_identity, std::string raw_identity)
            : device(device), source(source), checkpoint(checkpoint), expected(expected),
              checkpoint_xid(xid), image_identity(std::move(image_identity)), raw_identity(std::move(raw_identity)) {}
        ValidatedCheckpointProjection(const ValidatedCheckpointProjection&) = delete;
        ValidatedCheckpointProjection& operator=(const ValidatedCheckpointProjection&) = delete;
    };
    // Only the current synchronous MetadataStore load may supply this context.
    static bool TryLoadVolumeProjectionFromValidatedCheckpoint(
        ValidatedCheckpointProjection& context,
        NativeApfsVolumeProjection& projection, std::wstring& error);
    static bool TryLoadVolumeProjectionImpl(const BlockDevice& device,
        std::uint64_t volume_object_id, NativeApfsVolumeProjection& projection,
        std::wstring& error, std::optional<std::uint64_t> exact_checkpoint_xid,
        std::shared_ptr<catalog::ApfsReadBudget> budget,
        const ValidatedCheckpointProjection* context, NativeSnapshotSelection* snapshot = nullptr);
    struct ObjectMapValue
    {
        std::uint32_t flags = 0;
        std::uint32_t size = 0;
        std::uint64_t physical_block = 0;
        std::uint64_t xid = 0;
    };

    using RawBtreeRecord = catalog::BtreeRecord;

    struct VolumeSuperblock
    {
        std::uint64_t object_id = 0;
        std::uint64_t xid = 0;
        std::uint64_t object_map_oid = 0;
        std::uint64_t root_tree_oid = 0;
        std::uint64_t file_extent_tree_oid = 0;
        std::uint64_t file_count = 0;
        std::uint64_t directory_count = 0;
    };

    struct ObjectMapRecordsCacheKey
    {
        std::uint32_t block_size = 0;
        std::uint64_t map_oid = 0;

        bool operator==(const ObjectMapRecordsCacheKey& other) const noexcept
        {
            return block_size == other.block_size && map_oid == other.map_oid;
        }
    };

    struct ObjectMapValueCacheKey
    {
        std::uint32_t block_size = 0;
        std::uint64_t map_oid = 0;
        std::uint64_t object_id = 0;
        std::uint64_t xid = 0;

        bool operator==(const ObjectMapValueCacheKey& other) const noexcept
        {
            return block_size == other.block_size &&
                   map_oid == other.map_oid &&
                   object_id == other.object_id &&
                   xid == other.xid;
        }
    };

    struct ObjectMapRecordsCacheKeyHash
    {
        std::size_t operator()(const ObjectMapRecordsCacheKey& key) const noexcept
        {
            auto seed = std::hash<std::uint32_t>{}(key.block_size);
            seed ^= std::hash<std::uint64_t>{}(key.map_oid) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            return seed;
        }
    };

    struct ObjectMapValueCacheKeyHash
    {
        std::size_t operator()(const ObjectMapValueCacheKey& key) const noexcept
        {
            auto seed = std::hash<std::uint32_t>{}(key.block_size);
            seed ^= std::hash<std::uint64_t>{}(key.map_oid) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            seed ^= std::hash<std::uint64_t>{}(key.object_id) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            seed ^= std::hash<std::uint64_t>{}(key.xid) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            return seed;
        }
    };

    struct ProjectionLookupCache
    {
        std::unordered_map<ObjectMapRecordsCacheKey, std::vector<RawBtreeRecord>, ObjectMapRecordsCacheKeyHash> object_map_records;
        std::unordered_map<ObjectMapValueCacheKey, std::optional<ObjectMapValue>, ObjectMapValueCacheKeyHash> object_map_values;
    };

    [[nodiscard]] static bool ReadBlock(
        const BlockDevice& device,
        std::uint32_t block_size,
        std::uint64_t block_index,
        std::vector<std::byte>& out_block);

    [[nodiscard]] static std::optional<ObjectMapValue> ResolveObjectMapValue(
        const BlockDevice& device,
        std::uint32_t block_size,
        std::uint64_t map_oid,
        std::uint64_t object_id,
        std::uint64_t xid,
        ProjectionLookupCache* cache = nullptr);

    [[nodiscard]] static bool ReadObjectMapRecords(
        const BlockDevice& device,
        std::uint32_t block_size,
        std::uint64_t map_oid,
        std::vector<RawBtreeRecord>& out_records);

    [[nodiscard]] static bool ReadBtreeRecords(
        const BlockDevice& device,
        std::uint32_t block_size,
        std::uint64_t root_block,
        bool child_addresses_are_physical,
        std::optional<std::uint64_t> child_object_map_oid,
        std::uint64_t xid,
        std::vector<RawBtreeRecord>& out_records,
        ProjectionLookupCache* cache = nullptr);

    // Where the large attributes in these records are. One whose records are incomplete is left out.
    [[nodiscard]] static bool LocateLargeAttributes(
        const std::vector<RawBtreeRecord>& records,
        std::uint32_t block_size,
        std::uint64_t block_count,
        NativeApfsVolumeProjection& projection);

    [[nodiscard]] static bool ProjectFileSystemTree(
        const std::vector<RawBtreeRecord>& records,
        std::uint32_t block_size,
        std::uint64_t total_blocks,
        std::uint64_t xid,
        const ApfsNamePolicy& name_policy,
        NativeApfsVolumeProjection& projection,
        bool require_complete_namespace,
        const std::shared_ptr<catalog::ApfsReadBudget>& budget = {},
        std::uint64_t routed_address_blocks = 0,
        // Nonnull folds source-free ordinary admission into this decode pass.
        std::string* ordinary_record_error = nullptr);
};
} // namespace apfsaccess::rw
