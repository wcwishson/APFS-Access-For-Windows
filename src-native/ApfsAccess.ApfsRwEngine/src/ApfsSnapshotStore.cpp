#include "ApfsSnapshotStore.h"
#include "ApfsTransactionWriter.h"
#include "ApfsReadOnlyMetadataAdmission.h"

#include <algorithm>
#include <stdexcept>
#include <tuple>

namespace apfsaccess::catalog
{
bool ApfsSnapshotScope::operator==(const ApfsSnapshotScope& other) const
{
    return std::tie(store_offset_bytes, store_size_bytes, container_uuid_hex,
        volume_uuid_hex, volume_oid, checkpoint_xid) ==
        std::tie(other.store_offset_bytes, other.store_size_bytes, other.container_uuid_hex,
            other.volume_uuid_hex, other.volume_oid, other.checkpoint_xid);
}

bool ApfsSnapshotIdentity::operator==(const ApfsSnapshotIdentity& other) const
{
    return std::tie(scope, snapshot_xid, name_utf8, superblock_physical_block,
        omap_physical_block, omap_tree_physical_block, root_oid,
        root_physical_block, extentref_physical_block) ==
        std::tie(other.scope, other.snapshot_xid, other.name_utf8, other.superblock_physical_block,
            other.omap_physical_block, other.omap_tree_physical_block, other.root_oid,
            other.root_physical_block, other.extentref_physical_block);
}

namespace
{
bool UuidValid(const std::string& uuid)
{
    return uuid.size() == 32 && uuid != std::string(32, '0') &&
        std::all_of(uuid.begin(), uuid.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        });
}
// Loads the exact checkpoint of a scope and its one matching volume.
const AppleVolumeCheckpointView* LoadScope(const RandomAccessSource& store, const ApfsSnapshotScope& scope,
    std::optional<AppleCheckpointView>& checkpoint, std::string& error)
{
    checkpoint = LoadAppleCheckpointView(store, 0, store.SizeBytes(), error, scope.checkpoint_xid);
    if (!checkpoint) return nullptr;
    if (checkpoint->container.superblock.uuid_hex != scope.container_uuid_hex ||
        checkpoint->container.superblock.xid != scope.checkpoint_xid)
    {
        error = "SnapshotContainerIdentityMismatch";
        return nullptr;
    }
    const AppleVolumeCheckpointView* selected = nullptr;
    unsigned uuid_matches = 0;
    for (const auto& volume : checkpoint->volumes)
    {
        if (volume.superblock.uuid_hex == scope.volume_uuid_hex) ++uuid_matches;
        if (volume.superblock.object_id == scope.volume_oid) selected = &volume;
    }
    if (!selected || selected->superblock.uuid_hex != scope.volume_uuid_hex || uuid_matches != 1)
    {
        error = "SnapshotVolumeIdentityMismatchOrAmbiguous";
        return nullptr;
    }
    return selected;
}
bool ScopeValid(const RandomAccessSource& source, const ApfsSnapshotScope& scope, std::string& error)
{
    if (UuidValid(scope.container_uuid_hex) && UuidValid(scope.volume_uuid_hex) &&
        scope.volume_oid != 0 && scope.checkpoint_xid != 0 && scope.store_size_bytes != 0 &&
        scope.store_offset_bytes <= source.SizeBytes() &&
        scope.store_size_bytes <= source.SizeBytes() - scope.store_offset_bytes) return true;
    error = "SnapshotScopeInvalid";
    return false;
}
ApfsSnapshotInfo Describe(const ApfsSnapshotScope& scope, AppleSnapshotRecord snapshot)
{
    ApfsSnapshotInfo item;
    auto& id = item.identity;
    id.scope = scope;
    id.snapshot_xid = snapshot.xid;
    id.name_utf8 = snapshot.name_utf8;
    id.superblock_physical_block = snapshot.volume.superblock_object.physical_block;
    id.omap_physical_block = snapshot.volume.object_map.object.physical_block;
    id.omap_tree_physical_block = snapshot.volume.object_map.tree.physical_block;
    id.root_oid = snapshot.volume.root_tree.object_id;
    id.root_physical_block = snapshot.volume.root_tree.physical_block;
    id.extentref_physical_block = snapshot.volume.extentref_tree->physical_block;
    item.metadata = std::move(snapshot);
    return item;
}
}

bool ApfsSnapshotStore::List(const RandomAccessSource& store, const AppleCheckpointView& checkpoint,
    std::uint64_t volume_oid, std::vector<AppleSnapshotRecord>& out_snapshots, std::string& out_error)
{
    out_snapshots.clear();
    out_error.clear();
    const auto fail = [&](const char* reason) { out_error = reason; return false; };
    const auto& nx = checkpoint.container.superblock;
    const auto live = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& volume) { return volume.superblock.object_id == volume_oid; });
    if (live == checkpoint.volumes.end()) return fail("SnapshotVolumeMissing");
    std::vector<std::byte> bytes;
    const auto read = [&](std::uint64_t block, std::uint32_t type) {
        return block && block < nx.block_count && store.Read(block * nx.block_size, nx.block_size, bytes) &&
            VerifyObjectChecksum(bytes, nx.block_size) && ReadU64LE(bytes, 8) == block && ReadU32LE(bytes, 0x18) == (kObjectPhysical | type);
    };
    if (!store.Read(live->superblock_object.physical_block * nx.block_size, nx.block_size, bytes)) return fail("SnapshotVolumeUnreadable");
    const auto count = ReadU64LE(bytes, 0xD8).value_or(0);
    const std::vector<std::byte> uuid(bytes.begin() + 0xF0, bytes.begin() + 0x100);
    std::vector<BtreeRecord> records;
    if (live->snapshot_metadata_tree)
    {
        const auto& root = *live->snapshot_metadata_tree;
        BtreeReadPolicy policy;
        policy.enforce_object_identity = true; policy.root_object_id = root.object_id;
        policy.storage_type = root.type; policy.subtype = root.subtype;
        policy.require_complete_traversal = true; policy.ephemeral_checkpoint = &checkpoint.container;
        const bool physical = (root.type & kObjectStorageTypeMask) == kObjectPhysical;
        if (!ReadBtreeLeafRecords(store, nx.block_size, root.physical_block, physical,
            physical ? 0 : live->superblock.omap_oid, nx.xid, policy, records, out_error)) return false;
    }
    std::vector<AppleSnapshotRecord> result;
    for (const auto& raw : records)
    {
        const auto key = ReadU64LE(raw.key, 0).value_or(0);
        if (key >> 60 != 1) continue; // the other kind only finds a snapshot by name
        const auto length = ReadU16LE(raw.value, 48).value_or(0);
        if (raw.key.size() != 8 || length < 2 || raw.value.size() < 50u + length || raw.value[49 + length] != std::byte{})
            return fail("SnapshotMetadataRecordMalformed");
        AppleSnapshotRecord snapshot;
        snapshot.xid = key & 0x0FFFFFFFFFFFFFFFull;
        snapshot.name_utf8.assign(reinterpret_cast<const char*>(raw.value.data() + 50), length - 1);
        snapshot.create_time_ns = ReadU64LE(raw.value, 16).value();
        snapshot.change_time_ns = ReadU64LE(raw.value, 24).value();
        snapshot.inum = ReadU64LE(raw.value, 32).value();
        snapshot.flags = ReadU32LE(raw.value, 44).value();
        auto& volume = snapshot.volume;
        volume.superblock_object.physical_block = volume.superblock_object.object_id = ReadU64LE(raw.value, 8).value();
        volume.extentref_tree.emplace();
        volume.extentref_tree->physical_block = volume.extentref_tree->object_id = ReadU64LE(raw.value, 0).value();
        if (!read(volume.superblock_object.physical_block, kObjectTypeFs)) return fail("SnapshotSuperblockInvalid");
        // Not ParseApsb: a snapshot's superblock has no object map of its own on a Mac's volume.
        if (ReadU32LE(bytes, 0x20) != 0x42535041u || !std::equal(uuid.begin(), uuid.end(), bytes.begin() + 0xF0) ||
            !snapshot.xid || snapshot.xid > nx.xid) return fail("SnapshotApsbIdentityMismatch");
        volume.superblock = live->superblock;
        volume.superblock.xid = ReadU64LE(bytes, 0x10).value();
        volume.superblock.space.allocated_block_count = ReadU64LE(bytes, 0x58).value();
        result.push_back(std::move(snapshot));
    }
    if (result.size() != count) return fail("SnapshotInventoryCountMismatch");
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) { return a.xid < b.xid; });
    out_snapshots = std::move(result);
    return true;
}

bool ApfsSnapshotStore::List(const RandomAccessSource& source, const ApfsSnapshotScope& scope,
    std::vector<ApfsSnapshotInfo>& out_snapshots, std::string& out_error)
{
    out_snapshots.clear();
    out_error.clear();
    if (!ScopeValid(source, scope, out_error)) return false;
    OffsetRandomAccessSource store(&source, scope.store_offset_bytes, scope.store_size_bytes);
    std::optional<AppleCheckpointView> checkpoint;
    std::vector<AppleSnapshotRecord> records;
    if (!LoadScope(store, scope, checkpoint, out_error) ||
        !List(store, *checkpoint, scope.volume_oid, records, out_error)) return false;
    for (auto& record : records) out_snapshots.push_back(Describe(scope, std::move(record)));
    return true;
}

} // namespace apfsaccess::catalog
