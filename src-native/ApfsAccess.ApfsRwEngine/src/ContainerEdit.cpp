#include "ContainerEdit.h"
#include <algorithm>

namespace apfsaccess::rw::volume_management
{
using namespace catalog;
namespace
{
bool Fail(std::string& e, const char* why) { e = why; return false; }
void Put(std::vector<std::byte>& b, std::size_t at, std::uint64_t n)
{ for (unsigned i = 0; i < 8; ++i) b.at(at + i) = std::byte(n >> (8 * i)); }
bool MapTree(const std::vector<BtreeRecord>& records, std::uint32_t bs, std::uint64_t xid,
    std::span<const std::uint64_t> blocks, AppleSerializedBtree& tree, std::string& e)
{
    AppleBtreeOptions o; o.block_size = bs; o.xid = xid; o.root_object_id = o.root_physical_block = blocks.front();
    o.first_child_object_id = o.first_child_physical_block = blocks.front() + 1;
    o.child_physical_blocks.assign(blocks.begin() + 1, blocks.end());
    o.storage_type = kObjectPhysical; o.subtype = 11; o.key_order = AppleBtreeKeyOrder::ObjectMap;
    o.tree_flags = kAppleBtreePhysical; o.fixed_key_size = o.fixed_value_size = 16;
    return SerializeAppleBtree(records, o, tree, e);
}
}

bool LoadContainer(const RandomAccessSource& source, AppleCheckpointView& out, std::string& e)
{
    out = {}; e.clear();
    const auto checkpoint = LoadContainerCheckpointView(source, 0, source.SizeBytes(), e); if (!checkpoint) return false;
    auto volumes = LoadAppleReadOnlyVolumeView(source, *checkpoint, e); if (!volumes) return false;
    out.container = std::move(volumes->container); out.container_object_map = std::move(volumes->container_object_map); out.volumes = std::move(volumes->volumes);
    return LoadAppleSpacemanOwnershipView(source, out.container, out.spaceman, e);
}

bool PlanContainerEdit(const RandomAccessSource& source, const AppleCheckpointView& cp, const ContainerEdit& edit,
    AppleVolumeTransactionPlan& out, AppleCheckpointView& after, std::string& e)
try
{
    out = {}; after = {}; e.clear(); const auto& nx = cp.container.superblock; const auto bs = nx.block_size;
    if (nx.readonly_features || (nx.incompatible_features & ~kNxSupportedIncompatibleFeaturesMask) ||
        cp.container_object_map.snapshot_tree_oid || cp.spaceman.devices[1].block_count) return Fail(e, "ContainerEditUnsupported");
    std::vector<BtreeRecord> map; std::vector<std::uint64_t> old_nodes; AppleSerializedBtree tree;
    BtreeReadPolicy policy; policy.enforce_object_identity = policy.require_complete_traversal = policy.reject_unsupported_flags = true;
    policy.root_object_id = cp.container_object_map.tree.object_id; policy.storage_type = cp.container_object_map.tree.type;
    policy.subtype = cp.container_object_map.tree.subtype; policy.visited_physical_blocks = &old_nodes;
    if (!ReadBtreeLeafRecords(source, bs, cp.container_object_map.tree.physical_block, true, 0, nx.xid, policy, map, e)) return false;
    const auto known = std::any_of(cp.volumes.begin(), cp.volumes.end(), [&](const auto& v) { return v.superblock.object_id == edit.volume_oid; });
    if (std::erase_if(map, [&](const auto& m) { return ReadU64LE(m.key, 0) == edit.volume_oid; }) != (known ? 1u : 0u)) return Fail(e, "ContainerEditMappingInvalid");
    const auto build_map = [&](std::uint64_t superblock, std::span<const std::uint64_t> nodes) {
        auto records = map; BtreeRecord r;
        if (edit.blocks) { if (!EncodeAppleOmapRecord({edit.volume_oid, nx.next_xid, 0, bs, superblock}, r, e)) return false; records.push_back(std::move(r)); }
        return SortAppleBtreeRecords(records, AppleBtreeKeyOrder::ObjectMap, e) && MapTree(records, bs, nx.next_xid, nodes, tree, e); };
    const std::uint64_t placeholder = 1;
    if (!build_map(1, std::span(&placeholder, 1))) return false;

    AppleSpacemanAllocationRequest allocation; allocation.expected_checkpoint_xid = nx.xid; allocation.transaction_xid = nx.next_xid;
    allocation.first_ephemeral_object_id = nx.next_oid + edit.new_object_ids; allocation.main_block_count = edit.blocks + 1 + tree.objects.size();
    allocation.released_blocks = edit.released; allocation.freed_chunk_bitmaps = edit.freed_chunk_bitmaps;
    allocation.taken_blocks = edit.taken; allocation.avoided_blocks = edit.avoided;
    allocation.released_blocks.push_back({cp.container_object_map.object.physical_block, 1});
    for (const auto block : old_nodes) allocation.released_blocks.push_back({block, 1});
    // Older generations a journal still needs keep their blocks and their bitmap slots.
    allocation.oldest_required_checkpoint_xid = nx.xid;
    for (const auto& b : cp.spaceman.internal_pool.active_bitmaps) allocation.protected_internal_pool_bitmap_indices.push_back(b.rotation_index);
    for (const auto xid : edit.required_checkpoint_xids) {
        if (xid == nx.xid) continue;
        if (!edit.freed_chunk_bitmaps.empty()) return Fail(e, "ContainerEditOlderCheckpointNeeded");
        const auto old = LoadContainerCheckpointView(source, 0, source.SizeBytes(), e, xid); AppleSpacemanInternalPoolView pool;
        if (!old || !LoadAppleSpacemanRetentionBitmaps(source, *old, pool, e)) return false;
        for (const auto& b : pool.active_bitmaps) allocation.protected_internal_pool_bitmap_indices.push_back(b.rotation_index);
        allocation.oldest_required_checkpoint_xid = (std::min)(allocation.oldest_required_checkpoint_xid, xid);
    }
    AppleVolumeTransactionPlan plan;
    if (!PlanAppleSpacemanAllocation(cp.spaceman, allocation, plan.allocation, e)) return false;
    const auto& blocks = plan.allocation.allocated_main_blocks;
    if (blocks.size() != allocation.main_block_count) return Fail(e, "ContainerEditAllocationMismatch");

    AppleCheckpointPublicationRequest request; request.expected_checkpoint_xid = nx.xid; request.transaction_xid = nx.next_xid;
    request.required_checkpoint_xids = edit.required_checkpoint_xids; request.next_object_id = nx.next_oid + edit.new_object_ids;
    for (const auto& w : plan.allocation.writes)
        if (w.object_location) request.next_object_id = (std::max)(request.next_object_id, w.object_location->object_id + 1);
    if (edit.blocks) edit.build(nx.next_xid, std::span(blocks).first(edit.blocks), request.allocator_owned_writes);
    const auto map_object = blocks[edit.blocks]; request.container_object_map_oid = map_object;
    if (!build_map(blocks[0], std::span(blocks).subspan(edit.blocks + 1))) return false;
    for (const auto& node : tree.objects) request.allocator_owned_writes.push_back({node.location.physical_block, node.bytes});
    std::vector<std::byte> old_omap, new_omap;
    if (!source.Read(cp.container_object_map.object.physical_block * bs, bs, old_omap) ||
        !PatchAppleObjectMap(old_omap, map_object, nx.next_xid, tree.root_physical_block, new_omap, e)) return false;
    request.allocator_owned_writes.push_back({map_object, std::move(new_omap)});
    auto& publication = plan.commit.publication;
    if (!PlanCheckpointEphemeralObjects(source, cp, plan.allocation.updated_spaceman, plan.allocation.writes, {}, nx.next_xid, request, e) ||
        !PlanAppleCheckpointPublication(source, cp.container, request, publication, e)) return false;
    if (edit.slot) {
        auto& sb = publication.superblock_write.bytes; Put(sb, 0xb8 + 8 * *edit.slot, edit.blocks ? edit.volume_oid : 0);
        if (!FinalizeAppleObjectChecksum(sb, e)) return false;
        const auto parsed = ParseNxSuperblock(sb); if (!parsed) return Fail(e, "ContainerEditSuperblockInvalid");
        publication.published_checkpoint.superblock = *parsed; publication.published_checkpoint.superblock_bytes = sb;
    }

    const Staged staged(source, publication); if (!LoadContainer(staged, after, e)) return false;
    if (after.container.superblock.xid != nx.next_xid || after.volumes.size() != cp.volumes.size() + (known ? 0 : 1) - (edit.blocks ? 0 : 1) ||
        after.spaceman.devices[0].free_count != plan.allocation.updated_spaceman.devices[0].free_count) return Fail(e, "ContainerEditResultInvalid");
    const auto find = [&](std::uint64_t oid) { return std::find_if(after.volumes.begin(), after.volumes.end(), [&](const auto& v) { return v.superblock.object_id == oid; }); };
    for (const auto& v : cp.volumes) if (v.superblock.object_id != edit.volume_oid) {
        const auto now = find(v.superblock.object_id);
        if (now == after.volumes.end() || now->superblock_object.physical_block != v.superblock_object.physical_block) return Fail(e, "ContainerEditOtherVolumeChanged");
    }
    if (const auto now = find(edit.volume_oid); (now != after.volumes.end()) != (edit.blocks != 0) ||
        (edit.blocks && now->superblock_object.physical_block != blocks[0])) return Fail(e, "ContainerEditResultInvalid");
    if (edit.prove) edit.prove(staged, after);
    out = std::move(plan); return true;
}
catch (const std::exception& ex) { out = {}; e = ex.what(); return false; }

bool PlanVolumeSuperblock(const RandomAccessSource& source, const AppleCheckpointView& cp, std::uint64_t volume_oid,
    std::vector<std::byte> superblock, const std::vector<std::uint64_t>& required_checkpoint_xids, AppleVolumeTransactionPlan& out, std::string& e)
{
    out = {}; e.clear();
    const auto find = [&](const AppleCheckpointView& view) { const auto it = std::find_if(view.volumes.begin(), view.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == volume_oid; }); return it == view.volumes.end() ? nullptr : &*it; };
    const auto* volume = find(cp);
    if (!volume || superblock.size() != cp.container.superblock.block_size) return Fail(e, "VolumeSuperblockVolumeMissing");
    if (!CheckAppleVolumeWriteFeatures(cp.container.superblock, volume->superblock, e)) return false;
    // The replaced superblock is released; it must not be the one a snapshot kept.
    if (ReadU64LE(superblock, 0xd8).value_or(1) || volume->object_map.snapshot_tree_oid) {
        std::vector<AppleSnapshotRecord> snapshots;
        if (!ApfsSnapshotStore::List(source, cp, volume_oid, snapshots, e)) return false;
        for (const auto& s : snapshots) if (s.volume.superblock_object.physical_block == volume->superblock_object.physical_block)
            return Fail(e, "VolumeSuperblockKeptBySnapshot");
    }
    ContainerEdit edit; edit.volume_oid = volume_oid; edit.blocks = 1; edit.required_checkpoint_xids = required_checkpoint_xids;
    edit.released = {{volume->superblock_object.physical_block, 1}};
    edit.build = [&](std::uint64_t xid, std::span<const std::uint64_t> blocks, std::vector<AppleCheckpointPhysicalWrite>& writes) {
        Put(superblock, 0x10, xid); std::string why;
        if (!FinalizeAppleObjectChecksum(superblock, why)) throw std::runtime_error(why);
        writes.push_back({blocks[0], std::move(superblock)}); };
    AppleCheckpointView after; if (!PlanContainerEdit(source, cp, edit, out, after, e)) return false;
    const auto* now = find(after);
    if (now->root_tree.physical_block != volume->root_tree.physical_block || now->superblock.omap_oid != volume->superblock.omap_oid ||
        now->superblock.uuid_hex != volume->superblock.uuid_hex) { out = {}; return Fail(e, "VolumeSuperblockResultInvalid"); }
    return true;
}
}
