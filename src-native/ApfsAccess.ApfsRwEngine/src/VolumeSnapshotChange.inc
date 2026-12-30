// Part of AppleVolumeTransaction.cpp: taking and removing a snapshot.
//
// Taking one: the volume's superblock and its tree of owned data are set aside and the volume goes on
// with an empty one. Files are neither read nor copied, so this takes equally long on every volume.
// PlainVolumeSave.inc keeps what the snapshot shows.
//
// Removing one: what it owned goes to the next newer snapshot, or to the volume if there is none. Data
// that has no user left there, and file tree nodes that no other snapshot shows, become free. This reads
// the object map and the list of owned data, never the files.

// Adds the owned data of a removed snapshot to those of the next one. `before` are that one's records in
// the same places, `after` what they become, `freed` the blocks nobody uses any more.
bool HandOverExtents(const std::vector<catalog::BtreeRecord>& removed, const std::vector<catalog::BtreeRecord>& before,
    std::vector<catalog::BtreeRecord>& after, std::vector<AppleSpacemanReleaseRequest>& freed, std::string& error)
{
    std::vector<ApplePhysicalExtentRecord> old(removed.size()), next(before.size()), result;
    for (std::size_t i = 0; i < old.size(); ++i) if (!DecodeApplePhysicalExtentRecord(removed[i], old[i], error)) return false;
    for (std::size_t i = 0; i < next.size(); ++i) if (!DecodeApplePhysicalExtentRecord(before[i], next[i], error)) return false;
    const auto add = [&result](ApplePhysicalExtentRecord part, std::uint64_t begin, std::uint64_t end) {
        part.physical_block = begin;
        part.block_count = end - begin;
        if (!result.empty() && ExtentEnd(result.back()) == begin && result.back().kind == part.kind &&
            result.back().owning_object_id == part.owning_object_id && result.back().reference_count == part.reference_count)
            result.back().block_count += part.block_count;
        else result.push_back(part);
    };
    std::size_t a = 0, b = 0;
    std::uint64_t at = 0;
    while (a < old.size() || b < next.size())
    {
        const auto a_begin = a < old.size() ? (std::max)(at, old[a].physical_block) : UINT64_MAX;
        const auto b_begin = b < next.size() ? (std::max)(at, next[b].physical_block) : UINT64_MAX;
        const bool in_a = a_begin <= b_begin, in_b = b_begin <= a_begin;
        at = (std::min)(a_begin, b_begin);
        auto end = in_a ? ExtentEnd(old[a]) : ExtentEnd(next[b]);
        if (in_a && in_b) end = (std::min)(end, ExtentEnd(next[b]));
        else end = (std::min)(end, in_a ? b_begin : a_begin);
        if (in_a && in_b)
        {
            auto both = old[a];
            both.reference_count += next[b].reference_count;
            const bool owned = both.kind == kApplePhysicalExtentKindNew;
            if (next[b].kind != kApplePhysicalExtentKindUpdate || (owned && both.reference_count < 0))
                return Fail(error, "VolumeSnapshotExtentsInvalid");
            if (both.reference_count) add(both, at, end);
            else if (owned) freed.push_back({at, end - at});
        }
        else add(in_a ? old[a] : next[b], at, end);
        at = end;
        if (a < old.size() && ExtentEnd(old[a]) <= at) ++a;
        if (b < next.size() && ExtentEnd(next[b]) <= at) ++b;
    }
    after.resize(result.size());
    for (std::size_t i = 0; i < result.size(); ++i) if (!EncodeApplePhysicalExtentRecord(result[i], after[i], error)) return false;
    return true;
}

// The object map entries that only the removed snapshot used, and the blocks of the nodes they lead to.
void DropOldNodes(const std::vector<catalog::BtreeRecord>& map, std::uint64_t removed, const VolumeSnapshots& snapshots,
    std::vector<AppleTreeChange>& changes, std::vector<std::uint64_t>& blocks)
{
    const auto oid = [&](std::size_t i) { return i < map.size() ? catalog::ReadU64LE(map[i].key, 0).value_or(0) : 0; };
    const auto xid = [&](std::size_t i) { return catalog::ReadU64LE(map[i].key, 8).value_or(0); };
    const auto gone = [&](std::size_t i) { return (catalog::ReadU32LE(map[i].value, 0).value_or(0) & kAppleOmapValueDeleted) != 0; };
    bool older = false; // an older version of the same node stays
    for (std::size_t i = 0; i < map.size(); ++i)
    {
        if (!i || oid(i - 1) != oid(i)) older = false;
        const bool replaced = oid(i + 1) == oid(i);
        const bool used = !replaced || xid(i) > removed || xid(i + 1) <= removed ||
            std::any_of(snapshots.all.begin(), snapshots.all.end(), [&](const auto& kept) {
                return kept.id != removed && xid(i) <= kept.id && kept.id < xid(i + 1); });
        // The note that a node ended is only of use while an older version is there.
        if (gone(i) ? older : used) { older = true; continue; }
        changes.push_back({map[i].key, std::nullopt});
        if (!gone(i)) blocks.push_back(catalog::ReadU64LE(map[i].value, 8).value_or(0));
    }
}

// The blocks of an object map that belongs to one snapshot alone, as version 1.0.7 made them. Every node
// it leads to must also be in the volume's map, which then decides what happens to the node.
bool OwnMapBlocks(const catalog::RandomAccessSource& source, const VolumeSnapshots::Kept& snapshot, const catalog::AppleOmapView& map,
    const std::vector<catalog::BtreeRecord>& volume_map, std::uint32_t block_size, std::uint64_t xid,
    std::vector<std::uint64_t>& blocks, std::string& error)
{
    std::vector<std::byte> object;
    if (!ReadBlock(source, snapshot.own_map, block_size, object) || !catalog::VerifyObjectChecksum(object, block_size) ||
        (catalog::ReadU32LE(object, 0x18).value_or(0) & catalog::kObjectTypeMask) != catalog::kObjectTypeOmap)
        return Fail(error, "VolumeSnapshotUnreadable");
    auto root = map.tree;
    root.object_id = root.physical_block = catalog::ReadU64LE(object, 0x30).value_or(0);
    std::vector<catalog::BtreeRecord> records;
    if (!ReadTreeRecords(source, root, block_size, 0, xid, records, blocks, error)) return false;
    const auto before = [](const auto& a, const auto& b) { return btree_node::CompareKeys(a.key, b.key, AppleBtreeKeyOrder::ObjectMap) < 0; };
    for (const auto& record : records)
    {
        const auto same = std::lower_bound(volume_map.begin(), volume_map.end(), record, before);
        if (same == volume_map.end() || same->key != record.key || same->value != record.value)
            return Fail(error, "VolumeSnapshotUnsupported");
    }
    blocks.push_back(snapshot.own_map);
    return true;
}

bool PlanVolumeSnapshot(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& checkpoint,
    const VolumeSnapshotRequest& request, AppleTransactionCommitPlan& out_plan, std::string& out_error)
{
    out_plan = {};
    out_error.clear();
    const auto& nxsb = checkpoint.container.superblock;
    const auto block_size = nxsb.block_size;
    const auto xid = nxsb.next_xid;
    const auto selected = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == request.volume_object_id; });
    if (selected == checkpoint.volumes.end()) return Fail(out_error, "VolumeSnapshotVolumeMissing");
    const auto& volume = *selected;
    const auto& name = request.name_utf8;
    if (!request.remove_xid && (name.empty() || name.size() > 255 || name.find('\0') != std::string::npos || !request.created_ns))
        return Fail(out_error, "VolumeSnapshotNameInvalid");
    if (!PlainVolume(checkpoint, volume) || !volume.extentref_tree || !volume.snapshot_metadata_tree || volume.file_extent_tree)
        return Fail(out_error, "VolumeSnapshotUnsupported");
    if (!CheckAppleVolumeWriteFeatures(nxsb, volume.superblock, out_error)) return false;

    std::vector<std::byte> apsb, volume_omap, container_omap;
    if (!ReadObject(source, volume.superblock_object, block_size, apsb) || !ReadObject(source, volume.object_map.object, block_size, volume_omap) ||
        !ReadObject(source, checkpoint.container_object_map.object, block_size, container_omap))
        return Fail(out_error, "VolumeSnapshotUnreadable");
    const auto word = [](const std::vector<std::byte>& bytes, std::size_t at) { return catalog::ReadU64LE(bytes, at).value_or(0); };
    const auto put = [](std::vector<std::byte>& bytes, std::size_t at, std::uint64_t value, std::size_t size = 8) {
        for (std::size_t i = 0; i < size; ++i) bytes[at + i] = static_cast<std::byte>(value >> (8 * i)); };
    const auto everything = AppleTreeReader::Selection{[](const auto&) { return true; }, [](const auto&, const auto*) { return true; }};

    AppleTreeReader container_map(source, checkpoint.container_object_map.tree, block_size, nxsb.xid, AppleBtreeKeyOrder::ObjectMap, {});
    AppleTreeReader volume_map(source, volume.object_map.tree, block_size, nxsb.xid, AppleBtreeKeyOrder::ObjectMap, {});
    if (!container_map.Open(out_error) || !volume_map.Open(out_error)) return false;
    const auto old_apsb = ResolveThrough(container_map, nxsb.xid, block_size)(request.volume_object_id, out_error);
    if (!old_apsb || old_apsb->physical_block != volume.superblock_object.physical_block)
        return Fail(out_error, "VolumeSnapshotMappingChanged");
    VolumeSnapshots snapshots;
    if (!ReadVolumeSnapshots(source, volume, apsb, volume_omap, volume_map, block_size, nxsb.xid, snapshots, out_error))
        return Fail(out_error, "VolumeSnapshotUnsupported");
    const auto& names_root = *volume.snapshot_metadata_tree;
    const bool names_physical = (names_root.type & catalog::kObjectStorageTypeMask) == catalog::kObjectPhysical;
    AppleTreeReader names(source, names_root, block_size, nxsb.xid, AppleBtreeKeyOrder::FileSystemCaseSensitive,
        names_physical ? AppleTreeReader::Resolve{} : ResolveThrough(volume_map, nxsb.xid, block_size));
    if (!names.Open(out_error)) return false;

    // The number a snapshot gets must never be one of a file.
    const auto number = (std::max)(word(apsb, 0xB0), nxsb.next_oid), first_child_oid = number + 1;
    const auto removed = std::find_if(snapshots.all.begin(), snapshots.all.end(),
        [&](const auto& kept) { return kept.id == request.remove_xid; });
    const bool removing = request.remove_xid != 0;
    if (removing && removed == snapshots.all.end()) return Fail(out_error, "VolumeSnapshotMissing");
    // The one that takes over what the removed snapshot owned; null: the volume itself.
    const auto* heir = removing && removed != snapshots.all.begin() ? &*std::prev(removed) : nullptr;
    // `place` is the block of the superblock set aside, or of the new tree of the heir's owned data.
    const auto name_changes = [&](std::uint64_t place) {
        std::vector<AppleTreeChange> changes;
        if (removing)
        {
            const auto& value = removed->record.value;
            AppleTreeChange by_name{std::vector<std::byte>(8), std::nullopt};
            put(by_name.key, 0, (11ull << 60) | kFsObjectIdMask);
            by_name.key.insert(by_name.key.end(), value.begin() + 48, value.end());
            changes.push_back({removed->record.key, std::nullopt});
            if (heir)
            {
                changes.push_back({heir->record.key, heir->record.value});
                put(*changes.back().value, 0, place);
            }
            changes.push_back(std::move(by_name));
            return changes;
        }
        AppleTreeChange about{std::vector<std::byte>(8), std::vector<std::byte>(51 + name.size())};
        put(about.key, 0, (1ull << 60) | xid);
        put(*about.value, 0, volume.extentref_tree->physical_block);
        put(*about.value, 8, place);
        put(*about.value, 16, request.created_ns);
        put(*about.value, 24, request.created_ns);
        put(*about.value, 32, number);
        put(*about.value, 40, catalog::kObjectPhysical | catalog::kObjectTypeBtree, 4);
        put(*about.value, 48, name.size() + 1, 2);
        AppleTreeChange by_name{std::vector<std::byte>(11 + name.size()), std::vector<std::byte>(8)};
        put(by_name.key, 0, (11ull << 60) | kFsObjectIdMask);
        put(by_name.key, 8, name.size() + 1, 2);
        put(*by_name.value, 0, xid);
        for (std::size_t i = 0; i < name.size(); ++i)
            (*about.value)[50 + i] = by_name.key[10 + i] = static_cast<std::byte>(name[i]);
        changes.push_back(std::move(about));
        changes.push_back(std::move(by_name));
        return changes;
    };
    std::optional<catalog::BtreeRecord> same_name;
    if (!names.ReadKey(name_changes(1).back().key, same_name, out_error)) return false;
    if (same_name.has_value() != removing) return Fail(out_error, removing ? "VolumeSnapshotNameMissing" : "VolumeSnapshotNameExists");

    // Removing: what happens to the data and the nodes the snapshot showed.
    const auto& heir_root = heir ? heir->extents : *volume.extentref_tree;
    AppleTreeReader heir_tree(source, heir_root, block_size, nxsb.xid, AppleBtreeKeyOrder::PhysicalExtent, {});
    AppleTreeUpdate owned_update;
    std::vector<AppleTreeChange> dropped_entries;
    std::vector<std::uint64_t> old_nodes, old_tree, own_blocks, own_names;
    std::vector<AppleSpacemanReleaseRequest> freed;
    if (removing)
    {
        std::vector<catalog::BtreeRecord> owned_records, before, after, map_records;
        std::vector<AppleTreeChange> changes;
        BlockRanges ranges;
        if (!ReadTreeRecords(source, removed->extents, block_size, 0, nxsb.xid, owned_records, old_tree, out_error)) return false;
        for (const auto& record : owned_records)
        {
            const auto first = word(record.key, 0) & kFsObjectIdMask;
            ranges.emplace_back(first, first + (word(record.value, 0) & kFsObjectIdMask));
        }
        MergeRanges(ranges);
        if (!heir_tree.Open(out_error) || !heir_tree.Read(OverlappingExtents(ranges), before, out_error) ||
            !HandOverExtents(owned_records, before, after, freed, out_error) ||
            !DiffAppleTreeRecords(before, after, AppleBtreeKeyOrder::PhysicalExtent, changes, out_error) ||
            (!changes.empty() && !owned_update.Plan(heir_tree, changes, out_error)) ||
            !volume_map.Read(everything, map_records, out_error)) return false;
        DropOldNodes(map_records, request.remove_xid, snapshots, dropped_entries, old_nodes);
        if (removed->own_map && !OwnMapBlocks(source, *removed, volume.object_map, map_records, block_size, nxsb.xid, own_blocks, out_error)) return false;
        if (removed->own_names && names_physical)
        {
            auto root = names_root;
            root.object_id = root.physical_block = removed->own_names;
            std::vector<catalog::BtreeRecord> ignored;
            if (!ReadTreeRecords(source, root, block_size, 0, nxsb.xid, ignored, own_names, out_error)) return false;
        }
    }

    AppleTreeUpdate names_update, volume_map_update, container_map_update;
    std::vector<AppleTreeChange> volume_map_changes, container_map_changes;
    const auto plan_volume_map = [&](std::span<const std::uint64_t> name_blocks) {
        if (!ObjectMapChanges(names_update.Remaps(first_child_oid, name_blocks), xid, block_size, volume_map_changes, out_error)) return false;
        volume_map_changes.insert(volume_map_changes.end(), dropped_entries.begin(), dropped_entries.end());
        std::sort(volume_map_changes.begin(), volume_map_changes.end(), [](const auto& a, const auto& b) {
            return btree_node::CompareKeys(a.key, b.key, AppleBtreeKeyOrder::ObjectMap) < 0; });
        return volume_map_changes.empty() || volume_map_update.Plan(volume_map, volume_map_changes, out_error);
    };
    if (!names_update.Plan(names, name_changes(1), out_error) || !plan_volume_map({}) ||
        !ObjectMapChanges({{request.volume_object_id, old_apsb->xid, 1}}, xid, block_size, container_map_changes, out_error) ||
        !container_map_update.Plan(container_map, container_map_changes, out_error)) return false;

    // The list of snapshots in the object map is small: a key per snapshot, written anew.
    std::vector<catalog::BtreeRecord> times;
    std::vector<std::uint64_t> old_list;
    if (snapshots.count)
    {
        auto root = volume.object_map.tree;
        root.object_id = root.physical_block = volume.object_map.snapshot_tree_oid;
        root.subtype = 0x13;
        if (!ReadTreeRecords(source, root, block_size, 0, nxsb.xid, times, old_list, out_error)) return false;
        if (times.size() != snapshots.count) return Fail(out_error, "VolumeSnapshotListInvalid");
    }
    if (removing) std::erase_if(times, [&](const auto& time) { return word(time.key, 0) == request.remove_xid; });
    else
    {
        times.push_back({std::vector<std::byte>(8), std::vector<std::byte>(16)});
        put(times.back().key, 0, xid);
    }
    if (times.size() + (removing ? 1 : 0) != snapshots.count + (removing ? 0 : 1)) return Fail(out_error, "VolumeSnapshotListInvalid");
    const TreeShape list_shape{catalog::kObjectPhysical, 0x13, kAppleBtreePhysical, 8, 16, 8, 16};
    TreeShape owned_shape;
    AppleSerializedBtree list, owned;
    if (!ReadTreeShape(source, *volume.extentref_tree, block_size, owned_shape) ||
        (!times.empty() && !SerializeTree(times, list_shape, AppleBtreeKeyOrder::SnapshotObjectMap, block_size, xid, 1, 2, {}, list, out_error)))
        return false;
    const auto list_nodes = times.empty() ? 0 : list.objects.size();

    AppleSpacemanAllocationRequest space_request;
    space_request.expected_checkpoint_xid = space_request.oldest_required_checkpoint_xid = nxsb.xid;
    space_request.transaction_xid = xid;
    std::vector<AppleRecoveryCheckpointView> retained;
    if (!LoadAppleRecoveryCheckpoints(source, checkpoint, request.required_checkpoint_xids, retained, out_error)) return false;
    for (const auto& old : retained)
    {
        space_request.oldest_required_checkpoint_xid =
            (std::min)(space_request.oldest_required_checkpoint_xid, old.checkpoint.container.superblock.xid);
        for (const auto& bitmap : old.checkpoint.spaceman.internal_pool.active_bitmaps)
            space_request.protected_internal_pool_bitmap_indices.push_back(bitmap.rotation_index);
    }
    auto& releases = space_request.released_blocks;
    AddReleaseBlocks(releases, names_update.ReleasedBlocks());
    AddReleaseBlocks(releases, volume_map_update.ReleasedBlocks());
    AddReleaseBlocks(releases, old_list);
    releases.push_back({volume.object_map.object.physical_block, 1});
    releases.push_back({volume.superblock_object.physical_block, 1});
    if (removing)
    {
        releases.push_back({removed->superblock, 1});
        AddReleaseBlocks(releases, owned_update.ReleasedBlocks());
        AddReleaseBlocks(releases, old_tree);
        AddReleaseBlocks(releases, own_blocks);
        AddReleaseBlocks(releases, own_names);
    }
    const auto guarded = releases.size();
    AddReleaseBlocks(releases, old_nodes);
    releases.insert(releases.end(), freed.begin(), freed.end());
    std::uint64_t given_back = 0, allocated_after = 0, total_allocated = 0, total_freed = 0;
    // Object map and superblock; when taking one also the superblock set aside and the empty tree.
    const std::uint64_t new_blocks = (removing ? 2 + owned_update.NodesToWrite() : 4) + names_update.NodesToWrite() + volume_map_update.NodesToWrite() + list_nodes;
    if (!SumReleasedBlocks(releases, given_back) ||
        // A superblock set aside belongs to no volume's count. Version 1.0.7 counted it.
        !ReplaceAllocationCount(volume.superblock.space.allocated_block_count, new_blocks + (removing && !removed->own_map ? 1 : 0),
            given_back + (removing ? 0 : 1), allocated_after) ||
        !SumBlockCounts({word(apsb, 0xE0), new_blocks}, total_allocated) || !SumBlockCounts({word(apsb, 0xE8), given_back}, total_freed))
        return Fail(out_error, "VolumeSnapshotAccountingInvalid");
    if (const auto quota = volume.superblock.space.quota_block_count; quota && allocated_after > quota)
        return Fail(out_error, "AppleVolumeQuotaExceeded");
    AddReleaseBlocks(releases, container_map_update.ReleasedBlocks());
    releases.push_back({checkpoint.container_object_map.object.physical_block, 1});
    const auto next_object_id = first_child_oid + names_update.NewNodes();
    space_request.main_block_count = static_cast<std::size_t>(new_blocks + container_map_update.NodesToWrite() + 1);
    space_request.first_ephemeral_object_id = next_object_id;
    AppleSpacemanAllocationPlan allocation;
    if (!PlanAppleSpacemanAllocation(checkpoint.spaceman, space_request, allocation, out_error)) return false;
    const std::span<const std::uint64_t> blocks(allocation.allocated_main_blocks);
    if (blocks.size() != space_request.main_block_count) return Fail(out_error, "VolumeSnapshotAllocationInvalid");

    std::size_t cursor = 0;
    const auto take = [&](std::size_t count) { cursor += count; return blocks.subspan(cursor - count, count); };
    std::vector<AppleCheckpointPhysicalWrite> writes;
    std::uint64_t place = 0, owned_root = volume.superblock.extentref_tree_oid;
    if (removing)
    {
        const auto nodes = take(owned_update.NodesToWrite());
        place = heir_root.physical_block;
        if (!nodes.empty())
        {
            if (!owned_update.Build(xid, nodes, 0, owned, out_error)) return false;
            place = owned.root_physical_block;
        }
        if (!heir) owned_root = place;
    }
    else
    {
        place = take(1)[0];
        auto kept = apsb;
        put(kept, 0x08, place);
        put(kept, 0x10, xid);
        put(kept, 0x18, catalog::kObjectPhysical | catalog::kObjectTypeFs, 4);
        for (const auto shared : {0x80, 0x90, 0x98}) put(kept, shared, 0); // map, owned data and names are the volume's
        if (!FinalizeAppleObjectChecksum(kept, out_error)) return false;
        writes.push_back({place, std::move(kept)});
        if (!SerializeTree({}, owned_shape, AppleBtreeKeyOrder::PhysicalExtent, block_size, xid, 1, 2, take(1), owned, out_error)) return false;
        owned_root = owned.root_physical_block;
    }
    AppleSerializedBtree new_names, new_map, new_container_map;
    if (!times.empty() && !SerializeTree(times, list_shape, AppleBtreeKeyOrder::SnapshotObjectMap, block_size, xid, 1, 2, take(list_nodes), list, out_error)) return false;
    const auto name_blocks = take(names_update.NodesToWrite());
    if (!names_update.Plan(names, name_changes(place), out_error) || names_update.NodesToWrite() != name_blocks.size() ||
        !names_update.Build(xid, name_blocks, first_child_oid, new_names, out_error)) return false;
    for (const auto* tree : {&owned, &list, &new_names}) AppendTreeWrites(*tree, writes);
    const auto map_nodes = volume_map_update.NodesToWrite();
    auto map_root = volume.object_map.tree.physical_block;
    if (map_nodes)
    {
        if (!plan_volume_map(name_blocks) || volume_map_update.NodesToWrite() != map_nodes ||
            !volume_map_update.Build(xid, take(map_nodes), 0, new_map, out_error)) return false;
        map_root = new_map.root_physical_block;
        AppendTreeWrites(new_map, writes);
    }
    const auto map_block = take(1)[0], apsb_block = take(1)[0];
    std::vector<std::byte> bytes;
    if (!PatchAppleObjectMap(volume_omap, map_block, xid, map_root, bytes, out_error)) return false;
    put(bytes, 0x24, times.size(), 4);
    put(bytes, 0x2C, catalog::kObjectPhysical | catalog::kObjectTypeBtree, 4);
    put(bytes, 0x38, times.empty() ? 0 : list.root_physical_block);
    put(bytes, 0x40, times.empty() ? 0 : word(times.back().key, 0));
    if (!FinalizeAppleObjectChecksum(bytes, out_error)) return false;
    writes.push_back({map_block, std::move(bytes)});

    AppleVolumeAccountingUpdate accounting;
    accounting.xid = xid;
    accounting.object_map_object_id = map_block;
    accounting.root_tree_object_id = volume.superblock.root_oid;
    accounting.extentref_tree_object_id = owned_root;
    accounting.snapshot_metadata_tree_object_id = names_physical ? new_names.root_physical_block : volume.superblock.snap_meta_tree_oid;
    accounting.next_object_id = next_object_id;
    accounting.file_count = volume.superblock.file_count;
    accounting.directory_count = volume.superblock.directory_count;
    accounting.symlink_count = word(apsb, 0xC8);
    accounting.other_object_count = word(apsb, 0xD0);
    accounting.snapshot_count = times.size();
    accounting.file_system_allocated_blocks = allocated_after;
    accounting.total_blocks_allocated = total_allocated;
    accounting.total_blocks_freed = total_freed;
    accounting.last_modification_time = word(apsb, 0x100);
    if (!PatchAppleVolumeSuperblock(apsb, accounting, bytes, out_error)) return false;
    writes.push_back({apsb_block, std::move(bytes)});
    if (!ObjectMapChanges({{request.volume_object_id, old_apsb->xid, apsb_block}}, xid, block_size, container_map_changes, out_error) ||
        !container_map_update.Plan(container_map, container_map_changes, out_error) ||
        !container_map_update.Build(xid, take(container_map_update.NodesToWrite()), 0, new_container_map, out_error)) return false;
    AppendTreeWrites(new_container_map, writes);
    const auto container_map_block = take(1)[0];
    if (!PatchAppleObjectMap(container_omap, container_map_block, xid, new_container_map.root_physical_block, bytes, out_error)) return false;
    writes.push_back({container_map_block, std::move(bytes)});
    if (cursor != blocks.size()) return Fail(out_error, "VolumeSnapshotAllocationInvalid");

    AppleTransactionCommitRequest commit;
    commit.container_object_map_oid = container_map_block;
    commit.required_checkpoint_xids = request.required_checkpoint_xids;
    commit.keeps_snapshots = true;
    commit.next_object_id = next_object_id;
    for (const auto& write : allocation.writes)
        if (write.object_location) commit.next_object_id = (std::max)(commit.next_object_id, write.object_location->object_id + 1);
    commit.allocated_main_writes = std::move(writes);
    commit.allocation_plan = std::move(allocation);
    if (!PlanAppleTransactionCommit(source, checkpoint, commit, out_plan, out_error)) return false;
    auto& guards = out_plan.publication.guard_blocks;
    if (!AddGuard(source, checkpoint.container_object_map.object.physical_block, block_size, guards)) return Fail(out_error, "VolumeSnapshotUnreadable");
    for (const auto& peer : checkpoint.volumes)
        if (!AddGuard(source, peer.superblock_object.physical_block, block_size, guards) ||
            !AddGuard(source, peer.object_map.object.physical_block, block_size, guards)) return Fail(out_error, "VolumeSnapshotUnreadable");
    for (std::size_t i = 0; i < guarded; ++i)
        if (!AddGuard(source, releases[i].physical_block, block_size, guards)) return Fail(out_error, "VolumeSnapshotUnreadable");
    return true;
}
