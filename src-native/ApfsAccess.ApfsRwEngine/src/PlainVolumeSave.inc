// Part of AppleVolumeTransaction.cpp: saving a change to an ordinary volume. Works on the records
// of the changed objects and rewrites only the tree nodes that hold them, so the cost of a save
// follows the size of the change. Encryption and Fusion drives use
// PlanAppleVolumeTransactionImpl.
//
// What a snapshot shows must stay: tree nodes from before the newest one keep their place, and data
// that is not in the live tree of owned data belongs to a snapshot. The live tree then only notes
// that one user less is left; the blocks are not free.

namespace
{
bool PlainVolume(const catalog::AppleCheckpointView& checkpoint, const catalog::AppleVolumeCheckpointView& volume)
{
    return checkpoint.spaceman.devices[1].block_count == 0 && (volume.superblock.fs_flags & catalog::kFsFlagUnencrypted) &&
        volume.superblock.role_raw != 0x0180 &&
        checkpoint.container_object_map.snapshot_tree_oid == 0;
}

bool PlainChange(const AppleVolumeTransactionRequest& request)
{
    return !LegacyRecordLayoutScope::Active() && !request.preserve_source_metadata && !request.volume_reserve_quota &&
        !request.filesystem_records.empty() &&
        std::none_of(request.data_writes.begin(), request.data_writes.end(), [](const auto& data) { return data.crypto_id != 0; });
}

AppleBtreeKeyOrder FilesystemOrder(const catalog::ApsbVolume& volume)
{
    return ApfsNamePolicy::FromIncompatibleFeatures(volume.incompatible_features).UsesHashedDirectoryKeys()
        ? AppleBtreeKeyOrder::FileSystemHashedDirectory : AppleBtreeKeyOrder::FileSystemCaseSensitive;
}

// The records whose keys are in the sorted list of changes.
AppleTreeReader::Selection ChangedKeys(const std::vector<AppleTreeChange>& changes, AppleBtreeKeyOrder order)
{
    const auto at_or_after = [&changes, order](const std::vector<std::byte>& key) {
        return std::lower_bound(changes.begin(), changes.end(), key, [order](const auto& change, const auto& wanted) {
            return btree_node::CompareKeys(change.key, wanted, order) < 0; });
    };
    return {[=, &changes](const auto& record) {
            const auto found = at_or_after(record.key);
            return found != changes.end() && btree_node::CompareKeys(found->key, record.key, order) == 0;
        },
        [=, &changes](const auto& first, const auto* next) {
            const auto found = at_or_after(first);
            return found != changes.end() && (!next || btree_node::CompareKeys(found->key, *next, order) < 0);
        }};
}

using BlockRanges = std::vector<std::pair<std::uint64_t, std::uint64_t>>; // first block, block after the last

void MergeRanges(BlockRanges& ranges)
{
    std::sort(ranges.begin(), ranges.end());
    std::size_t kept = 0;
    for (const auto& range : ranges)
        if (kept && range.first <= ranges[kept - 1].second)
            ranges[kept - 1].second = (std::max)(ranges[kept - 1].second, range.second);
        else ranges[kept++] = range;
    ranges.resize(kept);
}

// The physical extents that overlap any of the merged ranges.
AppleTreeReader::Selection OverlappingExtents(const BlockRanges& ranges)
{
    const auto overlaps = [&ranges](std::uint64_t begin, std::uint64_t end) {
        const auto found = std::upper_bound(ranges.begin(), ranges.end(), begin,
            [](auto block, const auto& range) { return block < range.second; });
        return found != ranges.end() && found->first < end;
    };
    const auto block = [](const std::vector<std::byte>& key) { return catalog::ReadU64LE(key, 0).value_or(0) & kFsObjectIdMask; };
    return {[=](const auto& record) {
            const auto length = catalog::ReadU64LE(record.value, 0).value_or(0) & kFsObjectIdMask;
            return overlaps(block(record.key), block(record.key) + length);
        },
        [=](const auto& first, const auto* next) { return overlaps(block(first), next ? block(*next) : UINT64_MAX); }};
}

// Changes of the object map for nodes that got a new place, a new number or went away.
bool ObjectMapChanges(const std::vector<AppleTreeUpdate::Remap>& remaps, std::uint64_t xid, std::uint32_t block_size,
    std::vector<AppleTreeChange>& out, std::string& error)
{
    out.clear();
    std::vector<catalog::BtreeRecord> removed, added;
    for (const auto& remap : remaps)
    {
        if ((remap.old_xid && !AddOmapRecord(removed, remap.oid, remap.old_xid, 1, block_size, error)) ||
            ((remap.block || remap.deleted) && !AddOmapRecord(added, remap.oid, xid, remap.block ? remap.block : 1, block_size, error))) return false;
        if (!remap.deleted) continue;
        auto& value = added.back().value; // flags, size, block
        std::fill(value.begin(), value.end(), std::byte{});
        value[0] = std::byte{kAppleOmapValueDeleted};
        for (int i = 0; i < 4; ++i) value[4 + i] = static_cast<std::byte>(block_size >> (8 * i));
    }
    return DiffAppleTreeRecords(std::move(removed), std::move(added), AppleBtreeKeyOrder::ObjectMap, out, error);
}

// Finds virtual objects through an object map tree; the map must outlive the result.
AppleTreeReader::Resolve ResolveThrough(const AppleTreeReader& map, std::uint64_t max_xid, std::uint32_t block_size)
{
    return [&map, max_xid, block_size](std::uint64_t oid, std::string& error) -> std::optional<AppleTreeMapping> {
        const auto word = [](const std::vector<std::byte>& key, std::size_t at) { return catalog::ReadU64LE(key, at).value_or(0); };
        std::vector<catalog::BtreeRecord> found;
        if (!map.Read({[&](const auto& record) { return word(record.key, 0) == oid && word(record.key, 8) <= max_xid; },
                [&](const auto& first, const auto* next) { return word(first, 0) <= oid && (!next || word(*next, 0) >= oid); }},
                found, error) || found.empty()) return std::nullopt;
        const auto& last = found.back();
        if (last.value.size() != 16 || catalog::ReadU32LE(last.value, 0) != 0u || catalog::ReadU32LE(last.value, 4) != block_size)
        {
            error = "AppleTreeMappingUnsupported";
            return std::nullopt;
        }
        return AppleTreeMapping{word(last.value, 8), word(last.key, 8)};
    };
}

// What the snapshots of a volume hold on to.
struct VolumeSnapshots
{
    struct Kept
    {
        std::uint64_t id = 0, superblock = 0;
        // Snapshots made by version 1.0.7 have an object map (and list of names) of their own.
        std::uint64_t own_map = 0, own_names = 0;
        catalog::AppleObjectLocation extents; // the tree of the data it owns
        catalog::BtreeRecord record;
    };
    std::uint64_t newest = 0, count = 0;
    std::vector<Kept> all; // newest first
};

// False without an error: snapshots this way of saving does not know how to keep.
bool ReadVolumeSnapshots(const catalog::RandomAccessSource& source, const catalog::AppleVolumeCheckpointView& volume,
    const std::vector<std::byte>& superblock, const std::vector<std::byte>& object_map, const AppleTreeReader& map,
    std::uint32_t block_size, std::uint64_t xid, VolumeSnapshots& out, std::string& error)
{
    out = {};
    const auto word = [](const std::vector<std::byte>& bytes, std::size_t at) { return catalog::ReadU64LE(bytes, at).value_or(0); };
    std::vector<catalog::BtreeRecord> records;
    if (volume.snapshot_metadata_tree)
    {
        const auto& root = *volume.snapshot_metadata_tree;
        const bool physical = (root.type & catalog::kObjectStorageTypeMask) == catalog::kObjectPhysical;
        AppleTreeReader tree(source, root, block_size, xid, AppleBtreeKeyOrder::FileSystemCaseSensitive,
            physical ? AppleTreeReader::Resolve{} : ResolveThrough(map, xid, block_size));
        if (!tree.Open(error) || !tree.Read({[](const auto&) { return true; }, [](const auto&, const auto*) { return true; }},
                records, error)) return false;
    }
    for (auto record = records.rbegin(); record != records.rend(); ++record)
    {
        const auto header = word(record->key, 0);
        if (header >> 60 == 11) continue; // finds a snapshot by its name
        if (header >> 60 != 1 || record->value.size() < 50 || !volume.extentref_tree) return false;
        std::vector<std::byte> kept;
        const auto id = header & kFsObjectIdMask, block = word(record->value, 8);
        if (!ReadBlock(source, block, block_size, kept) || !catalog::VerifyObjectChecksum(kept, block_size) ||
            catalog::ReadU32LE(kept, 0x20) != 0x42535041u ||
            (word(kept, 0x90) != 0 && word(kept, 0x90) != word(record->value, 0))) return false;
        out.all.push_back({id, block, word(kept, 0x80), word(kept, 0x98), *volume.extentref_tree, *record});
        auto& owned = out.all.back().extents;
        owned.object_id = owned.physical_block = word(record->value, 0);
        out.newest = (std::max)(out.newest, id);
        ++out.count;
    }
    return out.count == word(superblock, 0xD8) && (out.count == 0) == (word(object_map, 0x38) == 0) &&
        (out.count == 0 || out.newest == word(object_map, 0x40));
}

// Without the notes about data of snapshots.
std::vector<catalog::BtreeRecord> OwnedOnly(std::vector<catalog::BtreeRecord> references)
{
    std::erase_if(references, [](const auto& record) {
        return catalog::ReadU64LE(record.value, 0).value_or(0) >> 60 != kApplePhysicalExtentKindNew; });
    return references;
}

// The parts of the merged ranges that no record covers. The records are in key order.
BlockRanges Uncovered(const BlockRanges& ranges, const std::vector<catalog::BtreeRecord>& references)
{
    BlockRanges rest;
    std::size_t next = 0;
    const auto place = [&](std::size_t index) {
        const auto first = catalog::ReadU64LE(references[index].key, 0).value_or(0) & kFsObjectIdMask;
        return std::pair{first, first + (catalog::ReadU64LE(references[index].value, 0).value_or(0) & kFsObjectIdMask)};
    };
    for (auto [at, end] : ranges)
    {
        while (next < references.size() && place(next).second <= at) ++next;
        for (auto index = next; index < references.size() && place(index).first < end && at < end; ++index)
        {
            const auto [first, last] = place(index);
            if (first > at) rest.emplace_back(at, first);
            at = (std::min)(end, last);
        }
        if (at < end) rest.emplace_back(at, end);
    }
    return rest;
}

// The records of data that belongs to snapshots, cut to the merged ranges. False if some is nobody's.
bool ReadHeldExtents(const catalog::RandomAccessSource& source, const VolumeSnapshots& snapshots, BlockRanges ranges,
    std::uint32_t block_size, std::uint64_t xid, std::vector<catalog::BtreeRecord>& out, std::string& error)
{
    for (const auto& kept : snapshots.all)
    {
        if (ranges.empty()) break;
        AppleTreeReader tree(source, kept.extents, block_size, xid, AppleBtreeKeyOrder::PhysicalExtent, {});
        std::vector<catalog::BtreeRecord> found;
        if (!tree.Open(error) || !tree.Read(OverlappingExtents(ranges), found, error)) return false;
        found = OwnedOnly(std::move(found));
        for (const auto& record : found)
        {
            ApplePhysicalExtentRecord whole;
            if (!DecodeApplePhysicalExtentRecord(record, whole, error)) return false;
            for (auto range = std::upper_bound(ranges.begin(), ranges.end(), whole.physical_block,
                     [](auto block, const auto& r) { return block < r.second; });
                 range != ranges.end() && range->first < ExtentEnd(whole); ++range)
            {
                auto part = whole;
                part.physical_block = (std::max)(whole.physical_block, range->first);
                const auto last = (std::min)(ExtentEnd(whole), range->second);
                part.block_count = last - part.physical_block;
                out.emplace_back();
                if (!EncodeApplePhysicalExtentRecord(part, out.back(), error)) return false;
            }
        }
        ranges = Uncovered(ranges, found);
    }
    return ranges.empty() && SortAppleBtreeRecords(out, AppleBtreeKeyOrder::PhysicalExtent, error);
}

// Takes uses of data away. What other files still use keeps a smaller count; its owner may then be a file
// that is gone, which is fine. What belongs to a snapshot gets a note in the volume's own tree.
bool RemoveUses(const std::vector<catalog::BtreeRecord>& before, const std::vector<FileExtentUse>& removed,
    std::vector<catalog::BtreeRecord>& owned, std::vector<catalog::BtreeRecord>& notes,
    std::vector<AppleSpacemanReleaseRequest>& freed, std::string& error)
{
    std::map<std::uint64_t, std::int32_t> steps;
    for (const auto& use : removed)
        if (use.extent.physical_block) ++steps[use.extent.physical_block], --steps[ExtentEnd(use)];
    BlockRanges places;
    std::vector<std::int32_t> counts;
    std::int32_t open = 0;
    for (auto step = steps.begin(); step != steps.end(); ++step)
        if ((open += step->second) > 0)
        {
            places.emplace_back(step->first, std::next(step)->first);
            counts.push_back(open);
        }
    const auto encode = [&error](const ApplePhysicalExtentRecord& extent, std::vector<catalog::BtreeRecord>& out) {
        out.emplace_back();
        return EncodeApplePhysicalExtentRecord(extent, out.back(), error);
    };
    std::size_t first = 0;
    for (const auto& record : before)
    {
        ApplePhysicalExtentRecord whole;
        if (!DecodeApplePhysicalExtentRecord(record, whole, error)) return false;
        const bool ours = whole.kind == kApplePhysicalExtentKindNew;
        std::vector<ApplePhysicalExtentRecord> parts;
        while (first < places.size() && places[first].second <= whole.physical_block) ++first;
        for (auto at = whole.physical_block, place = first; at < ExtentEnd(whole);)
        {
            while (place < places.size() && places[place].second <= at) ++place;
            const bool hit = place < places.size() && places[place].first <= at;
            auto part = whole;
            part.physical_block = at;
            at = place == places.size() ? ExtentEnd(whole) : (std::min)(ExtentEnd(whole), hit ? places[place].second : places[place].first);
            part.block_count = at - part.physical_block;
            if (hit) part.reference_count -= counts[place];
            if (ours && part.reference_count < 0) return Fail(error, "AppleVolumePhysicalExtentReferenceUnderflow");
            if (!parts.empty() && parts.back().reference_count == part.reference_count) parts.back().block_count += part.block_count;
            else parts.push_back(part);
        }
        for (const auto& part : parts)
            if (!part.reference_count)
            {
                if (ours) freed.push_back({part.physical_block, part.block_count});
            }
            else if (!encode(part, ours ? owned : notes)) return false;
    }
    for (std::size_t i = 0; i < places.size(); ++i)
        for (const auto& [begin, end] : Uncovered({places[i]}, before))
            if (!encode({begin, end - begin, kApplePhysicalExtentKindUpdate, kAppleNoPhysicalExtentOwner, -counts[i]}, notes)) return false;
    return true;
}

// The records of whole objects, except directory entries: those belong to the object they name.
AppleTreeReader::Selection RecordsOf(const std::set<std::uint64_t>& objects, bool sibling_maps)
{
    struct Place { std::uint64_t object, type; };
    const auto place = [](const std::vector<std::byte>& key) {
        const auto header = catalog::ReadU64LE(key, 0).value_or(0);
        return Place{header & kFsObjectIdMask, header >> 60};
    };
    constexpr std::uint64_t entry = 9, map = 12;
    return {[&objects, place, sibling_maps](const auto& record) {
            const auto at = place(record.key);
            return objects.contains(at.object) && at.type != entry && (at.type == map) == sibling_maps;
        },
        [&objects, place](const auto& first, const auto* next) {
            const auto from = place(first), to = next ? place(*next) : Place{UINT64_MAX, 0};
            // Between two entries of one directory there is nothing else.
            if (from.object == to.object && from.type == entry && to.type == entry) return false;
            const auto found = objects.lower_bound(from.object);
            return found != objects.end() && *found <= to.object;
        }};
}

// Reads the changed keys back through the new nodes and compares them with what was meant.
bool ChangesArrived(AppleTreeReader&& tree, const std::vector<AppleTreeChange>& changes, AppleBtreeKeyOrder order,
    std::uint64_t old_keys, std::int64_t added_keys, std::string& error)
{
    std::vector<catalog::BtreeRecord> found;
    if (!tree.Open(error) || !tree.Read(ChangedKeys(changes, order), found, error) ||
        tree.KeyCount() != old_keys + static_cast<std::uint64_t>(added_keys)) return false;
    auto record = found.begin();
    for (const auto& change : changes)
        if (change.value)
        {
            if (record == found.end() || record->key != change.key || record->value != *change.value) return false;
            ++record;
        }
    return record == found.end();
}

}

bool ReadPlainVolumeObjects(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& checkpoint,
    std::uint64_t volume_object_id, const std::set<std::uint64_t>& objects, const std::vector<catalog::BtreeRecord>& entries,
    std::vector<catalog::BtreeRecord>& out_records, std::vector<catalog::BtreeRecord>& out_references, std::string& out_error)
{
    out_records.clear();
    out_references.clear();
    const auto volume = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == volume_object_id; });
    if (volume == checkpoint.volumes.end() || !PlainVolume(checkpoint, *volume)) return false;
    const auto xid = checkpoint.container.superblock.xid;
    const auto block_size = checkpoint.container.superblock.block_size;
    const auto order = FilesystemOrder(volume->superblock);
    AppleTreeReader map(source, volume->object_map.tree, block_size, xid, AppleBtreeKeyOrder::ObjectMap, {});
    AppleTreeReader files(source, volume->root_tree, block_size, xid, order, ResolveThrough(map, xid, block_size));
    std::vector<AppleTreeChange> names;
    if (!map.Open(out_error) || !files.Open(out_error) || !files.Read(RecordsOf(objects, false), out_records, out_error) ||
        !DiffAppleTreeRecords({}, entries, order, names, out_error)) return false;

    BlockRanges ranges;
    std::set<std::uint64_t> siblings, streams;
    for (const auto& record : out_records)
        if (catalog::ReadU64LE(record.key, 0).value_or(0) >> 60 == 4)
        {
            AppleXattrRecord attribute;
            if (!ApfsExtendedRecordCodec::DecodeXattr(record, attribute, out_error)) return false;
            // A large attribute is kept like a file, under a number of its own.
            if (attribute.flags & kAppleXattrDataStream) streams.insert(catalog::ReadU64LE(attribute.data, 0).value_or(0));
        }
    if (!streams.empty() && !files.Read(RecordsOf(streams, false), out_records, out_error)) return false;
    for (const auto& record : out_records)
    {
        const auto type = catalog::ReadU64LE(record.key, 0).value_or(0) >> 60;
        if (type == kFsRecordTypeFileExtent)
        {
            FileExtentUse use;
            if (!DecodeFileExtentUse(record, block_size, use)) return Fail(out_error, "AppleVolumeFileExtentRecordInvalid");
            if (use.extent.physical_block) ranges.emplace_back(use.extent.physical_block, ExtentEnd(use));
        }
        else if (type == 5) siblings.insert(catalog::ReadU64LE(record.key, 8).value_or(0));
    }
    const auto known = out_records.size();
    if (!files.Read(ChangedKeys(names, order), out_records, out_error)) return false;
    if (out_records.size() - known != names.size()) return Fail(out_error, "AppleVolumeDirectoryEntryMissing");
    if (!siblings.empty() && !files.Read(RecordsOf(siblings, true), out_records, out_error)) return false;
    if (ranges.empty()) return true;
    if (!volume->extentref_tree) return Fail(out_error, "AppleVolumeExtentReferenceTreeMissing");
    MergeRanges(ranges);
    AppleTreeReader references(source, *volume->extentref_tree, block_size, xid, AppleBtreeKeyOrder::PhysicalExtent, {});
    if (!references.Open(out_error) || !references.Read(OverlappingExtents(ranges), out_references, out_error)) return false;
    if (!volume->object_map.snapshot_tree_oid) return true;
    std::vector<std::byte> superblock, object_map;
    VolumeSnapshots snapshots;
    out_references = OwnedOnly(std::move(out_references));
    return ReadObject(source, volume->superblock_object, block_size, superblock) &&
        ReadObject(source, volume->object_map.object, block_size, object_map) &&
        ReadVolumeSnapshots(source, *volume, superblock, object_map, map, block_size, xid, snapshots, out_error) &&
        ReadHeldExtents(source, snapshots, Uncovered(ranges, out_references), block_size, xid, out_references, out_error);
}

// `before` holds every present record of the changed objects: the inodes, their directory entries,
// sibling records, attributes, and all records of every data stream they own.
// request.filesystem_records holds the same records after the change, without the new data.
PlainVolumeSaveResult PlanPlainVolumeSave(const catalog::RandomAccessSource& source,
    const catalog::AppleCheckpointView& checkpoint, const AppleVolumeTransactionRequest& request,
    const std::vector<catalog::BtreeRecord>& before, AppleVolumeTransactionPlan& out_plan, std::string& out_error,
    const std::span<const std::uint64_t>* capacity_bytes)
{
    using Result = PlainVolumeSaveResult;
    out_plan = {};
    out_error.clear();
    const auto refuse = [&](const char* reason) { out_error = reason; return Result::Refused; };
    if (capacity_bytes && capacity_bytes->size() != request.data_writes.size()) return refuse("AppleCapacityPreviewGeometryInvalid");
    const auto& nxsb = checkpoint.container.superblock;
    const auto block_size = nxsb.block_size;
    const auto xid = nxsb.next_xid;
    const auto selected = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == request.volume_object_id; });
    if (!request.volume_object_id || !xid || !block_size) return refuse("AppleVolumeTransactionRequestInvalid");
    if (selected == checkpoint.volumes.end()) return refuse("AppleVolumeTransactionVolumeMissing");
    const auto& volume = *selected;
    if (!PlainVolume(checkpoint, volume) || !PlainChange(request)) return Result::Unsupported;
    if (!CheckAppleVolumeWriteFeatures(nxsb, volume.superblock, out_error)) return Result::Refused;
    if (checkpoint.container_object_map.flags != 1u ||
        std::any_of(checkpoint.volumes.begin(), checkpoint.volumes.end(), [](const auto& peer) { return peer.object_map.flags != 0; }))
        return refuse("AppleVolumeTransactionOmapRoleFlagsUnsupported");
    catalog::ApfsSharedSpaceProjection shared_space;
    if (!catalog::TryProjectAppleSharedSpace(checkpoint, shared_space, out_error)) return Result::Refused;
    const auto space = std::find_if(shared_space.volumes.begin(), shared_space.volumes.end(),
        [&](const auto& v) { return v.object_id == request.volume_object_id; });
    if (space == shared_space.volumes.end()) return refuse("AppleVolumeTransactionVolumeMissing");

    // What the drive says now must still be what the checkpoint was read from.
    std::vector<std::byte> apsb, volume_omap, container_omap;
    if (!ReadObject(source, checkpoint.container_object_map.object, block_size, container_omap))
        return refuse("AppleVolumeTransactionObjectReadFailed");
    if (catalog::ReadU32LE(container_omap, 0x20) != 1u) return refuse("AppleVolumeTransactionOmapRoleFlagsChanged");
    std::vector<AppleCheckpointGuardBlock> guards;
    for (const auto& peer : checkpoint.volumes)
    {
        const auto& expected = peer.superblock;
        std::vector<std::byte> superblock, object_map;
        if (!ReadObject(source, peer.superblock_object, block_size, superblock) ||
            !ReadObject(source, peer.object_map.object, block_size, object_map))
            return refuse("AppleVolumeTransactionObjectReadFailed");
        const auto parsed = catalog::ParseApsb(superblock);
        if (!parsed || parsed->object_id != expected.object_id || parsed->xid != expected.xid ||
            parsed->uuid_hex != expected.uuid_hex ||
            parsed->space.allocated_block_count != expected.space.allocated_block_count ||
            parsed->space.quota_block_count != expected.space.quota_block_count ||
            parsed->space.reserve_block_count != expected.space.reserve_block_count)
            return refuse("AppleVolumeSpaceEvidenceChanged");
        if (catalog::ReadU32LE(object_map, 0x20) != 0u) return refuse("AppleVolumeTransactionOmapRoleFlagsChanged");
        if (&peer == &volume) { apsb = superblock; volume_omap = object_map; }
        guards.push_back({peer.object_map.object.physical_block, std::move(object_map)});
        guards.push_back({peer.superblock_object.physical_block, std::move(superblock)});
    }

    const auto fs_order = FilesystemOrder(volume.superblock);
    AppleTreeReader container_map(source, checkpoint.container_object_map.tree, block_size, nxsb.xid, AppleBtreeKeyOrder::ObjectMap, {});
    AppleTreeReader volume_map(source, volume.object_map.tree, block_size, nxsb.xid, AppleBtreeKeyOrder::ObjectMap, {});
    // A tree this reader does not take apart is for the planner that checks and rewrites it whole.
    if (!container_map.Open(out_error) || !volume_map.Open(out_error)) return Result::Unsupported;
    // Sealed volumes come with records in a separate extent tree.
    if (const auto& extra = volume.file_extent_tree)
    {
        const bool physical = (extra->type & catalog::kObjectStorageTypeMask) == catalog::kObjectPhysical;
        AppleTreeReader tree(source, *extra, block_size, nxsb.xid, AppleBtreeKeyOrder::ObjectMap,
            physical ? AppleTreeReader::Resolve{} : ResolveThrough(volume_map, nxsb.xid, block_size));
        if (!tree.Open(out_error) || tree.KeyCount()) return Result::Unsupported;
    }
    VolumeSnapshots snapshots;
    if (!ReadVolumeSnapshots(source, volume, apsb, volume_omap, volume_map, block_size, nxsb.xid, snapshots, out_error))
        return Result::Unsupported;
    const auto old_apsb = ResolveThrough(container_map, nxsb.xid, block_size)(request.volume_object_id, out_error);
    if (!old_apsb || old_apsb->physical_block != volume.superblock_object.physical_block)
        return refuse("AppleVolumeTransactionVolumeMappingChanged");
    AppleTreeReader fs_tree(source, volume.root_tree, block_size, nxsb.xid, fs_order,
        ResolveThrough(volume_map, nxsb.xid, block_size));
    if (!fs_tree.Open(out_error)) return Result::Unsupported;

    // What happens to the changed objects' records and to the blocks they own.
    ExternalStreamOwners streams_before, streams_after;
    if (!CollectExternalStreamOwners(before, streams_before, out_error) ||
        !CollectExternalStreamOwners(request.filesystem_records, streams_after, out_error)) return Result::Refused;
    // A large attribute that several files have needs the records of all of them.
    for (const auto& record : before)
    {
        AppleDataStreamIdRecord stream;
        const auto header = catalog::ReadU64LE(record.key, 0).value_or(0);
        if (header >> 60 == 6 && streams_before.contains(header & kFsObjectIdMask) &&
            (!DecodeAppleDataStreamIdRecord(record, stream, out_error) || stream.reference_count != 1)) return Result::Unsupported;
    }
    std::vector<FileExtentUse> old_uses, removed_uses;
    if (!CollectFileExtentChanges(before, request.filesystem_records, block_size, old_uses, removed_uses, out_error))
        return Result::Refused;
    if (!SameReleaseSet(removed_uses, request.released_data_blocks, block_size)) return refuse("AppleVolumeReleaseSetMismatch");
    const bool data_changes = !removed_uses.empty() || !request.data_writes.empty();
    if (data_changes && !volume.extentref_tree) return refuse("AppleVolumeExtentReferenceTreeMissing");
    std::optional<AppleTreeReader> ref_tree;
    // `references` is about the data the volume owns itself, `notes` and `held` about data of its snapshots.
    std::vector<catalog::BtreeRecord> old_references, references, notes, held;
    std::vector<AppleSpacemanReleaseRequest> data_releases;
    if (data_changes)
    {
        ref_tree.emplace(source, *volume.extentref_tree, block_size, nxsb.xid, AppleBtreeKeyOrder::PhysicalExtent, AppleTreeReader::Resolve{});
        BlockRanges ranges;
        std::map<std::uint64_t, BlockRanges> of_file;
        for (const auto& use : old_uses)
            if (use.extent.physical_block)
            {
                ranges.emplace_back(use.extent.physical_block, ExtentEnd(use));
                of_file[use.physical_owner_id].push_back(ranges.back());
            }
        MergeRanges(ranges);
        // A file that uses the same block twice counts only once.
        for (auto& [file, places] : of_file)
        {
            std::sort(places.begin(), places.end());
            for (std::size_t i = 1; i < places.size(); ++i) if (places[i].first < places[i - 1].second) return Result::Unsupported;
        }
        if (!ref_tree->Open(out_error) || !ref_tree->Read(OverlappingExtents(ranges), old_references, out_error))
            return Result::Unsupported;
        const auto of_snapshots = Uncovered(ranges, OwnedOnly(old_references));
        if (!of_snapshots.empty() && !snapshots.count) return refuse("AppleVolumePhysicalExtentMissing");
        if (!ReadHeldExtents(source, snapshots, of_snapshots, block_size, nxsb.xid, held, out_error)) return Result::Unsupported;
        if (!RemoveUses(old_references, removed_uses, references, notes, data_releases, out_error)) return Result::Refused;
    }
    std::vector<catalog::BtreeRecord> records;
    if (!NormalizeDataStreamRecords(before, request.filesystem_records, old_uses, removed_uses, request.data_writes,
            block_size, volume.superblock.next_object_id, request.compression_rewrites, source, nxsb.xid, request.volume_object_id, records, out_error))
        return Result::Refused;

    auto first_child_oid = (std::max)(catalog::ReadU64LE(apsb, 0xB0).value_or(0), nxsb.next_oid);
    for (const auto& record : records)
        first_child_oid = (std::max)(first_child_oid, (catalog::ReadU64LE(record.key, 0).value_or(0) & kFsObjectIdMask) + 1);
    const auto data_size = [&](const AppleVolumeDataWrite& data) -> std::uint64_t {
        return capacity_bytes ? (*capacity_bytes)[&data - request.data_writes.data()] : data.Size(); };
    std::size_t payload_count = 0;
    for (const auto& data : request.data_writes)
    {
        const auto bytes = data_size(data);
        if (!data.file_private_id || !bytes || data.logical_address % block_size || bytes > (1ull << 60))
            return refuse("AppleVolumeTransactionDataInvalid");
        first_child_oid = (std::max)(first_child_oid, data.file_private_id + 1);
        payload_count += (bytes + block_size - 1) / block_size;
    }
    if (first_child_oid >= kFsObjectIdMask) return refuse("AppleVolumeTransactionObjectIdExhausted");

    AppleSpacemanAllocationRequest space_request;
    space_request.expected_checkpoint_xid = space_request.oldest_required_checkpoint_xid = nxsb.xid;
    space_request.transaction_xid = xid;
    space_request.main_block_count = payload_count;
    space_request.first_ephemeral_object_id = nxsb.next_oid;
    space_request.released_blocks = data_releases;
    std::vector<AppleRecoveryCheckpointView> retained;
    if (!LoadAppleRecoveryCheckpoints(source, checkpoint, request.required_checkpoint_xids, retained, out_error))
        return Result::Refused;
    for (const auto& old : retained)
    {
        space_request.oldest_required_checkpoint_xid =
            (std::min)(space_request.oldest_required_checkpoint_xid, old.checkpoint.container.superblock.xid);
        for (const auto& bitmap : old.checkpoint.spaceman.internal_pool.active_bitmaps)
            space_request.protected_internal_pool_bitmap_indices.push_back(bitmap.rotation_index);
    }

    // The data's place decides how many extent records there are, and so the size of the trees.
    // The final allocation hands out the same blocks first.
    std::vector<std::uint64_t> payload_blocks;
    if (payload_count)
    {
        AppleSpacemanAllocationPlan probe;
        if (!PlanAppleSpacemanAllocation(checkpoint.spaceman, space_request, probe, out_error)) return Result::Refused;
        payload_blocks = std::move(probe.allocated_main_blocks);
        BlockRanges ranges;
        for (const auto block : payload_blocks) ranges.emplace_back(block, block + 1);
        MergeRanges(ranges);
        std::vector<catalog::BtreeRecord> occupied;
        if (!ref_tree->Read(OverlappingExtents(ranges), occupied, out_error)) return Result::Unsupported;
        if (!occupied.empty()) return refuse("AppleVolumeFreeBlockReferenced");
        auto compact = plain_compact::Eligible(before, records, old_references, request.data_writes, block_size);
        if (std::any_of(request.data_writes.begin(), request.data_writes.end(),
                [&](const auto& data) { return !compact.contains(data.file_private_id); })) compact.clear();
        if (!plain_compact::AppendPayloadRecords(request.data_writes, payload_blocks, compact, block_size, records,
                references, out_error, capacity_bytes, streams_after) ||
            !plain_compact::Coalesce(records, references, compact, block_size, out_error, source.ReadBudget())) return Result::Refused;
    }

    auto new_references = references;
    new_references.insert(new_references.end(), notes.begin(), notes.end());
    std::vector<AppleTreeChange> fs_changes, ref_changes, volume_map_changes, container_map_changes;
    AppleTreeUpdate fs_update, ref_update, volume_map_update, container_map_update;
    if (!DiffAppleTreeRecords(before, records, fs_order, fs_changes, out_error) ||
        !DiffAppleTreeRecords(old_references, new_references, AppleBtreeKeyOrder::PhysicalExtent, ref_changes, out_error))
        return Result::Refused;
    // Changes that undo each other leave nothing to write, but the save still has to happen: one record is written again.
    if (fs_changes.empty())
    {
        if (before.empty()) return Result::Unsupported;
        fs_changes.push_back({before.front().key, before.front().value});
    }
    // The entries for the new nodes. One that is gone now but was there in the newest snapshot needs a note.
    const auto fs_remaps = [&](std::span<const std::uint64_t> where) {
        auto remaps = fs_update.Remaps(first_child_oid, where);
        std::string unused;
        if (snapshots.newest)
            for (auto& remap : remaps)
                if (!remap.block && !remap.deleted && ResolveThrough(volume_map, snapshots.newest, block_size)(remap.oid, unused))
                    remap.deleted = true;
        return remaps;
    };
    if (!fs_update.Plan(fs_tree, fs_changes, out_error, snapshots.newest) ||
        (!ref_changes.empty() && !ref_update.Plan(*ref_tree, ref_changes, out_error)) ||
        !ObjectMapChanges(fs_remaps({}), xid, block_size, volume_map_changes, out_error) ||
        !volume_map_update.Plan(volume_map, volume_map_changes, out_error) ||
        !ObjectMapChanges({{request.volume_object_id, old_apsb->xid, 1}}, xid, block_size, container_map_changes, out_error) ||
        !container_map_update.Plan(container_map, container_map_changes, out_error)) return Result::Unsupported;
    const auto next_object_id = first_child_oid + fs_update.NewNodes();

    std::vector<AppleSpacemanReleaseRequest> volume_releases;
    for (const auto* update : {&fs_update, &ref_update, &volume_map_update})
        AddReleaseBlocks(volume_releases, update->ReleasedBlocks());
    volume_releases.push_back({volume.object_map.object.physical_block, 1});
    volume_releases.push_back({volume.superblock_object.physical_block, 1});
    auto& releases = space_request.released_blocks;
    releases.insert(releases.end(), volume_releases.begin(), volume_releases.end());
    std::uint64_t removed_blocks = 0, released_blocks = 0, allocated_after = 0;
    const auto volume_released = SumReleasedBlocks(releases, removed_blocks);
    AddReleaseBlocks(releases, container_map_update.ReleasedBlocks());
    releases.push_back({checkpoint.container_object_map.object.physical_block, 1});
    const std::uint64_t new_blocks = payload_count + fs_update.NodesToWrite() + ref_update.NodesToWrite() +
        volume_map_update.NodesToWrite() + 2;
    if (!volume_released || !SumReleasedBlocks(releases, released_blocks) ||
        !ReplaceAllocationCount(space->allocated.blocks, new_blocks, removed_blocks, allocated_after))
        return refuse("AppleVolumeTransactionAccountingInvalid");
    space_request.main_block_count = static_cast<std::size_t>(new_blocks + container_map_update.NodesToWrite() + 1);
    space_request.first_ephemeral_object_id = next_object_id;
    AppleSpacemanAllocationPlan allocation;
    if (!PlanAppleSpacemanAllocation(checkpoint.spaceman, space_request, allocation, out_error)) return Result::Refused;
    const std::span<const std::uint64_t> blocks(allocation.allocated_main_blocks);
    if (blocks.size() != space_request.main_block_count) return refuse("AppleVolumeTransactionAllocationInvalid");
    if (!std::equal(payload_blocks.begin(), payload_blocks.end(), blocks.begin()))
        return refuse("ApplePlainPayloadAllocationPrefixChanged");

    // A quota limits what the volume owns afterwards. Reserves must hold with everything counted
    // that is not free yet, or the next save would find a promise it cannot keep.
    const auto refuse_capacity = [&](const char* reason) {
        if (VerifyAppleSpacemanOwnershipUnchanged(source, 0, source.SizeBytes(), checkpoint.container, checkpoint.spaceman, out_error))
            out_error = reason;
        return Result::Refused;
    };
    if (space->quota && allocated_after > space->quota->blocks && allocated_after > space->allocated.blocks)
        return refuse_capacity("AppleVolumeQuotaExceeded");
    const auto free = allocation.updated_spaceman.devices[0].free_count;
    if (free > shared_space.total.blocks || allocated_after > shared_space.total.blocks - free)
        return refuse("AppleVolumeTransactionAccountingInvalid");
    if (free < space->sibling_reserve_remaining.blocks) return refuse_capacity("AppleVolumeSiblingReserveProtected");
    if (space->reserve && space->reserve->blocks > allocated_after &&
        space->reserve->blocks - allocated_after > free - space->sibling_reserve_remaining.blocks)
        return refuse_capacity("AppleVolumeReserveCapacityProtected");

    std::vector<AppleCheckpointPhysicalWrite> writes;
    std::vector<AppleCheckpointFileData> file_data;
    std::size_t cursor = 0;
    for (const auto& data : request.data_writes)
    {
        if (data.read && !capacity_bytes)
        {
            // One entry for each run of neighbouring blocks.
            for (std::uint64_t at = 0; at < data.Size();)
            {
                const auto first = blocks[cursor];
                const auto start = at;
                for (; at < data.Size() && blocks[cursor] == first + (at - start) / block_size; at += block_size) ++cursor;
                file_data.push_back({first, (std::min)(at, data.Size()) - start,
                    [read = data.read, start](std::uint64_t offset, std::span<std::byte> to) { return read(start + offset, to); }});
            }
            continue;
        }
        for (std::uint64_t at = 0; at < data_size(data); at += block_size, ++cursor)
            if (!capacity_bytes)
            {
                std::vector<std::byte> bytes(block_size);
                std::copy_n(data.bytes.begin() + static_cast<std::ptrdiff_t>(at),
                    (std::min)(std::size_t(block_size), data.bytes.size() - static_cast<std::size_t>(at)), bytes.begin());
                writes.push_back({blocks[cursor], std::move(bytes)});
            }
    }
    const auto take = [&](std::size_t count) { cursor += count; return blocks.subspan(cursor - count, count); };
    const auto build = [&](const AppleTreeUpdate& update, std::span<const std::uint64_t> where, AppleSerializedBtree& tree) {
        if (!update.Build(xid, where, first_child_oid, tree, out_error)) return false;
        AppendTreeWrites(tree, writes);
        return true;
    };
    AppleSerializedBtree new_fs, new_refs, new_volume_map, new_container_map;
    const auto fs_blocks = take(fs_update.NodesToWrite());
    if (!build(fs_update, fs_blocks, new_fs) ||
        (!ref_changes.empty() && !build(ref_update, take(ref_update.NodesToWrite()), new_refs))) return Result::Refused;
    // The object map again, now with the real places. Its records have a fixed size, so the nodes are the same.
    const auto map_nodes = volume_map_update.NodesToWrite();
    if (!ObjectMapChanges(fs_remaps(fs_blocks), xid, block_size, volume_map_changes, out_error) ||
        !volume_map_update.Plan(volume_map, volume_map_changes, out_error)) return Result::Refused;
    if (volume_map_update.NodesToWrite() != map_nodes) return refuse("AppleVolumeTransactionAllocationInvalid");
    if (!build(volume_map_update, take(map_nodes), new_volume_map)) return Result::Refused;
    const auto map_block = take(1)[0], apsb_block = take(1)[0];
    std::vector<std::byte> bytes;
    if (!PatchAppleObjectMap(volume_omap, map_block, xid, new_volume_map.root_physical_block, bytes, out_error)) return Result::Refused;
    writes.push_back({map_block, std::move(bytes)});

    AppleVolumeAccountingUpdate accounting;
    const auto counter = [&](std::size_t offset) { return catalog::ReadU64LE(apsb, offset).value_or(0); };
    accounting.xid = xid;
    accounting.object_map_object_id = map_block;
    accounting.root_tree_object_id = volume.superblock.root_oid;
    accounting.extentref_tree_object_id = ref_changes.empty() ? volume.superblock.extentref_tree_oid : new_refs.root_physical_block;
    accounting.snapshot_metadata_tree_object_id = volume.superblock.snap_meta_tree_oid;
    accounting.next_object_id = next_object_id;
    accounting.snapshot_count = snapshots.count;
    accounting.file_system_allocated_blocks = allocated_after;
    accounting.last_modification_time = request.last_modification_time ? request.last_modification_time : counter(0x100);
    if (!AdjustCount(volume.superblock.file_count, request.file_count_delta, accounting.file_count) ||
        !AdjustCount(volume.superblock.directory_count, request.directory_count_delta, accounting.directory_count) ||
        !AdjustCount(counter(0xC8), request.symlink_count_delta, accounting.symlink_count) ||
        !AdjustCount(counter(0xD0), request.other_object_count_delta, accounting.other_object_count) ||
        !SumBlockCounts({counter(0xE0), new_blocks}, accounting.total_blocks_allocated) ||
        !SumBlockCounts({counter(0xE8), removed_blocks}, accounting.total_blocks_freed))
        return refuse("AppleVolumeTransactionAccountingInvalid");
    if (!PatchAppleVolumeSuperblock(apsb, accounting, bytes, out_error)) return Result::Refused;
    writes.push_back({apsb_block, std::move(bytes)});

    if (!ObjectMapChanges({{request.volume_object_id, old_apsb->xid, apsb_block}}, xid, block_size, container_map_changes, out_error) ||
        !container_map_update.Plan(container_map, container_map_changes, out_error) ||
        !build(container_map_update, take(container_map_update.NodesToWrite()), new_container_map)) return Result::Refused;
    const auto container_map_block = take(1)[0];
    if (!PatchAppleObjectMap(container_omap, container_map_block, xid, new_container_map.root_physical_block, bytes, out_error))
        return Result::Refused;
    writes.push_back({container_map_block, std::move(bytes)});
    if (cursor != blocks.size()) return refuse("AppleVolumeTransactionAllocationInvalid");

    // Before anything is written: read the result as the next mount would.
    {
        const OverlaySource staged(source, block_size, writes);
        const auto moved = [&](catalog::AppleObjectLocation root, std::uint64_t block, bool physical) {
            root.physical_block = block;
            root.xid = xid;
            if (physical) root.object_id = block;
            return root;
        };
        const auto added = [](const std::vector<AppleTreeChange>& changes, const std::vector<catalog::BtreeRecord>& old,
                               AppleBtreeKeyOrder order) {
            std::int64_t count = 0;
            for (const auto& change : changes) count += change.value ? 1 : -1;
            // A changed value is not a new record.
            for (const auto& record : old)
            {
                const auto found = std::lower_bound(changes.begin(), changes.end(), record.key, [order](const auto& change, const auto& key) {
                    return btree_node::CompareKeys(change.key, key, order) < 0; });
                if (found != changes.end() && found->value && btree_node::CompareKeys(found->key, record.key, order) == 0) --count;
            }
            return count;
        };
        AppleTreeReader staged_container(staged, moved(checkpoint.container_object_map.tree, new_container_map.root_physical_block, true),
            block_size, xid, AppleBtreeKeyOrder::ObjectMap, {});
        AppleTreeReader staged_map(staged, moved(volume.object_map.tree, new_volume_map.root_physical_block, true),
            block_size, xid, AppleBtreeKeyOrder::ObjectMap, {});
        if (!staged_container.Open(out_error) || !staged_map.Open(out_error)) return refuse("AppleVolumeTransactionRoundTripFailed");
        const auto mapped = ResolveThrough(staged_container, xid, block_size)(request.volume_object_id, out_error);
        if (!mapped || mapped->physical_block != apsb_block ||
            !ChangesArrived(AppleTreeReader(staged, moved(volume.root_tree, new_fs.root_physical_block, false), block_size, xid, fs_order,
                ResolveThrough(staged_map, xid, block_size)), fs_changes, fs_order, fs_tree.KeyCount(),
                added(fs_changes, before, fs_order), out_error))
            return refuse("AppleVolumeTransactionRoundTripFailed");
        if (!ref_changes.empty() &&
            !ChangesArrived(AppleTreeReader(staged, moved(*volume.extentref_tree, new_refs.root_physical_block, true), block_size, xid,
                AppleBtreeKeyOrder::PhysicalExtent, {}), ref_changes, AppleBtreeKeyOrder::PhysicalExtent, ref_tree->KeyCount(),
                added(ref_changes, old_references, AppleBtreeKeyOrder::PhysicalExtent), out_error))
            return refuse("AppleVolumeExtentReferenceRoundTripFailed");
        references.insert(references.end(), held.begin(), held.end());
        old_uses.clear();
        removed_uses.clear();
        BlockRanges used;
        if (data_changes && (!CollectFileExtentChanges(records, records, block_size, old_uses, removed_uses, out_error) ||
                !SortAppleBtreeRecords(references, AppleBtreeKeyOrder::PhysicalExtent, out_error)))
            return refuse("AppleVolumeExtentReferenceGraphInvalid");
        for (const auto& use : old_uses) if (use.extent.physical_block) used.emplace_back(use.extent.physical_block, ExtentEnd(use));
        MergeRanges(used);
        if (!Uncovered(used, references).empty()) return refuse("AppleVolumeExtentReferenceGraphInvalid");
    }

    AppleTransactionCommitRequest commit_request;
    commit_request.container_object_map_oid = container_map_block;
    commit_request.required_checkpoint_xids = request.required_checkpoint_xids;
    commit_request.keeps_snapshots = true; // nothing they show was released, see above
    commit_request.next_object_id = next_object_id;
    for (const auto& write : allocation.writes)
        if (write.object_location)
            commit_request.next_object_id = (std::max)(commit_request.next_object_id, write.object_location->object_id + 1);
    commit_request.allocated_main_writes = std::move(writes);
    commit_request.file_data = std::move(file_data);
    commit_request.allocation_plan = allocation;
    AppleTransactionCommitPlan commit;
    if (!(capacity_bytes ? capacity_detail::PlanCommit(source, checkpoint, commit_request, payload_blocks, commit, out_error) :
            PlanAppleTransactionCommit(source, checkpoint, commit_request, commit, out_error))) return Result::Refused;
    auto& all_guards = commit.publication.guard_blocks;
    all_guards.insert(all_guards.end(), std::make_move_iterator(guards.begin()), std::make_move_iterator(guards.end()));
    all_guards.push_back({checkpoint.container_object_map.object.physical_block, std::move(container_omap)});
    for (const auto* update : {&fs_update, &ref_update, &volume_map_update, &container_map_update})
        for (const auto block : update->ReleasedBlocks())
            if (!AddGuard(source, block, block_size, all_guards)) return refuse("AppleVolumeTransactionGuardUnreadable");

    out_plan.allocation = std::move(allocation);
    out_plan.commit = std::move(commit);
    out_plan.payload_blocks = std::move(payload_blocks);
    out_plan.filesystem_records = std::move(records);
    return Result::Planned;
}
