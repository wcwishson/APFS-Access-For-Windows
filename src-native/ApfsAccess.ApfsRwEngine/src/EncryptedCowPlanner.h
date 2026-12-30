// Included only after the protected session implementation is complete.
// Every helper is private to that session; candidate sources cannot be supplied
// by callers, and neither a key nor a general decryption capability escapes.
struct ApfsEncryptedReadSession::Impl::CowPlanner
{
    static constexpr std::uint32_t bs = 4096;
    static constexpr auto profile = rw::AppleEncryptedExtentProfile::OneKeyGenerationZero;
    // Every change writes whole trees; this keeps that quick.
    static constexpr std::size_t max_tree_blocks = 1024;
    static constexpr std::size_t max_changed_blocks = 256;
    Impl& owner;
    std::string& error;
    bool Fail(const char* reason) { error = reason; return false; }
    static void Put(std::vector<std::byte>& bytes, std::size_t at, std::uint64_t n, unsigned width = 8)
    { for (unsigned i = 0; i < width; ++i) bytes[at + i] = static_cast<std::byte>(n >> (8 * i)); }

    // The image can't change while a change is planned, so every block is read once.
    struct Source final : RandomAccessSource
    {
        Impl& owner;
        mutable std::map<std::uint64_t, std::vector<std::byte>> blocks;
        explicit Source(Impl& value) : owner(value) {}
        std::uint64_t SizeBytes() const override { return owner.SizeBytes(); }
        std::shared_ptr<ApfsReadBudget> ReadBudget() const override { return owner.ReadBudget(); }
        bool Read(std::uint64_t offset, std::size_t size, std::vector<std::byte>& out) const override
        {
            out.clear();
            if (!owner.Check() || offset > SizeBytes() || size > SizeBytes() - offset) return false;
            std::vector<std::byte> result(size);
            for (std::size_t done = 0; done < size;) {
                const auto block = (offset + done) / bs;
                auto known = blocks.find(block);
                if (known == blocks.end()) {
                    std::vector<std::byte> bytes;
                    if (!owner.Read(block * bs, bs, bytes) || !owner.Charge(1, bs + 96)) return false;
                    known = blocks.emplace(block, std::move(bytes)).first;
                }
                const auto within = static_cast<std::size_t>((offset + done) % bs);
                const auto count = (std::min)(size - done, bs - within);
                std::copy_n(known->second.begin() + within, count, result.begin() + done);
                done += count;
            }
            out = std::move(result);
            return true;
        }
    } source;

    struct Nodes final : BtreeNodeReadContext
    {
        Impl& owner;
        const RandomAccessSource& source;
        const ApsbVolume& volume;
        std::vector<std::byte> cipher;
        crypto::SecureBytes plain;
        std::set<std::pair<std::uint64_t, std::uint64_t>> observed;
        MappingCache mappings;
        Nodes(Impl& session, const RandomAccessSource& input, const ApsbVolume& selected)
            : owner(session), source(input), volume(selected) {}
        ~Nodes() override { ReleaseNode(); }
        void ReleaseNode() noexcept override { plain.Clear(); Wipe(cipher); }
        bool ReadNode(std::uint64_t oid, std::uint64_t physical, bool root,
            std::span<const std::byte>& bytes, std::string& error) override
        {
            auto map = mappings.Find(source, bs, volume.omap_oid, oid, volume.xid, error);
            if (!map) return false;
            return ReadMappedNode(oid, {physical, map->xid, map->flags, map->size}, root, bytes, error);
        }
        bool ReadMappedNode(std::uint64_t oid, const BtreeVirtualChildMapping& selected, bool root,
            std::span<const std::byte>& bytes, std::string& error) override
        {
            bytes = {}; ReleaseNode();
            if (!owner.Check()) return false;
            auto map = mappings.Find(source, bs, volume.omap_oid, oid, volume.xid, error);
            if (!map || map->physical_block != selected.physical_block || map->xid != selected.xid ||
                map->flags != selected.flags || map->size != selected.size || map->flags != 4 ||
                map->size != bs || !map->xid || map->xid > volume.xid ||
                map->physical_block >= source.SizeBytes() / bs) {
                error = "EncryptedCowMappingBindingMismatch"; return false;
            }
            if (!source.Read(map->physical_block * bs, bs, cipher)) return false;
            auto buffer = crypto::SecureBytes::Allocate(bs);
            if (!buffer) { error = "EncryptedCowSecureAllocationFailed"; return false; }
            plain = std::move(buffer.bytes);
            if (!owner.Transform(cipher, map->physical_block * (bs / 512), plain.Bytes())) return false;
            const auto view = std::span<const std::byte>(plain.Bytes());
            if (!VerifyObjectChecksum(view, bs) || ReadU64LE(view, 8) != oid ||
                ReadU64LE(view, 16) != map->xid ||
                ReadU32LE(view, 24) != (0x10000000u | (root ? kObjectTypeBtree : kObjectTypeBtreeNode)) ||
                ReadU32LE(view, 28) != kObjectTypeFsTree) {
                error = "EncryptedCowNodeIntegrityFailure"; return false;
            }
            bytes = view;
            observed.emplace(oid, map->xid);
            return owner.Check();
        }
    };

    struct Tree
    {
        Records records;
        rw::AppleBtreeOptions shape;
        std::vector<std::uint64_t> blocks;
        std::set<std::pair<std::uint64_t, std::uint64_t>> mappings;
    };
    // One checkpoint of the image with the four trees that a change rewrites.
    struct State
    {
        AppleCheckpointView view;
        Tree fs, refs, vomap, comap;
        std::vector<std::uint64_t> metadata; // Blocks in use besides file data.
        std::vector<rw::ApplePhysicalExtentRecord> extents;
    };

    CowPlanner(Impl& session, std::string& detail) : owner(session), error(detail), source(session) {}
    bool Block(const RandomAccessSource& input, std::uint64_t paddr, std::vector<std::byte>& bytes)
    { return paddr < input.SizeBytes() / bs && input.Read(paddr * bs, bs, bytes) && bytes.size() == bs; }
    bool ReadTree(const RandomAccessSource& input, const AppleObjectLocation& root,
        std::uint64_t xid, Tree& tree, Nodes* nodes = nullptr)
    {
        BtreeReadPolicy policy;
        policy.enforce_object_identity = true; policy.require_complete_traversal = true;
        policy.reject_unsupported_flags = true; policy.root_object_id = root.object_id;
        policy.storage_type = root.type; policy.subtype = root.subtype;
        policy.visited_physical_blocks = &tree.blocks;
        const auto physical = (root.type & kObjectStorageTypeMask) == kObjectPhysical;
        std::vector<std::byte> raw;
        std::span<const std::byte> view;
        if (nodes) {
            nodes->observed.clear();
            if (!nodes->ReadNode(root.object_id, root.physical_block, true, view, error)) return false;
        } else {
            if (!Block(input, root.physical_block, raw)) return Fail("EncryptedCowTreeUnreadable");
            view = raw;
        }
        if (!VerifyObjectChecksum(view, bs) || ReadU32LE(view, bs - 36) != bs)
            return Fail("EncryptedCowLeafGeometryUnsupported");
        tree.shape.block_size = bs; tree.shape.storage_type = physical ? kObjectPhysical : 0;
        tree.shape.subtype = root.subtype; tree.shape.tree_flags = ReadU32LE(view, bs - 40).value();
        tree.shape.fixed_key_size = ReadU32LE(view, bs - 32).value();
        tree.shape.fixed_value_size = ReadU32LE(view, bs - 28).value();
        // Version 1.0.7 encrypted volumes without this flag, although their trees need it.
        if (!tree.shape.fixed_key_size) tree.shape.tree_flags |= rw::kAppleBtreeKvNonAligned;
        tree.shape.minimum_longest_key = ReadU32LE(view, bs - 24).value();
        tree.shape.minimum_longest_value = ReadU32LE(view, bs - 20).value();
        if (nodes) nodes->ReleaseNode();
        if (!ReadBtreeLeafRecords(input, bs, root.physical_block, physical,
                nodes ? nodes->volume.omap_oid : 0, xid, policy, tree.records.bytes, error, nodes)) return false;
        if (nodes) tree.mappings = nodes->observed;
        return tree.blocks.size() <= max_tree_blocks || Fail("EncryptedCowTreeCapacityUnsupported");
    }
    // Reads the state and refuses whatever this planner could not carry over exactly.
    bool Load(const RandomAccessSource& input, const ContainerCheckpointView& cp, State& state)
    {
        const auto& nx = cp.superblock;
        if (nx.block_size != bs || nx.block_count != owner.checkpoint.superblock.block_count ||
            nx.uuid_hex != owner.checkpoint.superblock.uuid_hex || nx.fs_oids.size() != 1 ||
            nx.fs_oids.front() != owner.volume.object_id || nx.xp_desc_noncontiguous || nx.xp_data_noncontiguous)
            return Fail("EncryptedCowContainerProfileUnsupported");
        auto read = LoadAppleReadOnlyVolumeView(input, cp, error);
        if (!read || read->volumes.size() != 1) return false;
        const auto selected = read->volumes.front().superblock;
        if (selected.uuid_hex != owner.volume.uuid_hex || selected.fs_flags != kFsFlagOneKey ||
            selected.features != owner.volume.features || selected.readonly_features ||
            selected.incompatible_features != owner.volume.incompatible_features || selected.fext_tree_oid ||
            selected.snap_meta_ext_oid || selected.role_raw != owner.volume.role_raw)
            return Fail("EncryptedCowKeyProfileUnsupported");
        Nodes nodes(owner, input, selected);
        auto exact = AppleEncryptedMetadataReadContext::LoadCanonical(input, cp, selected, nodes, error, true);
        if (!exact || exact->volumes.size() != 1) return false;
        const auto& v = exact->volumes.front();
        if (exact->container_object_map.flags != 1u || v.object_map.flags != 0u)
            return Fail("EncryptedCowOmapRoleUnsupported");
        std::vector<std::byte> apsb;
        if (!Block(input, v.superblock_object.physical_block, apsb)) return false;
        if (ReadU64LE(apsb, 0xD8) != 0 || v.object_map.snapshot_tree_oid ||
            exact->container_object_map.snapshot_tree_oid || !v.extentref_tree ||
            ReadU64LE(apsb, 0xA0) != 0 || ReadU64LE(apsb, 0xA8) != 0 ||
            ReadU64LE(apsb, 0x3D0) != 0)
            return Fail("EncryptedCowSnapshotOrRollingUnsupported");
        auto& [view, fs, refs, vomap, comap, metadata, extents] = state;
        if (!ReadTree(input, v.root_tree, v.superblock.xid, fs, &nodes) ||
            !ReadTree(input, *v.extentref_tree, nx.xid, refs) ||
            !ReadTree(input, v.object_map.tree, nx.xid, vomap) ||
            !ReadTree(input, exact->container_object_map.tree, nx.xid, comap)) return false;
        if (comap.records.bytes.size() != 1 ||
            ReadU64LE(comap.records.bytes.front().key, 0) != selected.object_id ||
            ReadU64LE(comap.records.bytes.front().key, 8) != selected.xid ||
            ReadU32LE(comap.records.bytes.front().value, 0) != 0u ||
            ReadU32LE(comap.records.bytes.front().value, 4) != bs ||
            ReadU64LE(comap.records.bytes.front().value, 8) != v.superblock_object.physical_block)
            return Fail("EncryptedCowContainerHistoryProfileUnsupported");
        // An older version of a node that only the object map still names belongs to nothing we know.
        for (const auto& r : vomap.records.bytes) {
            const auto flags = ReadU32LE(r.value, 0).value_or(~0u);
            if (flags != 1 && (flags != 4 || ReadU32LE(r.value, 4) != bs || !fs.mappings.contains(
                    {ReadU64LE(r.key, 0).value_or(0), ReadU64LE(r.key, 8).value_or(0)})))
                return Fail("EncryptedDeltaUnprovedOmapVersionUnsupported");
        }
        metadata = {v.superblock_object.physical_block, v.object_map.object.physical_block,
            exact->container_object_map.object.physical_block};
        metadata.insert(metadata.end(), owner.keybag_blocks.begin(), owner.keybag_blocks.end());
        if (v.snapshot_metadata_tree) {
            Tree snapshots;
            if (!ReadTree(input, *v.snapshot_metadata_tree, nx.xid, snapshots) || !snapshots.records.bytes.empty())
                return Fail("EncryptedCowSnapshotsUnsupported");
            metadata.insert(metadata.end(), snapshots.blocks.begin(), snapshots.blocks.end());
        }
        for (const auto* tree : {&fs, &refs, &vomap, &comap})
            metadata.insert(metadata.end(), tree->blocks.begin(), tree->blocks.end());
        std::sort(metadata.begin(), metadata.end());
        if (!rw::ValidateAppleEncryptedPayloadExtentGraph(fs.records.bytes, refs.records.bytes,
                bs, nx.block_count, extents, error)) return false;
        std::sort(extents.begin(), extents.end(), [](const auto& a, const auto& b) { return a.physical_block < b.physical_block; });
        for (const auto& r : fs.records.bytes) {
            if (RowType(r) == 4 && (ReadU16LE(r.value, 0).value_or(0) & rw::kAppleXattrDataStream))
                return Fail("EncryptedCowExternalStreamUnsupported");
            if (RowType(r) != 8) continue;
            rw::AppleEncryptedFileExtentRecord decoded;
            if (!rw::DecodeAppleEncryptedFileExtentRecord(r, bs, profile, decoded, error)) return false;
            if (!decoded.extent.physical_block) return Fail("EncryptedCowSparseFileUnsupported");
        }
        // Every block in use is marked used, once, outside the areas with a fixed purpose.
        const auto& pool = exact->spaceman.internal_pool;
        const std::pair<std::uint64_t, std::uint64_t> fixed[]{{0, 1}, {nx.xp_desc_base_block, nx.xp_desc_block_count},
            {nx.xp_data_base_block, nx.xp_data_block_count}, {pool.base_block, pool.block_count},
            {pool.bitmap_base_block, pool.bitmap_block_count}};
        for (const auto& extent : extents) {
            if (extent.reference_count != 1) return Fail("EncryptedCowSharedExtentUnsupported");
            const auto end = extent.physical_block + extent.block_count;
            for (const auto& [start, count] : fixed) if (extent.physical_block < start + count && start < end)
                return Fail("EncryptedCowPayloadReservedOverlap");
            const auto other = std::lower_bound(metadata.begin(), metadata.end(), extent.physical_block);
            if ((other != metadata.end() && *other < end) ||
                !BlocksInUse(exact->spaceman, extent.physical_block, extent.block_count))
                return Fail("EncryptedCowPayloadOwnershipUnproven");
        }
        for (const auto block : metadata)
            if (!BlocksInUse(exact->spaceman, block, 1)) return Fail("EncryptedCowMetadataOwnershipUnproven");
        view = std::move(*exact);
        return owner.Check();
    }
    bool Mapping(Tree& tree, std::uint64_t oid, std::uint64_t xid, std::uint64_t block, std::uint32_t flags)
    {
        rw::AppleOmapRecord map; map.object_id = oid; map.xid = xid;
        map.flags = flags; map.size_bytes = bs; map.physical_block = block;
        BtreeRecord row;
        if (!rw::EncodeAppleOmapRecord(map, row, error)) return false;
        std::erase_if(tree.records.bytes, [oid](const auto& old) { return ReadU64LE(old.key, 0) == oid; });
        tree.records.bytes.push_back(std::move(row));
        return true;
    }
    bool InstallData(Tree& fs, Tree& refs, std::uint64_t stream,
        const std::vector<rw::AppleEncryptedFileExtentRecord>& extents)
    {
        std::erase_if(fs.records.bytes, [stream](auto& row) {
            if (RowType(row) != 8 || RowId(row) != stream) return false;
            Wipe(row.key); Wipe(row.value); return true;
        });
        for (auto& row : refs.records.bytes) {
            rw::ApplePhysicalExtentRecord e;
            if (!rw::DecodeApplePhysicalExtentRecord(row, e, error)) return false;
            if (e.owning_object_id != stream) continue;
            if (e.reference_count != 1 || e.kind != rw::kApplePhysicalExtentKindNew)
                return Fail("EncryptedCowExactReferenceRequired");
            Wipe(row.key); Wipe(row.value);
        }
        std::erase_if(refs.records.bytes, [](const auto& row) { return row.key.empty(); });
        for (const auto& e : extents) {
            fs.records.bytes.emplace_back();
            if (!rw::EncodeAppleEncryptedFileExtentRecord(e, profile, fs.records.bytes.back(), error)) return false;
            refs.records.bytes.emplace_back();
            if (!rw::EncodeApplePhysicalExtentRecord({e.extent.physical_block, e.extent.length_bytes / bs,
                rw::kApplePhysicalExtentKindNew, stream, 1}, refs.records.bytes.back(), error)) return false;
        }
        return true;
    }
#include "EncryptedMutationRecords.h"
    bool RenderDelta(const MutationState& mutation, const EncryptedMutationRequest& request,
        std::size_t index, crypto::SecureBytes& plain)
    {
        return encrypted_delta::RenderBlock(mutation.delta, request, mutation.delta.changed[index], plain,
            [&](const auto& extent, auto delta, auto& out, auto&) {
                std::vector<std::byte> cipher;
                return Block(source, extent.physical_block + delta, cipher) &&
                    owner.Transform(cipher, (extent.crypto_id + delta) * (bs / 512), out.Bytes());
            }, error);
    }
    // What the old state had for file data and the new one doesn't.
    static std::uint64_t ReleaseData(const std::vector<rw::ApplePhysicalExtentRecord>& before,
        const std::vector<rw::ApplePhysicalExtentRecord>& after, std::vector<rw::AppleSpacemanReleaseRequest>& released)
    {
        std::uint64_t blocks = 0;
        auto kept = after.begin();
        for (const auto& old : before) {
            auto at = old.physical_block;
            const auto end = at + old.block_count;
            while (at < end) {
                while (kept != after.end() && kept->physical_block + kept->block_count <= at) ++kept;
                const auto stop = kept == after.end() ? end : (std::min)(end, kept->physical_block);
                if (at < stop) { released.push_back({at, stop - at}); blocks += stop - at; at = stop; }
                else at = (std::min)(end, kept->physical_block + kept->block_count);
            }
        }
        return blocks;
    }

    // Plans one change. keep_data leaves freed blocks alone: files that are still open although they
    // were deleted are read from them.
    std::unique_ptr<EncryptedChange> Prepare(const EncryptedMutationRequest& request, bool keep_data)
    {
        if (!owner.Check() || owner.checkpoint.superblock.block_size != bs || !owner.namespace_ready || owner.keybag_blocks.empty())
            { Fail("EncryptedCowSourceOrGeometryUnsupported"); return {}; }
        State before;
        if (!Load(source, owner.checkpoint, before)) return {};
        const auto& current = before.view;
        const auto nx = current.container.superblock;
        const auto& volume = current.volumes.front();
        if (nx.next_xid <= nx.xid || nx.block_count >= (1ULL << 51))
            { Fail("EncryptedCowTransactionOrTweakRangeUnsupported"); return {}; }

        MutationState mutation;
        auto& [view, fs, refs, vomap, comap, metadata, extents] = before;
        const auto old_mappings = fs.mappings;
        if (!PrepareRecords(request, current, fs, mutation)) return {};
        if (mutation.replaced_inode && !InstallData(fs, refs, mutation.replaced_stream, {})) return {};
        if (mutation.rewrite_data && request.kind != EncryptedMutationKind::Overwrite &&
            std::none_of(fs.records.bytes.begin(), fs.records.bytes.end(), [&](const auto& row) {
                return RowType(row) == 6 && RowId(row) == mutation.stream; })) {
            fs.records.bytes.emplace_back();
            if (!rw::EncodeAppleDataStreamIdRecord({mutation.stream, 1}, fs.records.bytes.back(), error)) return {};
        }

        rw::AppleSpacemanAllocationRequest allocate;
        allocate.expected_checkpoint_xid = nx.xid; allocate.transaction_xid = nx.next_xid;
        allocate.oldest_required_checkpoint_xid = nx.xid;
        allocate.first_ephemeral_object_id = nx.next_oid;
        allocate.reclaim_internal_pool_only = keep_data;
        for (const auto& bitmap : current.spaceman.internal_pool.active_bitmaps)
            allocate.protected_internal_pool_bitmap_indices.push_back(bitmap.rotation_index);
        rw::AppleSpacemanAllocationPlan allocation;
        const auto plan_space = [&] {
            if (rw::PlanAppleSpacemanAllocation(current.spaceman, allocate, allocation, error)) return true;
            if (error == "AppleSpacemanMainPoolExhausted") error = EncryptedImageFull;
            return false;
        };
        // Data comes first, so its blocks are the same when the rest is asked for as well.
        const auto n = mutation.delta.changed.size();
        allocate.main_block_count = n;
        if (n && !plan_space()) return {};
        const auto data = std::exchange(allocation.allocated_main_blocks, {});
        if (mutation.rewrite_data || request.kind == EncryptedMutationKind::Unlink) {
            std::vector<rw::AppleEncryptedFileExtentRecord> exact;
            if (mutation.rewrite_data &&
                !encrypted_delta::BindData(mutation.delta, data, mutation.extent_flags, exact, error)) return {};
            if (!InstallData(fs, refs, mutation.stream, exact)) return {};
        }
        std::vector<rw::ApplePhysicalExtentRecord> new_extents;
        if (!rw::ValidateAppleEncryptedPayloadExtentGraph(fs.records.bytes, refs.records.bytes,
                bs, nx.block_count, new_extents, error)) return {};
        std::sort(new_extents.begin(), new_extents.end(), [](const auto& a, const auto& b) { return a.physical_block < b.physical_block; });

        // How many nodes each tree needs, then a block for each.
        const auto order = owner.name_policy.UsesHashedDirectoryKeys()
            ? rw::AppleBtreeKeyOrder::FileSystemHashedDirectory : rw::AppleBtreeKeyOrder::FileSystemCaseSensitive;
        const auto count_nodes = [&](const Tree& tree, rw::AppleBtreeKeyOrder key_order, std::size_t& count) {
            encrypted_delta::TreeSize size;
            if (!encrypted_delta::SizeTree(tree.records.bytes, tree.shape, key_order, max_tree_blocks, size, error)) return false;
            count = size.nodes; return true;
        };
        std::size_t fs_count = 0, ref_count = 0, vomap_count = 0, comap_count = 0;
        if (!count_nodes(fs, order, fs_count) || !count_nodes(refs, rw::AppleBtreeKeyOrder::PhysicalExtent, ref_count)) return {};
        auto first_child_oid = mutation.next_oid;
        for (const auto& row : fs.records.bytes)
            if (RowId(row) >= mutation.next_oid) { Fail("EncryptedDeltaNextOidAuthorityUnproved"); return {}; }
        for (const auto& row : vomap.records.bytes)
            first_child_oid = (std::max)(first_child_oid, ReadU64LE(row.key, 0).value_or(0) + 1);
        if (first_child_oid >= 0x0fffffffffffffffULL - fs_count)
            { Fail("EncryptedDeltaVirtualOidExhausted"); return {}; }
        if (fs_count > 1) mutation.next_oid = first_child_oid + fs_count - 1;
        const auto fs_oid = [&](std::size_t i) { return i ? first_child_oid + i - 1 : volume.root_tree.object_id; };
        std::erase_if(vomap.records.bytes, [&](const auto& row) {
            return old_mappings.contains({ReadU64LE(row.key, 0).value_or(0), ReadU64LE(row.key, 8).value_or(0)}); });
        const auto map_nodes = [&](std::span<const std::uint64_t> places) {
            for (std::size_t i = 0; i < fs_count; ++i)
                if (!Mapping(vomap, fs_oid(i), nx.next_xid, places.empty() ? i + 1 : places[i], 4)) return false;
            return true;
        };
        if (!map_nodes({}) || !count_nodes(vomap, rw::AppleBtreeKeyOrder::ObjectMap, vomap_count) ||
            !count_nodes(comap, rw::AppleBtreeKeyOrder::ObjectMap, comap_count)) return {};

        // Everything replaced here is free once this checkpoint is on the disk and one more follows.
        auto& released = allocate.released_blocks;
        auto removed = ReleaseData(extents, new_extents, released) + 2;
        for (const auto* tree : {&fs, &refs, &vomap}) {
            for (const auto block : tree->blocks) released.push_back({block, 1});
            removed += tree->blocks.size();
        }
        released.push_back({volume.object_map.object.physical_block, 1});
        released.push_back({volume.superblock_object.physical_block, 1});
        for (const auto block : comap.blocks) released.push_back({block, 1});
        released.push_back({current.container_object_map.object.physical_block, 1});
        const auto added = n + fs_count + ref_count + vomap_count + 2; // Blocks of the volume itself.
        allocate.main_block_count = added + comap_count + 1;
        if (!plan_space()) return {};
        const std::span<const std::uint64_t> blocks(allocation.allocated_main_blocks);
        if (blocks.size() != allocate.main_block_count || !std::equal(data.begin(), data.end(), blocks.begin()))
            { Fail("EncryptedCowAllocationCoverageInvalid"); return {}; }
        const auto in_data = [&](std::uint64_t block) {
            const auto next = std::upper_bound(extents.begin(), extents.end(), block,
                [](auto value, const auto& extent) { return value < extent.physical_block; });
            return next != extents.begin() && block - std::prev(next)->physical_block < std::prev(next)->block_count;
        };
        for (const auto* fresh : {&allocation.allocated_main_blocks, &allocation.allocated_internal_pool_blocks})
            for (const auto block : *fresh) if (source.blocks.contains(block) || in_data(block))
                { Fail("EncryptedCowBlockStillInUse"); return {}; }
        // Deleting and renaming write new blocks before the old ones are free: keep room for that.
        const bool grows = request.kind != EncryptedMutationKind::Unlink && added > removed;
        const auto tree_blocks = blocks.size() - n;
        std::vector<std::byte> apsb, bytes;
        if (!Block(source, volume.superblock_object.physical_block, apsb)) return {};
        const auto counter = [&](std::size_t at) { return ReadU64LE(apsb, at).value_or(0); };
        const auto quota = volume.superblock.space.quota_block_count;
        if (counter(0x58) < removed) { Fail("EncryptedCowVolumeAccountingInvalid"); return {}; }
        const auto in_use = counter(0x58) - removed + added;
        if ((grows && allocation.updated_spaceman.devices[0].free_count < 2 * tree_blocks + 8) ||
            (quota && in_use > quota && added > removed)) { Fail(EncryptedImageFull); return {}; }

        std::vector<rw::AppleCheckpointPhysicalWrite> writes;
        auto plain = n ? crypto::SecureBytes::Allocate(bs) : crypto::CryptoResult{};
        if (n && !plain) { error = "EncryptedCowLockedMemoryRefused:" + std::to_string(plain.os_status); return {}; }
        for (std::size_t i = 0; i < n; ++i) {
            if (!RenderDelta(mutation, request, i, plain.bytes)) return {};
            // The block number is the tweak, as macOS does it.
            const auto cipher = crypto::XtsSectors(owner.key.xts_key.Bytes(), data[i] * (bs / 512),
                plain.bytes.Bytes(), crypto::XtsDirection::Encrypt);
            if (!cipher) { Fail("EncryptedCowDataEncryptionFailed"); return {}; }
            writes.push_back({data[i], {cipher.bytes.Bytes().begin(), cipher.bytes.Bytes().end()}});
        }
        plain.bytes.Clear();
        auto place = blocks.subspan(n);
        const auto take = [&](std::size_t count) { const auto part = place.first(count); place = place.subspan(count); return part; };
        const auto write_tree = [&](const Tree& tree, rw::AppleBtreeKeyOrder key_order,
            std::span<const std::uint64_t> places, bool file_system) {
            std::vector<encrypted_delta::NodeReservation> reserved;
            for (std::size_t i = 0; i < places.size(); ++i) reserved.push_back({file_system ? fs_oid(i) : places[i], places[i]});
            auto shape = tree.shape; shape.xid = nx.next_xid;
            rw::AppleSerializedBtree serialized;
            if (!encrypted_delta::SerializeReservedTree(tree.records.bytes, shape, key_order, reserved, serialized, error)) return false;
            encrypted_delta::ScopedTreeErase clear{serialized};
            for (auto& object : serialized.objects) {
                if (file_system) {
                    Put(object.bytes, 24, ReadU32LE(object.bytes, 24).value() | 0x10000000u, 4);
                    if (!rw::FinalizeAppleObjectChecksum(object.bytes, error)) return false;
                    auto encrypted = EncryptAppleMetadataBlock(owner.key.xts_key.Bytes(), object.location.physical_block, object.bytes);
                    if (!encrypted) return Fail("EncryptedCowMetadataEncryptionFailed");
                    writes.push_back({object.location.physical_block, std::move(encrypted.bytes)});
                } else writes.push_back({object.location.physical_block, std::move(object.bytes)});
            }
            return true;
        };
        const auto fs_places = take(fs_count), ref_places = take(ref_count), vomap_places = take(vomap_count);
        const auto vomap_block = take(1)[0], apsb_block = take(1)[0];
        const auto comap_places = take(comap_count);
        const auto comap_block = take(1)[0];
        if (!write_tree(fs, order, fs_places, true) ||
            !write_tree(refs, rw::AppleBtreeKeyOrder::PhysicalExtent, ref_places, false) ||
            !map_nodes(fs_places) || !write_tree(vomap, rw::AppleBtreeKeyOrder::ObjectMap, vomap_places, false)) return {};
        const auto patch_map = [&](const AppleOmapView& map, std::uint64_t block, std::uint64_t tree) {
            std::vector<std::byte> original;
            if (!Block(source, map.object.physical_block, original) ||
                !rw::PatchAppleObjectMap(original, block, nx.next_xid, tree, bytes, error)) return false;
            writes.push_back({block, std::move(bytes)});
            return true;
        };
        if (!patch_map(volume.object_map, vomap_block, vomap_places[0])) return {};
        const auto total_added = counter(0xE0) + added, total_removed = counter(0xE8) + removed;
        Put(apsb, 0x10, nx.next_xid); Put(apsb, 0x58, in_use);
        Put(apsb, 0x80, vomap_block); Put(apsb, 0x90, ref_places[0]);
        Put(apsb, 0xB0, mutation.next_oid); Put(apsb, 0xB8, mutation.file_count); Put(apsb, 0xC0, mutation.directory_count);
        Put(apsb, 0xE0, total_added); Put(apsb, 0xE8, total_removed);
        if (!rw::FinalizeAppleObjectChecksum(apsb, error)) return {};
        writes.push_back({apsb_block, std::move(apsb)});
        if (!Mapping(comap, volume.superblock.object_id, nx.next_xid, apsb_block, 0) ||
            !write_tree(comap, rw::AppleBtreeKeyOrder::ObjectMap, comap_places, false) ||
            !patch_map(current.container_object_map, comap_block, comap_places[0])) return {};
        auto result = std::make_unique<EncryptedChange>();
        result->inode = mutation.inode;
        rw::AppleCheckpointPublicationRequest publish;
        publish.next_object_id = mutation.next_oid; publish.container_object_map_oid = comap_block;
        publish.allocator_owned_writes = std::move(writes);
        if (!PlanNextCheckpoint(source, current, allocation, std::move(publish), result->publication, error)) return {};
        for (const auto& write : result->publication.before_superblock_writes)
            if (std::binary_search(metadata.begin(), metadata.end(), write.physical_block) || in_data(write.physical_block))
                { Fail("EncryptedCowSourceOwnerOverwrite"); return {}; }

        // Read the result the way it will be read after the next start, before anything is written.
        const PlannedImage candidate(source, result->publication);
        const auto cp = LoadContainerCheckpointView(candidate, 0, candidate.SizeBytes(), error);
        if (!cp || cp->superblock.xid != nx.next_xid) { Fail("EncryptedCowCandidateSelectionFailed"); return {}; }
        State after;
        if (!Load(candidate, *cp, after)) return {};
        if (!rw::SortAppleBtreeRecords(fs.records.bytes, order, error) ||
            !rw::SortAppleBtreeRecords(after.fs.records.bytes, order, error)) return {};
        if (!std::equal(fs.records.bytes.begin(), fs.records.bytes.end(), after.fs.records.bytes.begin(), after.fs.records.bytes.end(),
                [](const auto& a, const auto& b) { return a.key == b.key && a.value == b.value; }))
            { Fail("EncryptedCowCandidateRecordMismatch"); return {}; }
        Impl names;
        names.source = owner.source; names.identity = owner.identity;
        names.revision = owner.revision; names.source_size = owner.source_size;
        names.budget = owner.budget; names.operation_budget = owner.operation_budget;
        names.checkpoint = *cp; names.volume = after.view.volumes.front().superblock;
        names.name_policy = owner.name_policy;
        if (!names.Project(after.fs.records.bytes) || names.nodes.contains(mutation.inode) == (request.kind == EncryptedMutationKind::Unlink))
            { Fail("EncryptedCowCandidateNamespaceInvalid"); return {}; }
        if (!owner.Check()) return {};
        return result;
    }
};
