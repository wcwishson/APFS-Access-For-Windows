#include "DriveErase.h"
#include "ApfsTransactionWriter.h"
#include "FreshVolumeLayout.h"
#include <algorithm>
#include <map>
#include <set>
#include <stdexcept>

namespace apfsaccess::rw
{
namespace
{
using namespace catalog;
using Bytes = std::vector<std::byte>;
constexpr std::uint32_t Block = 4096;
constexpr std::uint64_t BlocksPerChunk = Block * 8ull, ChunksPerCib = (Block - 40) / 32, CibsPerCab = (Block - 40) / 8;
constexpr std::size_t WriteBytes = 1u << 20;
constexpr std::uint64_t Xid = 1, SpacemanOid = 0x4000, ReaperOid = 0x4003, NextOid = 0x5000;
// The queues of freed blocks grow with the drive (up to 512 nodes) and are saved with every
// checkpoint, so the data ring holds several of them.
constexpr std::uint64_t DescriptorBase = 1, DescriptorBlocks = 280, DataBase = DescriptorBase + DescriptorBlocks, DataBlocks = 4096;
constexpr std::uint64_t PoolBitmapBase = DataBase + DataBlocks;
constexpr unsigned PoolBitmapCopies = 16;

void Require(bool ok, const std::string& error) { if (!ok) throw std::runtime_error(error); }
void Put(Bytes& b, std::size_t at, std::uint64_t value, unsigned width = 8)
{ for (unsigned i = 0; i < width; ++i) b.at(at + i) = std::byte(value >> (8 * i)); }
void SetBits(Bytes& b, std::uint64_t first, std::uint64_t count)
{ for (auto n = first; n < first + count; ++n) b.at(n / 8) |= std::byte(1u << (n % 8)); }
void Checksum(Bytes& b) { std::string e; Require(FinalizeAppleObjectChecksum(b, e), e); }
std::uint64_t Up(std::uint64_t value, std::uint64_t unit) { return (value + unit - 1) / unit; }
bool Hex32(const std::string& s)
{
    return s.size() == 32 && s.find_first_not_of("0123456789abcdef") == s.npos && s.find_first_not_of('0') != s.npos;
}
void Uuid(Bytes& b, std::size_t at, const std::string& s)
{
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (unsigned i = 0; i < 16; ++i) b.at(at + i) = std::byte((digit(s[2 * i]) << 4) | digit(s[2 * i + 1]));
}
Bytes Object(std::uint64_t oid, std::uint32_t type, std::uint32_t subtype = 0, std::size_t size = Block, std::uint64_t xid = Xid)
{ Bytes b(size); Put(b, 8, oid); Put(b, 16, xid); Put(b, 24, type, 4); Put(b, 28, subtype, 4); return b; }
Bytes Tree(std::vector<BtreeRecord> records, std::uint64_t oid, std::uint64_t block, std::uint32_t storage,
    std::uint32_t subtype, AppleBtreeKeyOrder order, std::uint64_t xid = Xid)
{
    AppleBtreeOptions o; o.block_size = Block; o.xid = xid; o.root_object_id = oid; o.root_physical_block = block;
    o.storage_type = storage; o.subtype = subtype; o.key_order = order;
    o.tree_flags = (storage == kObjectPhysical ? kAppleBtreePhysical : storage == kObjectEphemeral ? kAppleBtreeEphemeral : 0) |
        fresh_volume::TreeAlignmentFlags(subtype);
    if (order == AppleBtreeKeyOrder::ObjectMap) o.fixed_key_size = o.fixed_value_size = 16;
    if (order == AppleBtreeKeyOrder::SpacemanFreeQueue) {
        o.fixed_key_size = 16; o.fixed_value_size = 8; o.minimum_longest_key = 16; o.minimum_longest_value = 8;
        o.tree_flags |= kAppleBtreeUint64Keys | kAppleBtreeSequentialInsert | kAppleBtreeAllowGhosts;
    }
    std::string e; AppleSerializedBtree tree;
    Require(SortAppleBtreeRecords(records, order, e) && SerializeAppleBtree(records, o, tree, e), e);
    Require(tree.objects.size() == 1, "FreshContainerTreeTooLarge");
    return std::move(tree.objects.front().bytes);
}
BtreeRecord Mapping(std::uint64_t oid, std::uint64_t block, std::uint64_t xid = Xid)
{ BtreeRecord r; std::string e; Require(EncodeAppleOmapRecord({oid, xid, 0, Block, block}, r, e), e); return r; }
Bytes ObjectMap(std::uint64_t block, std::uint64_t tree, bool container, std::uint64_t xid)
{
    auto b = Object(block, kObjectPhysical | 11, 0, Block, xid); Put(b, 0x20, container ? 1 : 0, 4);
    Put(b, 0x28, kObjectPhysical | 2, 4); Put(b, 0x2c, fresh_volume::kOmapSnapshotTreeType, 4); Put(b, 0x30, tree);
    Checksum(b); return b;
}

struct Geometry
{
    std::uint64_t blocks, chunks, cibs, cabs, pool, pool_bitmap, pool_base, objects, end;
    std::uint64_t address_offset = 0xa00, xid_offset, index_offset, link_offset, spaceman_bytes;
    Geometry(std::uint64_t block_count, std::uint64_t object_count) : blocks(block_count)
    {
        chunks = Up(blocks, BlocksPerChunk); cibs = Up(chunks, ChunksPerCib);
        cabs = cibs > CibsPerCab ? Up(cibs, CibsPerCab) : 0;
        pool = fresh_volume::InternalPoolBlocks(chunks, cibs, cabs); pool_bitmap = Up(pool, BlocksPerChunk);
        pool_base = PoolBitmapBase + PoolBitmapCopies * pool_bitmap; objects = pool_base + pool; end = objects + object_count;
        xid_offset = address_offset + (cabs ? cabs : cibs) * 8; index_offset = xid_offset + pool_bitmap * 8;
        link_offset = index_offset + Up(pool_bitmap * 2, 8) * 8;
        spaceman_bytes = Up(link_offset + PoolBitmapCopies * pool_bitmap * 2, Block) * Block;
    }
};
std::map<std::uint64_t, Bytes> Container(const FreshContainer& r)
{
    Require(Hex32(r.uuid_hex) && !r.volumes.empty(), "FreshContainerRequestInvalid");
    const Geometry g(r.block_count, 2 + 6 * r.volumes.size());
    Require(g.end < r.block_count, "FreshContainerTooSmall");
    Require(r.volumes.size() <= fresh_volume::MaximumFileSystems(r.block_count * Block), "FreshContainerTooManyVolumes");
    Require(g.spaceman_bytes / Block + 3 <= DataBlocks / 4 && g.pool_bitmap * PoolBitmapCopies < 0xffff, "FreshContainerTooLarge");
    std::map<std::uint64_t, Bytes> out;
    // Old headers in the rings could pass for a newer checkpoint, so both are cleared.
    for (auto b = DescriptorBase; b < g.pool_base; ++b) out[b] = Bytes(Block);

    std::vector<BtreeRecord> volumes; std::set<std::string> uuids;
    for (std::size_t i = 0; i < r.volumes.size(); ++i) {
        const auto& v = r.volumes[i];
        Require(Hex32(v.uuid_hex) && v.uuid_hex != r.uuid_hex && uuids.insert(v.uuid_hex).second &&
            !v.name_utf8.empty() && v.name_utf8.size() < 256, "FreshVolumeRequestInvalid");
        const auto oid = 1024 + 2 * i, at = g.objects + 2 + 6 * i;
        volumes.push_back(Mapping(oid, at)); fresh_volume::NewVolume made{v, oid, Xid, static_cast<std::uint32_t>(i), 0, r.created_ns, {}};
        for (unsigned n = 0; n < 6; ++n) made.blocks[n] = at + n;
        for (auto& [block, bytes] : fresh_volume::BuildNewVolume(made)) out[block] = std::move(bytes);
    }
    out[g.objects] = ObjectMap(g.objects, g.objects + 1, true, Xid);
    out[g.objects + 1] = Tree(std::move(volumes), g.objects + 1, g.objects + 1, kObjectPhysical, 11, AppleBtreeKeyOrder::ObjectMap);

    // Free space: a bitmap for each chunk that holds something, chunk tables, and the pool they live in.
    const auto cib_at = [&](std::uint64_t i) { return g.pool_base + i; };
    const auto cab_at = [&](std::uint64_t i) { return g.pool_base + g.cibs + i; };
    std::vector<Bytes> cibs(g.cibs); auto pool_used = g.cibs + g.cabs;
    for (std::uint64_t i = 0; i < g.cibs; ++i) {
        cibs[i] = Object(cib_at(i), kObjectPhysical | 7); Put(cibs[i], 0x20, i, 4);
        Put(cibs[i], 0x24, (std::min)(ChunksPerCib, g.chunks - i * ChunksPerCib), 4);
    }
    for (std::uint64_t i = 0; i < g.chunks; ++i) {
        const auto start = i * BlocksPerChunk, count = (std::min)(BlocksPerChunk, g.blocks - start);
        const auto used = g.end > start ? (std::min)(g.end - start, count) : 0;
        std::uint64_t bitmap = 0;
        if (used) { bitmap = g.pool_base + pool_used++; Bytes b(Block); SetBits(b, 0, used); out[bitmap] = std::move(b); }
        auto& cib = cibs[i / ChunksPerCib]; const auto at = 0x28 + (i % ChunksPerCib) * 0x20;
        Put(cib, at, Xid); Put(cib, at + 8, start); Put(cib, at + 0x10, count, 4); Put(cib, at + 0x14, count - used, 4); Put(cib, at + 0x18, bitmap);
    }
    for (std::uint64_t i = 0; i < g.cibs; ++i) { Checksum(cibs[i]); out[cib_at(i)] = std::move(cibs[i]); }
    for (std::uint64_t i = 0; i < g.cabs; ++i) {
        auto cab = Object(cab_at(i), kObjectPhysical | 6); const auto count = (std::min)(CibsPerCab, g.cibs - i * CibsPerCab);
        Put(cab, 0x20, i, 4); Put(cab, 0x24, count, 4);
        for (std::uint64_t n = 0; n < count; ++n) Put(cab, 0x28 + n * 8, cib_at(i * CibsPerCab + n));
        Checksum(cab); out[cab_at(i)] = std::move(cab);
    }
    Bytes pool_bits(g.pool_bitmap * Block); SetBits(pool_bits, 0, pool_used);
    for (std::uint64_t i = 0; i < g.pool_bitmap; ++i)
        out[PoolBitmapBase + i].assign(pool_bits.begin() + i * Block, pool_bits.begin() + (i + 1) * Block);

    auto sm = Object(SpacemanOid, kObjectEphemeral | 5, 0, g.spaceman_bytes);
    Put(sm, 0x20, Block, 4); Put(sm, 0x24, BlocksPerChunk, 4); Put(sm, 0x28, ChunksPerCib, 4); Put(sm, 0x2c, CibsPerCab, 4);
    Put(sm, 0x30, g.blocks); Put(sm, 0x38, g.chunks); Put(sm, 0x40, g.cibs, 4); Put(sm, 0x44, g.cabs, 4);
    Put(sm, 0x48, g.blocks - g.end); Put(sm, 0x50, g.address_offset, 4);
    Put(sm, 0x90, 1, 4); Put(sm, 0x94, PoolBitmapCopies, 4); Put(sm, 0x98, g.pool);
    Put(sm, 0xa0, g.pool_bitmap, 4); Put(sm, 0xa4, PoolBitmapCopies * g.pool_bitmap, 4); Put(sm, 0xa8, PoolBitmapBase); Put(sm, 0xb0, g.pool_base);
    Put(sm, 0xd0, SpacemanOid + 1); Put(sm, 0xe0, fresh_volume::InternalPoolFreeQueueNodeLimit(g.chunks), 2);
    Put(sm, 0xf8, SpacemanOid + 2); Put(sm, 0x108, fresh_volume::MainFreeQueueNodeLimit(g.blocks), 2);
    const auto copies = PoolBitmapCopies * g.pool_bitmap;
    Put(sm, 0x140, g.pool_bitmap, 2); Put(sm, 0x142, copies - 1, 2);
    Put(sm, 0x144, g.xid_offset, 4); Put(sm, 0x148, g.index_offset, 4); Put(sm, 0x14c, g.link_offset, 4);
    Put(sm, 0x150, 1, 4); Put(sm, 0x154, fresh_volume::kSpacemanStructSize, 4);
    for (std::uint64_t i = 0; i < (g.cabs ? g.cabs : g.cibs); ++i) Put(sm, g.address_offset + i * 8, g.cabs ? cab_at(i) : cib_at(i));
    for (std::uint64_t i = 0; i < g.pool_bitmap; ++i) { Put(sm, g.xid_offset + i * 8, Xid); Put(sm, g.index_offset + i * 2, i, 2); }
    for (std::uint64_t i = 0; i < copies; ++i) Put(sm, g.link_offset + i * 2, i < g.pool_bitmap || i == copies - 1 ? 0xffff : i + 1, 2);
    Checksum(sm);

    // The first checkpoint: its map, its four in-memory objects, and the container superblock.
    const auto sm_blocks = g.spaceman_bytes / Block, tail = DataBase + sm_blocks;
    for (std::uint64_t i = 0; i < sm_blocks; ++i) out[DataBase + i].assign(sm.begin() + i * Block, sm.begin() + (i + 1) * Block);
    for (unsigned i = 0; i < 2; ++i)
        out[tail + i] = Tree({}, SpacemanOid + 1 + i, tail + i, kObjectEphemeral, 9, AppleBtreeKeyOrder::SpacemanFreeQueue);
    auto reaper = Object(ReaperOid, kObjectEphemeral | 17); Put(reaper, 0x20, 1); Put(reaper, 0x40, 1, 4);
    Put(reaper, fresh_volume::kReaperStateBufferSizeOffset, Block - fresh_volume::kReaperFixedBytes, 4);
    Checksum(reaper); out[tail + 2] = std::move(reaper);
    auto map = Object(DescriptorBase, kObjectPhysical | 12); Put(map, 0x20, 1, 4); Put(map, 0x24, 4, 4);
    for (unsigned i = 0; i < 4; ++i) {
        const auto at = 0x28 + i * 0x28;
        Put(map, at, kObjectEphemeral | (i == 0 ? 5 : i == 3 ? 17 : 2), 4); Put(map, at + 4, i == 1 || i == 2 ? 9 : 0, 4);
        Put(map, at + 8, i ? Block : g.spaceman_bytes, 4); Put(map, at + 0x18, SpacemanOid + i); Put(map, at + 0x20, i ? tail + i - 1 : DataBase);
    }
    Checksum(map); out[DescriptorBase] = std::move(map);
    auto nx = Object(1, kObjectEphemeral | 1); Put(nx, 0x20, 0x4253584e, 4); Put(nx, 0x24, Block, 4); Put(nx, 0x28, g.blocks);
    Put(nx, 0x40, 2); Uuid(nx, 0x48, r.uuid_hex); Put(nx, 0x58, NextOid); Put(nx, 0x60, Xid + 1);
    Put(nx, 0x68, DescriptorBlocks, 4); Put(nx, 0x6c, DataBlocks, 4); Put(nx, 0x70, DescriptorBase); Put(nx, 0x78, DataBase);
    Put(nx, 0x80, 2, 4); Put(nx, 0x84, sm_blocks + 3, 4); Put(nx, 0x8c, 2, 4); Put(nx, 0x94, sm_blocks + 3, 4);
    Put(nx, 0x98, SpacemanOid); Put(nx, 0xa0, g.objects); Put(nx, 0xa8, ReaperOid);
    Put(nx, 0xb4, fresh_volume::MaximumFileSystems(g.blocks * Block), 4);
    for (std::size_t i = 0; i < r.volumes.size(); ++i) Put(nx, 0xb8 + i * 8, 1024 + 2 * i);
    Put(nx, 0x520, fresh_volume::EphemeralInfo(g.blocks, Block)); Checksum(nx);
    out[DescriptorBase + 1] = nx; out[0] = std::move(nx);
    return out;
}
}
std::map<std::uint64_t, std::vector<std::byte>> fresh_volume::BuildNewVolume(const NewVolume& v)
{
    std::map<std::uint64_t, Bytes> out; const auto& [super, map, map_tree, root, extents, snapshots] = v.blocks; const auto root_oid = v.oid + 1;
    const auto tree = [&](std::vector<BtreeRecord> records, std::uint64_t oid, std::uint64_t block, std::uint32_t storage, std::uint32_t subtype, AppleBtreeKeyOrder order)
    { out[block] = Tree(std::move(records), oid, block, storage, subtype, order, v.xid); };
    out[map] = ObjectMap(map, map_tree, false, v.xid); tree({Mapping(root_oid, root, v.xid)}, map_tree, map_tree, kObjectPhysical, 11, AppleBtreeKeyOrder::ObjectMap);
    std::vector<BtreeRecord> records; std::string e; Require(AppendSpecialDirectories(records, v.volume.case_sensitive, v.created_ns, e), e);
    tree(std::move(records), root_oid, root, 0, 14, AppleBtreeKeyOrder::FileSystemHashedDirectory);
    tree({}, extents, extents, kObjectPhysical, 15, AppleBtreeKeyOrder::PhysicalExtent);
    tree({}, snapshots, snapshots, kObjectPhysical, 16, AppleBtreeKeyOrder::FileSystemCaseSensitive);
    auto s = Object(v.oid, 13, 0, Block, v.xid); Put(s, 0x20, 0x42535041, 4); Put(s, 0x24, v.slot, 4);
    Put(s, 0x38, NameFeatures(v.volume.case_sensitive)); Put(s, 0x50, v.quota_blocks); Put(s, 0x58, kFreshVolumeAllocatedBlocks);
    Put(s, 0x74, 2, 4); Put(s, 0x78, kObjectPhysical | 2, 4); Put(s, 0x7c, kObjectPhysical | 2, 4);
    Put(s, 0x80, map); Put(s, 0x88, root_oid); Put(s, 0x90, extents); Put(s, 0x98, snapshots);
    Put(s, 0xb0, 16); // first file id a new file may take
    Put(s, 0xe0, 6); Uuid(s, 0xf0, v.volume.uuid_hex); Put(s, 0x108, kFsFlagUnencrypted); StampCreation(s, v.created_ns, v.xid);
    const auto& name = v.volume.name_utf8; Require(Hex32(v.volume.uuid_hex) && !name.empty() && name.size() < 256, "FreshVolumeRequestInvalid");
    for (std::size_t c = 0; c < name.size(); ++c) s.at(0x2c0 + c) = std::byte(static_cast<unsigned char>(name[c]));
    Checksum(s); const auto parsed = ParseApsb(s);
    Require(parsed && parsed->name_valid && parsed->name_utf8 == name, "FreshVolumeNameInvalid");
    out[super] = std::move(s); return out;
}
bool BuildFreshContainer(const FreshContainer& request, std::vector<DriveWrite>& writes, std::string& error)
{
    writes.clear(); error.clear();
    try {
        auto blocks = Container(request); auto zero = blocks.extract(0);
        // Neighbours go out together: a few dozen writes instead of thousands.
        for (auto& [block, bytes] : blocks) {
            const auto offset = block * Block;
            if (!writes.empty() && writes.back().offset + writes.back().bytes.size() == offset && writes.back().bytes.size() < WriteBytes)
                writes.back().bytes.insert(writes.back().bytes.end(), bytes.begin(), bytes.end());
            else writes.push_back({offset, std::move(bytes)});
        }
        writes.push_back({0, std::move(zero.mapped())}); return true;
    } catch (const std::exception& e) { writes.clear(); error = e.what(); return false; }
}
}
