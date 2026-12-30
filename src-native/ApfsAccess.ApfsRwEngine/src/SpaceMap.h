#pragma once
#include "VolumeBytes.h"
#include <bit>
#include <cstring>
#include <map>
#include <utility>

// The space map of a whole container built in one piece: bitmap ring, internal
// pool, address blocks, chunk-info blocks and the space manager's own tables,
// for any size. Resizing a container writes one.
namespace apfsaccess::rw::volume_image
{
struct SpaceGeometry
{
    std::uint64_t blocks_per_chunk = Block * 8ull, chunks_per_cib = (Block - 0x28) / 0x20, cibs_per_cab = (Block - 0x28) / 8;
};
// Sizes as newfs_apfs derives them (apfsck checks each one).
struct SpaceLayout
{
    std::uint64_t blocks = 0, chunks = 0, cibs = 0, cabs = 0, pool_blocks = 0, pool_bitmaps = 0, ring_blocks = 0;
    // Offsets of the space manager's tables, and its size in bytes.
    std::size_t addresses = 0, xids = 0, indices = 0, links = 0, bytes = 0;
};
inline SpaceLayout LayoutSpace(std::uint64_t blocks, const SpaceGeometry& g = {}, std::size_t first_table = 0xa00)
{
    const auto up = [](std::uint64_t n, std::uint64_t unit) { return (n + unit - 1) / unit; };
    SpaceLayout l; l.blocks = blocks; l.chunks = up(blocks, g.blocks_per_chunk); l.cibs = up(l.chunks, g.chunks_per_cib);
    // Address blocks are not used unless at least one can be filled.
    l.cabs = up(l.cibs, g.cibs_per_cab); if (l.cabs == 1) l.cabs = 0;
    l.pool_blocks = (l.chunks + l.cibs + l.cabs) * 3; l.pool_bitmaps = up(l.pool_blocks, Block * 8ull); l.ring_blocks = l.pool_bitmaps * 16;
    Require(blocks && l.ring_blocks < 0xffff, "VolumeSpaceMapSizeUnsupported");
    l.addresses = first_table; l.xids = l.addresses + static_cast<std::size_t>(l.cabs ? l.cabs : l.cibs) * 8;
    l.indices = l.xids + static_cast<std::size_t>(l.pool_bitmaps) * 8;
    l.links = (l.indices + static_cast<std::size_t>(l.pool_bitmaps) * 2 + 7) / 8 * 8;
    l.bytes = static_cast<std::size_t>(up(l.links + l.ring_blocks * 2, Block)) * Block; return l;
}
struct SpaceMap
{
    SpaceLayout layout;
    std::uint64_t ring = 0, pool = 0, xid = 0, free_blocks = 0;
    std::vector<std::uint64_t> addresses;
    std::vector<AppleCheckpointPhysicalWrite> writes;
};
inline Bytes PhysicalObject(std::uint64_t block, std::uint64_t xid, std::uint32_t type)
{ Bytes b(Block); Put(b, 8, block); Put(b, 16, xid); Put(b, 24, catalog::kObjectPhysical | type, 4); return b; }
// `bitmaps` holds every chunk with an allocated block; a chunk without one is free.
// The ring and pool must lie in blocks nothing else uses, already marked allocated.
inline SpaceMap BuildSpaceMap(const SpaceLayout& layout, const SpaceGeometry& g, std::uint64_t ring, std::uint64_t pool,
    std::uint64_t xid, std::map<std::uint64_t, Bytes> bitmaps)
{
    SpaceMap map; map.layout = layout; map.ring = ring; map.pool = pool; map.xid = xid;
    const auto first_cib = pool + layout.cabs; auto next = first_cib + layout.cibs;
    std::vector<Bytes> infos; infos.reserve(static_cast<std::size_t>(layout.cibs));
    for (std::uint64_t i = 0; i < layout.cibs; ++i) {
        auto cib = PhysicalObject(first_cib + i, xid, catalog::kObjectTypeSpacemanCib);
        const auto first = i * g.chunks_per_cib, count = (std::min)(g.chunks_per_cib, layout.chunks - first);
        Put(cib, 0x20, i, 4); Put(cib, 0x24, count, 4);
        for (std::uint64_t n = 0; n < count; ++n) {
            const auto start = (first + n) * g.blocks_per_chunk, blocks = (std::min)(g.blocks_per_chunk, layout.blocks - start);
            std::uint64_t used = 0, bitmap_block = 0;
            if (const auto bitmap = bitmaps.find(first + n); bitmap != bitmaps.end()) {
                Require(bitmap->second.size() == Block, "VolumeSpaceMapBitmapInvalid");
                for (std::size_t at = 0; at < Block; at += 8) { std::uint64_t word; std::memcpy(&word, bitmap->second.data() + at, 8); used += std::popcount(word); }
                Require(used && used <= blocks, "VolumeSpaceMapBitmapInvalid");
                bitmap_block = next++; map.writes.push_back({bitmap_block, std::move(bitmap->second)});
            }
            const auto at = static_cast<std::size_t>(0x28 + n * 0x20);
            Put(cib, at, xid); Put(cib, at + 8, start); Put(cib, at + 0x10, blocks, 4); Put(cib, at + 0x14, blocks - used, 4); Put(cib, at + 0x18, bitmap_block);
            map.free_blocks += blocks - used;
        }
        Checksum(cib); infos.push_back(std::move(cib));
    }
    Require(next - pool <= layout.pool_blocks, "VolumeSpaceMapPoolTooSmall");
    std::vector<AppleCheckpointPhysicalWrite> head;
    // Every ring slot starts clean: whatever these blocks held before is not a bitmap.
    for (std::uint64_t i = 0; i < layout.ring_blocks; ++i) head.push_back({ring + i, Bytes(Block)});
    for (std::uint64_t used = next - pool, i = 0; i < used; ++i) SetBit(head[static_cast<std::size_t>(i / (Block * 8))].bytes, i % (Block * 8), true);
    for (std::uint64_t i = 0; i < layout.cabs; ++i) {
        auto cab = PhysicalObject(pool + i, xid, catalog::kObjectTypeSpacemanCab);
        const auto first = i * g.cibs_per_cab, count = (std::min)(g.cibs_per_cab, layout.cibs - first);
        Put(cab, 0x20, i, 4); Put(cab, 0x24, count, 4);
        for (std::uint64_t n = 0; n < count; ++n) Put(cab, static_cast<std::size_t>(0x28 + n * 8), first_cib + first + n);
        Checksum(cab); head.push_back({pool + i, std::move(cab)}); map.addresses.push_back(pool + i);
    }
    for (std::uint64_t i = 0; i < layout.cibs; ++i) {
        head.push_back({first_cib + i, std::move(infos[static_cast<std::size_t>(i)])}); if (!layout.cabs) map.addresses.push_back(first_cib + i);
    }
    map.writes.insert(map.writes.begin(), std::make_move_iterator(head.begin()), std::make_move_iterator(head.end())); return map;
}
// Points a space manager at the map. The caller finalizes the checksum.
inline void StampSpaceMap(Bytes& sm, const SpaceMap& map)
{
    const auto& l = map.layout; sm.resize(l.addresses); sm.resize(l.bytes);
    Put(sm, 0x30, l.blocks); Put(sm, 0x38, l.chunks); Put(sm, 0x40, l.cibs, 4); Put(sm, 0x44, l.cabs, 4); Put(sm, 0x48, map.free_blocks);
    Put(sm, 0x50, l.addresses, 4); Put(sm, 0x98, l.pool_blocks); Put(sm, 0xa0, l.pool_bitmaps, 4); Put(sm, 0xa4, l.ring_blocks, 4);
    Put(sm, 0xa8, map.ring); Put(sm, 0xb0, map.pool); Put(sm, 0x140, l.pool_bitmaps, 2); Put(sm, 0x142, l.ring_blocks - 1, 2);
    Put(sm, 0x144, l.xids, 4); Put(sm, 0x148, l.indices, 4); Put(sm, 0x14c, l.links, 4);
    for (std::size_t i = 0; i < map.addresses.size(); ++i) Put(sm, l.addresses + i * 8, map.addresses[i]);
    for (std::size_t i = 0; i < l.pool_bitmaps; ++i) { Put(sm, l.xids + i * 8, map.xid); Put(sm, l.indices + i * 2, i, 2); }
    // The current bitmaps are the first slots; the others form the free list.
    for (std::size_t i = 0; i < l.ring_blocks; ++i) Put(sm, l.links + i * 2, i < l.pool_bitmaps || i + 1 == l.ring_blocks ? 0xffff : i + 1, 2);
}
}
