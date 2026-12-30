#pragma once
#include "ContainerEdit.h"
#include "DriveVolumes.h"
#include "TreeWalk.h"
#include <bit>

// What adding, deleting and shrinking share: the blocks a volume uses, and how things are said.
namespace apfsaccess::rw::drive_volumes
{
using namespace catalog;
using namespace volume_management;
using Bytes = std::vector<std::byte>;
using tree_walk::Le;
constexpr std::uint64_t Block = 4096, PreviewSeconds = 300, None = ~0ull;

inline void Require(bool ok, const char* error) { if (!ok) throw std::runtime_error(error); }
inline void Require(bool ok, const std::string& error) { Require(ok, error.c_str()); }
inline std::string Hex(std::span<const std::byte> bytes)
{
    std::string out; for (const auto b : bytes) for (const auto n : {std::to_integer<int>(b) >> 4, std::to_integer<int>(b) & 15}) out += "0123456789abcdef"[n];
    return out;
}
// One bit a block, in pieces of a chunk, as the space map keeps them.
struct BlockSet
{
    std::vector<Bytes> chunks; std::uint64_t blocks, per, count = 0;
    BlockSet(std::uint64_t block_count, std::uint64_t chunk) : chunks((block_count + chunk - 1) / chunk), blocks(block_count), per(chunk) {}
    template <class F> void Each(std::uint64_t first, std::uint64_t n, F&& f) const // One byte at a time: its place and the bits meant.
    {
        Require(n && first < blocks && n <= blocks - first, "DriveVolumesDamaged: the volume names blocks outside the drive. Run Check drive.");
        for (const auto end = first + n; first < end;) {
            const auto low = first % 8, take = (std::min<std::uint64_t>)(8 - low, end - first);
            f(static_cast<std::size_t>(first / per), static_cast<std::size_t>(first % per / 8), std::byte(((1u << take) - 1) << low)); first += take; }
    }
    void Add(std::uint64_t first, std::uint64_t n)
    {
        Each(first, n, [&](std::size_t c, std::size_t at, std::byte bits) {
            auto& chunk = chunks[c]; if (chunk.empty()) chunk.resize(per / 8);
            Require((chunk[at] & bits) == std::byte{}, "DriveVolumesDamaged: a block of the volume is in use twice. Run Check drive."); chunk[at] |= bits; });
        count += n;
    }
    void Mark(std::uint64_t first, std::uint64_t n)
    { Each(first, n, [&](std::size_t c, std::size_t at, std::byte bits) { auto& chunk = chunks[c]; if (chunk.empty()) chunk.resize(per / 8); chunk[at] |= bits; }); }
    bool Has(std::uint64_t block) const { const auto& c = chunks[block / per]; return !c.empty() && (c[block % per / 8] >> (block % 8) & std::byte{1}) != std::byte{}; }
    // 64 blocks from a multiple of 64 on.
    std::uint64_t Word(std::uint64_t block) const { const auto& c = chunks[block / per]; return c.empty() ? 0 : Le<std::uint64_t>(c.data() + block % per / 8); }
    std::uint64_t Count(std::uint64_t first, std::uint64_t end) const
    { std::uint64_t n = 0; for (auto b = first; b < end;) if (b % 64 == 0 && end - b >= 64) { n += std::popcount(Word(b)); b += 64; } else n += Has(b++); return n; }
    void MustMiss(std::uint64_t first, std::uint64_t n) const
    {
        Each(first, n, [&](std::size_t c, std::size_t at, std::byte bits) {
            Require(chunks[c].empty() || (chunks[c][at] & bits) == std::byte{}, "DriveVolumesDamaged: another volume uses a block of this one. Run Check drive."); });
    }
};
// Every block a volume uses, from its object map (all metadata) and its lists of space used by files.
template <class Use> void UsedBlocks(const RandomAccessSource& source, const AppleVolumeCheckpointView& v, std::uint64_t xid, bool sole, Use&& use)
{
    Bytes super, map; Require(source.Read(v.superblock_object.physical_block * Block, Block, super) && source.Read(v.superblock.omap_oid * Block, Block, map) &&
        VerifyObjectChecksum(map, Block), "DriveVolumesReadFailed: the drive could not be read.");
    use(v.superblock_object.physical_block, 1); use(v.superblock.omap_oid, 1);
    tree_walk::Tree objects{Le<std::uint64_t>(map.data() + 0x30), 11, 16, 16, xid, {}}; tree_walk::Span key, value;
    tree_walk::Walk(source, Block, objects, [&](const tree_walk::Node& node) {
        use(node.block, 1);
        if (!node.level) for (std::uint32_t i = 0; i < node.count; ++i) {
            node.Record(i, key, value); const auto flags = Le<std::uint32_t>(value.data()), size = Le<std::uint32_t>(value.data() + 4);
            Require(size && size % Block == 0 && (!sole || !flags), "DriveVolumesDamaged: the volume's object map is not as expected. Run Check drive.");
            if (!(flags & 1)) use(Le<std::uint64_t>(value.data() + 8), size / Block); } });
    const auto extents = [&](std::uint64_t root) {
        tree_walk::Walk(source, Block, tree_walk::Tree{root, 15, 0, 0, xid, {}}, [&](const tree_walk::Node& node) {
            use(node.block, 1);
            if (!node.level) for (std::uint32_t i = 0; i < node.count; ++i) {
                node.Record(i, key, value); Require(key.size() == 8 && value.size() >= 20 && Le<std::uint64_t>(key.data()) >> 60 == 2,
                    "DriveVolumesDamaged: the volume's list of used space is not as expected. Run Check drive.");
                use(Le<std::uint64_t>(key.data()) & ((1ull << 60) - 1), Le<std::uint64_t>(value.data()) & ((1ull << 60) - 1)); } }); };
    const auto at = [&](std::size_t offset) { return Le<std::uint64_t>(super.data() + offset); };
    Require(!at(0x90) || (Le<std::uint32_t>(super.data() + 0x78) & kObjectStorageTypeMask) == kObjectPhysical, "DriveVolumesUnsupported: the volume keeps its list of used space in a way this program does not know.");
    if (at(0x90)) extents(at(0x90));
    if (at(0x98) && (Le<std::uint32_t>(super.data() + 0x7c) & kObjectStorageTypeMask) == kObjectPhysical)
        tree_walk::Walk(source, Block, tree_walk::Tree{at(0x98), 16, 0, 0, xid, {}}, [&](const tree_walk::Node& node) {
            use(node.block, 1);
            if (!node.level) for (std::uint32_t i = 0; i < node.count; ++i) {
                node.Record(i, key, value); Require(!sole, "DriveVolumesHasSnapshots: this volume has snapshots. Delete them first.");
                if (key.size() >= 8 && Le<std::uint64_t>(key.data()) >> 60 == 1 && value.size() >= 16 && Le<std::uint64_t>(value.data())) extents(Le<std::uint64_t>(value.data())); } });
}
inline bool ReaperIdle(const RandomAccessSource& source, const ContainerCheckpointView& cp) // It deletes things little by little on a Mac.
{
    const auto oid = cp.superblock.reaper_oid; if (!oid) return true;
    const auto mapping = std::find_if(cp.mappings.begin(), cp.mappings.end(), [&](const auto& m) { return m.object_id == oid; }); Bytes b;
    return mapping != cp.mappings.end() && source.Read(mapping->physical_block * Block, Block, b) && !Le<std::uint64_t>(b.data() + 0x30) && !Le<std::uint64_t>(b.data() + 0x38) &&
        !Le<std::uint64_t>(b.data() + 0x50) && !Le<std::uint64_t>(b.data() + 0x58) && !Le<std::uint32_t>(b.data() + 0x68);
}
inline std::string Said(const std::exception& e) // What the shared readers report gets a sentence too.
{
    const std::string what = e.what(); if (what.starts_with("DriveVolumes")) return what;
    return what == "TreeWalkReadFailed" ? "DriveVolumesReadFailed: the drive could not be read." : "DriveVolumesDamaged: the volume's lists cannot be used (" + what + "). Run Check drive.";
}
}
