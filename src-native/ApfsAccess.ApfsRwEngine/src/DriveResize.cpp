#include "DriveVolumesInternal.h"
#include "ApfsNameCodec.h"
#include "AppleTreeDelta.h"
#include "FreshVolumeLayout.h"
#include "SpaceMap.h"
#include "Digest.h"
#include <charconv>
#include <map>
#include <set>
#include <unordered_set>

// Changing the size of a container. First everything that is in the way moves, in ordinary
// checkpoints of limited size: file data is copied, flushed and compared before a checkpoint
// points at it, metadata is written anew. Then one checkpoint switches to a space map of the
// new size. A stop at any point leaves a container that is whole, at its old or its new size.
namespace apfsaccess::rw
{
namespace
{
using namespace drive_volumes;
using volume_image::Put;
using U64 = std::uint64_t;
using Pairs = std::vector<AppleSpacemanReleaseRequest>; // First block and count.
constexpr U64 Address = (1ull << 60) - 1, JobBlocks = 16384, RoundBlocks = 262144, RoundRecords = 16384, MostRecords = 30'000'000;
constexpr U64 MostBlocks = 1ull << 40;
constexpr std::size_t ZonesBegin = 0x158, ZonesEnd = 0x9d8;

U64 At(const Bytes& b, std::size_t at) { return ReadU64LE(b, at).value(); }
bool Inside(const Pairs& ranges, U64 block) { return std::any_of(ranges.begin(), ranges.end(), [&](const auto& r) { return block - r.physical_block < r.block_count; }); }
Bytes ReadBlock(const RandomAccessSource& source, U64 block)
{ Bytes b; Require(source.Read(block * Block, Block, b) && b.size() == Block, "DriveVolumesReadFailed: the drive could not be read."); return b; }

// Whether this program can give the volume's blocks new places.
bool Movable(const RandomAccessSource& source, const AppleCheckpointView& cp, const AppleVolumeCheckpointView& v)
{
    const auto super = ReadBlock(source, v.superblock_object.physical_block); std::string e; const auto& s = v.superblock;
    return (s.fs_flags & kFsFlagUnencrypted) && CheckAppleVolumeWriteFeatures(cp.container.superblock, s, e) && !At(super, 0xd8) && !v.object_map.snapshot_tree_oid &&
        !At(super, 0xa0) && !At(super, 0xa8) && !At(super, 0x3c8) && !At(super, 0x3d0) && !At(super, 0x400) && !s.fext_tree_oid && s.role_raw != 0x0180 && v.extentref_tree && v.snapshot_metadata_tree;
}
struct Census
{
    BlockSet known, fixed, pending; // Blocks with an owner; those of them that cannot move; those that become free by themselves.
    std::set<U64> movable; // Volumes.
    U64 used = 0, fixed_end = 0; // Blocks in use without the space map; the end of the last fixed one.
    Census(U64 blocks, U64 per) : known(blocks, per), fixed(blocks, per), pending(blocks, per) {}
};
Census TakeCensus(const RandomAccessSource& source, const AppleCheckpointView& cp, const DriveVolumesProgress& progress)
{
    const auto& nx = cp.container.superblock; const auto& sm = cp.spaceman; const auto& pool = sm.internal_pool; Census c(nx.block_count, sm.blocks_per_chunk); U64 seen = 0;
    for (const auto& entry : sm.free_queues[1].entries) c.pending.Add(entry.physical_block, entry.block_count);
    const auto add = [&](bool movable, U64 first, U64 n) { c.pending.MustMiss(first, n); if (movable) c.known.Add(first, n); else { c.known.Mark(first, n); c.fixed.Mark(first, n); } };
    for (const auto& v : cp.volumes) {
        const bool movable = Movable(source, cp, v); if (movable) c.movable.insert(v.superblock.object_id);
        UsedBlocks(source, v, nx.xid, movable, [&](U64 first, U64 n) { add(movable, first, n); if (++seen % 65536 == 0 && progress) Require(progress(0, 0), "DriveVolumesCancelled: nothing was changed."); });
    }
    add(false, 0, 1); add(false, nx.xp_desc_base_block, nx.xp_desc_block_count); add(false, nx.xp_data_base_block, nx.xp_data_block_count);
    const bool map_moves = !c.movable.empty(); add(map_moves, nx.omap_oid, 1); // Every checkpoint of a volume writes the container's own map anew.
    tree_walk::Walk(source, Block, tree_walk::Tree{cp.container_object_map.tree.physical_block, 11, 16, 16, nx.xid, {}}, [&](const tree_walk::Node& node) { add(map_moves, node.block, 1); });
    BlockSet space(nx.block_count, sm.blocks_per_chunk); space.Add(pool.base_block, pool.block_count); space.Add(pool.bitmap_base_block, pool.bitmap_block_count);
    for (const auto& chunk : sm.chunks) for (U64 b = chunk.start_block; b < chunk.start_block + chunk.block_count; b += 64) {
        const auto at = static_cast<std::size_t>((b - chunk.start_block) / 8); auto bits = chunk.allocation_bitmap.empty() ? 0 : Le<U64>(chunk.allocation_bitmap.data() + at);
        const auto left = chunk.start_block + chunk.block_count - b; if (left < 64) bits &= (1ull << left) - 1;
        const auto known = c.known.Word(b), pending = c.pending.Word(b), own = space.Word(b);
        Require(!((known | pending | own) & ~bits) && !(known & own), "DriveVolumesDamaged: something on the drive lies in a place that is marked as free. Run Check drive.");
        c.used += std::popcount(bits & ~pending & ~own);
        // In use, and it is not clear by what: it stays where it is.
        for (auto rest = bits & ~known & ~pending & ~own; rest; rest &= rest - 1) c.fixed.Mark(b + std::countr_zero(rest), 1);
        if (const auto stays = c.fixed.Word(b)) c.fixed_end = b + 64 - std::countl_zero(stays);
    }
    return c;
}
volume_image::SpaceGeometry Geometry(const AppleSpacemanView& sm) { return {sm.blocks_per_chunk, sm.chunks_per_cib, sm.cibs_per_cab}; }
std::size_t FirstTable(const AppleSpacemanView& sm)
{
    const auto& pool = sm.internal_pool; const auto first = std::size_t((std::min)({U64(sm.devices[0].address_offset), U64(pool.bitmap_xid_offset), U64(pool.bitmap_index_offset), U64(pool.bitmap_free_next_offset)}));
    Require(first % 8 == 0 && first >= ((sm.flags & 1) ? ZonesEnd : 0x150) && first <= sm.bytes.size(), "DriveVolumesUnsupported: this container's space map is not of a known form."); return first;
}
U64 SpaceMapBlocks(const AppleSpacemanView& sm, U64 blocks) { const auto l = volume_image::LayoutSpace(blocks, Geometry(sm), FirstTable(sm)); return l.pool_blocks + l.ring_blocks; }
// The least size: what is in use, both space maps, what volumes were promised, and room to work.
std::uint32_t UsedSlots(const AppleCheckpointView& cp) // Of the list of volumes, up to the last one in use.
{
    std::uint32_t n = 0; for (std::uint32_t i = 0; i < 100; ++i) if (At(cp.container.superblock_bytes, 0xb8 + 8 * i)) n = i + 1; return n;
}
U64 Smallest(const AppleCheckpointView& cp, const Census& c)
{
    const auto& nx = cp.container.superblock; const auto& sm = cp.spaceman; const auto& bytes = sm.bytes;
    if ((sm.flags & 1) && std::any_of(bytes.begin() + ZonesBegin, bytes.begin() + ZonesEnd, [](auto b) { return b != std::byte{}; })) return nx.block_count;
    U64 promised = 0; const U64 slots = (std::max)(UsedSlots(cp), 1u) - 1;
    for (const auto& v : cp.volumes) { const auto& s = v.superblock.space; if (s.reserve_block_count > s.allocated_block_count) promised += s.reserve_block_count - s.allocated_block_count; }
    const auto base = c.used + promised + sm.internal_pool.block_count + sm.internal_pool.bitmap_block_count + std::clamp<U64>(c.used / 64, 8192, 1048576);
    auto size = (std::max)({base, c.fixed_end, nx.block_count > slots * 131072 ? slots * 131072 + 1 : 0}); // An image may hold more volumes than usual already. for (int i = 0; i < 4; ++i) size = (std::max)(size, base + SpaceMapBlocks(sm, size));
    return (std::min)((size + 255) / 256 * 256, nx.block_count);
}
// A place for the new space map: free, or else where the least has to move away.
U64 Place(const AppleCheckpointView& cp, const Census& c, U64 blocks, U64 need)
{
    const auto old = cp.container.superblock.block_count; const auto& pool = cp.spaceman.internal_pool;
    const auto word = [&](const BlockSet& set, U64 b) { return b < old ? set.Word(b) : 0; };
    const auto never = [&](U64 b) { // Of 64 blocks: any that must stay.
        const auto in = [&](U64 first, U64 n) { return b < first + n && first < b + 64; };
        return b + 64 > blocks || word(c.fixed, b) || in(pool.base_block, pool.block_count) || in(pool.bitmap_base_block, pool.bitmap_block_count); };
    const auto words = (need + 63) / 64; U64 bad = 0, cost = 0, best = None, best_cost = None;
    for (U64 at = 0; at < blocks / 64; ++at) {
        bad += never(at * 64); cost += std::popcount(word(c.known, at * 64)); if (at >= words) { bad -= never((at - words) * 64); cost -= std::popcount(word(c.known, (at - words) * 64)); }
        if (at + 1 >= words && !bad && cost < best_cost) { best = (at + 1 - words) * 64; best_cost = cost; if (!cost) break; }
    }
    Require(best != None, "DriveVolumesNoRoom: there is no room for the space map of the new size."); return best;
}

struct Mover
{
    const RandomAccessSource& source; AppleCheckpointWriteTarget& target; AppleCheckpointView cp; Pairs leave, avoid; const DriveVolumesProgress& progress; U64 moved = 0, total = 0;

    const AppleVolumeCheckpointView& Volume(U64 oid) const { return *std::find_if(cp.volumes.begin(), cp.volumes.end(), [&](const auto& v) { return v.superblock.object_id == oid; }); }
    void Moved(U64 n) { moved += n; if (progress) Require(progress((std::min)(moved, total), total), "DriveVolumesCancelled: stopped. Nothing is lost; the drive has its old size."); }
    // Plans, copies what the plan refers to, and publishes. False: no room for this much at once.
    template <class Copy> bool Commit(ContainerEdit& edit, Copy&& copy)
    {
        edit.avoided = avoid; AppleVolumeTransactionPlan plan; AppleCheckpointView after; std::string e;
        if (!PlanContainerEdit(source, cp, edit, plan, after, e)) {
            if (e == "AppleSpacemanMainPoolExhausted" || e == "AppleSpacemanInternalPoolExhausted") return false;
            Require(false, e.starts_with("DriveVolumes") ? e : "DriveVolumesPlanFailed: " + e); }
        copy(); const bool done = ExecuteAppleCheckpointPublication(target, plan.commit.publication, e); Require(done, "DriveVolumesWriteFailed: the drive did not take all writes (" + e + ").");
        cp = std::move(after); return true;
    }
    using Objects = std::unordered_map<U64, AppleTreeMapping>;
    Objects LoadObjects(const AppleVolumeCheckpointView& v) const
    {
        Objects out; tree_walk::Span key, value;
        tree_walk::Walk(source, Block, tree_walk::Tree{v.object_map.tree.physical_block, 11, 16, 16, cp.container.superblock.xid, {}}, [&](const tree_walk::Node& node) {
            if (!node.level) for (std::uint32_t i = 0; i < node.count; ++i) { node.Record(i, key, value); Require(!Le<std::uint32_t>(value.data()) && Le<std::uint32_t>(value.data() + 4) == Block &&
                out.emplace(Le<U64>(key.data()), AppleTreeMapping{Le<U64>(value.data() + 8), Le<U64>(key.data() + 8)}).second, "DriveVolumesUnsupported: a volume's object map is not of a known form."); } });
        return out;
    }

    struct Job { U64 owner, block, count; };            // A piece of file data that has to move.
    struct Use { U64 block, object, logical; std::uint32_t count; }; // A file's record that points into such data.
    struct Piece { U64 from, count, to; };
    // Every use of the leaving ranges, sorted by block; `ends` is the furthest end up to each.
    struct Uses { std::vector<Use> list; std::vector<U64> ends; };
    std::vector<Job> FindJobs(const AppleVolumeCheckpointView& v) const
    {
        std::vector<Job> jobs; tree_walk::Span key, value;
        tree_walk::Walk(source, Block, tree_walk::Tree{v.extentref_tree->physical_block, 15, 0, 0, cp.container.superblock.xid, {}}, [&](const tree_walk::Node& node) {
            if (!node.level) for (std::uint32_t i = 0; i < node.count; ++i) {
                node.Record(i, key, value); const auto first = Le<U64>(key.data()) & Address, end = first + (Le<U64>(value.data()) & Address);
                for (const auto& r : leave) for (auto b = (std::max)(first, r.physical_block); b < (std::min)(end, r.physical_block + r.block_count);) {
                    const auto n = (std::min)({JobBlocks, end - b, r.physical_block + r.block_count - b}); jobs.push_back({Le<U64>(value.data() + 8), b, n}); b += n; } } });
        // One owner's data together: its records lie together too.
        std::sort(jobs.begin(), jobs.end(), [](const auto& a, const auto& b) { return std::tie(a.owner, a.block) < std::tie(b.owner, b.block); }); return jobs;
    }
    Uses FindUses(const AppleVolumeCheckpointView& v, const Objects& objects) const
    {
        Uses out; tree_walk::Span key, value; const auto resolve = [&](U64 oid) {
            const auto at = objects.find(oid); Require(at != objects.end(), "DriveVolumesDamaged: a part of the folder tree is missing. Run Check drive."); return at->second.physical_block; };
        tree_walk::Walk(source, Block, tree_walk::Tree{v.root_tree.physical_block, 14, 0, 0, cp.container.superblock.xid, resolve}, [&](const tree_walk::Node& node) {
            if (!node.level) for (std::uint32_t i = 0; i < node.count; ++i) {
                node.Record(i, key, value); if (key.size() < 8 || Le<U64>(key.data()) >> 60 != 8) continue;
                Require(key.size() == 16 && value.size() == 24, "DriveVolumesDamaged: a file's record is not as expected. Run Check drive.");
                const auto count = ((Le<U64>(value.data()) & ((1ull << 56) - 1)) + Block - 1) / Block, first = Le<U64>(value.data() + 8); if (!first || !count) continue;
                if (std::none_of(leave.begin(), leave.end(), [&](const auto& r) { return first < r.physical_block + r.block_count && r.physical_block < first + count; })) continue;
                Require(count <= UINT32_MAX && out.list.size() < MostRecords, "DriveVolumesUnsupported: the files there are in too many pieces.");
                out.list.push_back({first, Le<U64>(key.data()) & Address, Le<U64>(key.data() + 8), std::uint32_t(count)}); } });
        std::sort(out.list.begin(), out.list.end(), [](const auto& a, const auto& b) { return a.block < b.block; });
        U64 end = 0; out.ends.reserve(out.list.size()); for (const auto& u : out.list) out.ends.push_back(end = (std::max)(end, u.block + u.count)); return out;
    }
    template <class F> static void UsesOf(const Uses& uses, U64 first, U64 count, F&& f)
    {
        auto i = std::size_t(std::lower_bound(uses.list.begin(), uses.list.end(), first + count, [](const auto& u, U64 b) { return u.block < b; }) - uses.list.begin());
        while (i-- && uses.ends[i] > first) if (uses.list[i].block + uses.list[i].count > first) f(uses.list[i]);
    }
    // Calls emit(offset, count, new block) for the parts of a run, joined where they stay together.
    template <class F> static void Parts(U64 first, U64 count, const std::vector<Piece>& pieces, F&& emit)
    {
        U64 from = 0, n = 0, to = 0; const auto part = [&](U64 at, U64 c, U64 block) { if (!c) return; if (n && to + n == block) n += c; else { if (n) emit(from, n, to); from = at; n = c; to = block; } };
        auto b = first; const auto end = first + count;
        for (auto p = std::partition_point(pieces.begin(), pieces.end(), [&](const auto& x) { return x.from + x.count <= first; }); p != pieces.end() && p->from < end; ++p) {
            if (p->from > b) { part(b - first, p->from - b, b); b = p->from; }
            const auto stop = (std::min)(end, p->from + p->count); part(b - first, stop - b, p->to + (b - p->from)); b = stop; }
        part(b - first, end - b, b); if (n) emit(from, n, to);
    }
    // The longest free runs outside the avoided ranges.
    std::multimap<U64, U64> FreeRuns(U64& total_free) const
    {
        std::vector<std::pair<U64, U64>> runs; U64 start = 0, end = 0; total_free = 0; const auto close = [&] { if (end > start) { runs.emplace_back(end - start, start); total_free += end - start; } };
        const auto free = [&](U64 first, U64 n) { if (first != end) { close(); start = first; } end = first + n; };
        for (const auto& chunk : cp.spaceman.chunks) {
            if (!chunk.free_count) continue; const auto stop = chunk.start_block + chunk.block_count;
            for (auto b = chunk.start_block; b < stop;) {
                if (const auto r = std::find_if(avoid.begin(), avoid.end(), [&](const auto& x) { return b - x.physical_block < x.block_count; }); r != avoid.end()) { b = r->physical_block + r->block_count; continue; }
                auto until = stop; for (const auto& r : avoid) if (r.physical_block > b) until = (std::min)(until, r.physical_block);
                if (chunk.allocation_bitmap.empty()) { free(b, until - b); b = until; continue; }
                const auto bit = b - chunk.start_block; const auto word = Le<U64>(chunk.allocation_bitmap.data() + bit / 64 * 8) >> (bit % 64);
                const auto n = (std::min)({U64(word & 1 ? std::countr_one(word) : word ? std::countr_zero(word) : 64), 64 - bit % 64, until - b}); if (!(word & 1)) free(b, n); b += n; } }
        close(); constexpr std::size_t Most = 8192;
        if (runs.size() > Most) { std::nth_element(runs.begin(), runs.begin() + Most, runs.end(), std::greater<>()); runs.resize(Most); }
        return {runs.begin(), runs.end()};
    }
    void CopyData(const std::vector<Piece>& pieces)
    {
        struct Copied { U64 to, count; digest::Digest hash; }; std::vector<Copied> copied; Bytes data; constexpr U64 Step = 1024;
        std::vector<AppleCheckpointPlannedWrite> writes;
        for (const auto& p : pieces) for (U64 at = 0; at < p.count; at += Step) {
            const auto n = (std::min)(Step, p.count - at);
            Require(source.Read((p.from + at) * Block, std::size_t(n * Block), data) && data.size() == n * Block, "DriveVolumesReadFailed: a file on the drive could not be read. Its place was not changed.");
            writes.resize(std::size_t(n)); for (U64 i = 0; i < n; ++i) {
                auto& w = writes[std::size_t(i)]; w.physical_block = p.to + at + i; w.bytes.assign(data.begin() + std::ptrdiff_t(i * Block), data.begin() + std::ptrdiff_t((i + 1) * Block)); }
            Require(target.WriteBlocks(writes), "DriveVolumesWriteFailed: the drive did not take all writes."); copied.push_back({p.to + at, n, digest::Sha256(data)}); }
        Require(target.Flush(), "DriveVolumesWriteFailed: the drive did not take all writes."); Bytes part;
        for (const auto& c : copied) {
            data.clear(); while (data.size() < c.count * Block) {
                Require(target.ReadBlockRangeForVerification(c.to + data.size() / Block, Block, std::size_t(c.count - data.size() / Block), part) && !part.empty(),
                    "DriveVolumesReadFailed: the drive could not be read."); data.insert(data.end(), part.begin(), part.end()); }
            Require(digest::Sha256(data) == c.hash, "DriveVolumesWriteFailed: the drive returned other data than was written."); }
    }

    // One checkpoint that gives some file data new places. Returns how many jobs it did; 0: no room.
    std::size_t MoveData(U64 volume_oid, std::span<const Job> jobs, const Uses& uses, U64 most_blocks, U64 most_records)
    {
        const auto& v = Volume(volume_oid); const auto& nx = cp.container.superblock; const auto xid = nx.next_xid; const auto objects = LoadObjects(v);
        U64 free = 0; auto runs = FreeRuns(free); std::vector<Piece> pieces; std::size_t taken = 0; U64 blocks = 0; struct Range { U64 object, first, end; }; std::vector<Range> ranges;
        for (; taken < jobs.size() && blocks < most_blocks && ranges.size() < most_records; ++taken) {
            const auto& job = jobs[taken]; auto left = job.count; if (blocks + left + 3 * ranges.size() + 256 > free || pieces.size() > most_records) break;
            const auto first_piece = pieces.size();
            while (left && !runs.empty()) { // The smallest run that holds it all, or else the largest there is.
                auto run = runs.lower_bound(left); if (run == runs.end()) --run; const auto [size, start] = *run; runs.erase(run);
                const auto n = (std::min)(size, left); pieces.push_back({job.block + job.count - left, n, start}); left -= n; if (size > n) runs.emplace(size - n, start + n); }
            if (left) { pieces.resize(first_piece); break; }
            blocks += job.count; UsesOf(uses, job.block, job.count, [&](const Use& u) { ranges.push_back({u.object, u.logical, u.logical + U64(u.count) * Block}); });
        }
        if (!taken) return 0;
        std::sort(pieces.begin(), pieces.end(), [](const auto& a, const auto& b) { return a.from < b.from; });
        std::sort(ranges.begin(), ranges.end(), [](const auto& a, const auto& b) { return std::tie(a.object, a.first) < std::tie(b.object, b.first); }); std::size_t kept = 0;
        for (const auto& r : ranges) if (kept && ranges[kept - 1].object == r.object && r.first <= ranges[kept - 1].end) ranges[kept - 1].end = (std::max)(ranges[kept - 1].end, r.end); else ranges[kept++] = r;
        ranges.resize(kept);

        using Key = std::array<U64, 3>; // Object, type, place in the file.
        const auto key_of = [](const Bytes& key) { const auto head = At(key, 0); return Key{head & Address, head >> 60, head >> 60 == 8 ? ReadU64LE(key, 8).value_or(0) : 0}; };
        const auto first_after = [&](const Key& key) { return std::partition_point(ranges.begin(), ranges.end(), [&](const auto& r) { return Key{r.object, 8, r.end} <= key; }); };
        const AppleTreeReader::Selection files_wanted{[&](const auto& record) {
            const auto key = key_of(record.key); const auto r = first_after(key); return key[1] == 8 && r != ranges.end() && Key{r->object, 8, r->first} <= key; },
            [&](const auto& first, const auto* next) { const auto r = first_after(key_of(first)); return r != ranges.end() && (!next || Key{r->object, 8, r->first} < key_of(*next)); }};
        const auto overlaps = [&](U64 first, U64 end) {
            const auto p = std::partition_point(pieces.begin(), pieces.end(), [&](const auto& x) { return x.from + x.count <= first; }); return p != pieces.end() && p->from < end; };
        const AppleTreeReader::Selection extents_wanted{[&](const auto& record) { const auto first = At(record.key, 0) & Address; return overlaps(first, first + (At(record.value, 0) & Address)); },
            [&](const auto& first, const auto* next) { return overlaps(At(first, 0) & Address, next ? At(*next, 0) & Address : None); }};
        const auto order = ApfsNamePolicy::FromIncompatibleFeatures(v.superblock.incompatible_features).UsesHashedDirectoryKeys() ? AppleBtreeKeyOrder::FileSystemHashedDirectory :
            AppleBtreeKeyOrder::FileSystemCaseSensitive;
        const auto resolver = [](const Objects& map) {
            return [&map](U64 oid, std::string& e) -> std::optional<AppleTreeMapping> { const auto at = map.find(oid); if (at == map.end()) { e = "AppleTreeMappingMissing"; return std::nullopt; } return at->second; }; };
        std::string e; const auto must = [&](bool ok) { Require(ok, "DriveVolumesPlanFailed: " + e); };
        AppleTreeReader map(source, v.object_map.tree, Block, nx.xid, AppleBtreeKeyOrder::ObjectMap, {}), files(source, v.root_tree, Block, nx.xid, order, resolver(objects)),
            extents(source, *v.extentref_tree, Block, nx.xid, AppleBtreeKeyOrder::PhysicalExtent, {});
        bool ok = map.Open(e) && files.Open(e) && extents.Open(e); must(ok); std::vector<BtreeRecord> old_files, new_files, old_extents, new_extents;
        ok = files.Read(files_wanted, old_files, e) && extents.Read(extents_wanted, old_extents, e); must(ok);
        for (const auto& r : old_files) {
            const auto length = At(r.value, 0), first = At(r.value, 8), bytes = length & ((1ull << 56) - 1); if (!first) { new_files.push_back(r); continue; }
            Parts(first, (bytes + Block - 1) / Block, pieces, [&](U64 at, U64 n, U64 to) {
                auto part = r; Put(part.key, 8, At(r.key, 8) + at * Block); Put(part.value, 0, (length & ~((1ull << 56) - 1)) | (std::min)(n * Block, bytes - at * Block)); Put(part.value, 8, to);
                new_files.push_back(std::move(part)); }); }
        for (const auto& r : old_extents) {
            const auto head = At(r.key, 0), length = At(r.value, 0);
            Parts(head & Address, length & Address, pieces, [&](U64, U64 n, U64 to) {
                auto part = r; Put(part.key, 0, (head & ~Address) | to); Put(part.value, 0, (length & ~Address) | n); new_extents.push_back(std::move(part)); }); }
        ok = SortAppleBtreeRecords(new_extents, AppleBtreeKeyOrder::PhysicalExtent, e); must(ok);

        const auto remap = [&](const std::vector<AppleTreeUpdate::Remap>& remaps, AppleTreeUpdate& update) {
            std::vector<BtreeRecord> removed, added; std::vector<AppleTreeChange> changes; BtreeRecord r;
            for (const auto& m : remaps) { if (m.old_xid) { must(EncodeAppleOmapRecord({m.oid, m.old_xid, 0, std::uint32_t(Block), 1}, r, e)); removed.push_back(r); } if (m.block) {
                must(EncodeAppleOmapRecord({m.oid, xid, 0, std::uint32_t(Block), m.block}, r, e)); added.push_back(r); } }
            bool fine = DiffAppleTreeRecords(removed, added, AppleBtreeKeyOrder::ObjectMap, changes, e) && update.Plan(map, changes, e); must(fine); };
        std::vector<AppleTreeChange> file_changes, extent_changes; AppleTreeUpdate files_update, extents_update, map_update;
        ok = DiffAppleTreeRecords(old_files, new_files, order, file_changes, e) && DiffAppleTreeRecords(old_extents, new_extents, AppleBtreeKeyOrder::PhysicalExtent, extent_changes, e); must(ok);
        Require(!file_changes.empty() && !extent_changes.empty(), "DriveVolumesDamaged: file contents on the drive belong to no file. Run Check drive.");
        ok = files_update.Plan(files, file_changes, e) && extents_update.Plan(extents, extent_changes, e); must(ok); remap(files_update.Remaps(nx.next_oid), map_update);

        BlockSet freed(nx.block_count, cp.spaceman.blocks_per_chunk); for (const auto& p : pieces) freed.Add(p.from, p.count);
        for (const auto* update : {&files_update, &extents_update, &map_update}) for (const auto b : update->ReleasedBlocks()) freed.Add(b, 1);
        freed.Add(v.object_map.object.physical_block, 1); freed.Add(v.superblock_object.physical_block, 1);
        const auto file_nodes = files_update.NodesToWrite(), extent_nodes = extents_update.NodesToWrite(), map_nodes = map_update.NodesToWrite();
        ContainerEdit edit; edit.volume_oid = volume_oid; edit.blocks = 2 + file_nodes + extent_nodes + map_nodes; edit.new_object_ids = files_update.NewNodes(); edit.freed_chunk_bitmaps = std::move(freed.chunks);
        for (const auto& p : pieces) edit.taken.push_back({p.to, p.count});
        auto super = ReadBlock(source, v.superblock_object.physical_block); const auto map_object = ReadBlock(source, v.object_map.object.physical_block); const auto released = freed.count;
        edit.build = [&](U64, std::span<const U64> where, std::vector<AppleCheckpointPhysicalWrite>& writes) {
            AppleSerializedBtree tree; const auto nodes = [&](const AppleTreeUpdate& update, std::size_t from, std::size_t n) {
                const bool fine = update.Build(xid, where.subspan(from, n), nx.next_oid, tree, e); must(fine);
                for (auto& node : tree.objects) writes.push_back({node.location.physical_block, std::move(node.bytes)}); return tree.root_physical_block; };
            nodes(files_update, 2, file_nodes); const auto extents_root = nodes(extents_update, 2 + file_nodes, extent_nodes);
            remap(files_update.Remaps(nx.next_oid, where.subspan(2, file_nodes)), map_update); Require(map_update.NodesToWrite() == map_nodes, "DriveVolumesPlanFailed: the object map changed its size.");
            const auto map_root = nodes(map_update, 2 + file_nodes + extent_nodes, map_nodes); Bytes bytes; bool fine = PatchAppleObjectMap(map_object, where[1], xid, map_root, bytes, e); must(fine);
            writes.push_back({where[1], std::move(bytes)});
            Superblock(super, xid, blocks + edit.blocks, released, where[1], extents_root, At(super, 0x98), At(super, 0x58) + blocks + edit.blocks - released); writes.push_back({where[0], super}); };
        edit.prove = [&](const RandomAccessSource& staged, const AppleCheckpointView& after) { // Read back as the next mount would.
            const auto now = std::find_if(after.volumes.begin(), after.volumes.end(), [&](const auto& x) { return x.superblock.object_id == volume_oid; });
            AppleTreeReader new_map(staged, now->object_map.tree, Block, xid, AppleBtreeKeyOrder::ObjectMap, {}); must(new_map.Open(e));
            const auto find = [&](U64 oid, std::string& why) -> std::optional<AppleTreeMapping> {
                if (const auto old = objects.find(oid); old != objects.end()) {
                    std::optional<BtreeRecord> r; BtreeRecord key;
                    if (!EncodeAppleOmapRecord({oid, xid, 0, std::uint32_t(Block), 1}, key, why) || !new_map.ReadKey(key.key, r, why)) return std::nullopt;
                    return r ? AppleTreeMapping{At(r->value, 8), xid} : old->second; }
                std::optional<BtreeRecord> r; BtreeRecord key;
                if (!EncodeAppleOmapRecord({oid, xid, 0, std::uint32_t(Block), 1}, key, why) || !new_map.ReadKey(key.key, r, why) || !r) return std::nullopt; return AppleTreeMapping{At(r->value, 8), xid}; };
            AppleTreeReader now_files(staged, now->root_tree, Block, xid, order, find), now_extents(staged, *now->extentref_tree, Block, xid, AppleBtreeKeyOrder::PhysicalExtent, {});
            std::vector<BtreeRecord> a, b, wanted;
            bool fine = now_files.Open(e) && now_extents.Open(e) && now_files.Read(files_wanted, a, e) && now_extents.Read(extents_wanted, b, e); must(fine);
            const auto same = [](const auto& x, const auto& y) { return std::equal(x.begin(), x.end(), y.begin(), y.end(), [](const auto& p, const auto& q) { return p.key == q.key && p.value == q.value; }); };
            // Nothing of the old places is left in the list of used space, and each file points at the new ones.
            Require(same(a, new_files) && b.empty() && now_files.KeyCount() == files.KeyCount() + new_files.size() - old_files.size() &&
                now_extents.KeyCount() == extents.KeyCount() + new_extents.size() - old_extents.size(),
                "DriveVolumesPlanFailed: the moved files do not read back as planned."); };
        if (!Commit(edit, [&] { CopyData(pieces); })) return 0;
        Moved(blocks); return taken;
    }
    static void Superblock(Bytes& super, U64 xid, U64 allocated, U64 freed, U64 map, U64 extents, U64 snapshots, U64 count)
    { Put(super, 0x10, xid); Put(super, 0x58, count); Put(super, 0x80, map); Put(super, 0x90, extents); Put(super, 0x98, snapshots); Put(super, 0xe0, At(super, 0xe0) + allocated);
        Put(super, 0xe8, At(super, 0xe8) + freed); volume_image::Checksum(super); }

    // One checkpoint that writes metadata of a volume in new places, node by node and otherwise unchanged. False: no room.
    bool MoveMetadata(U64 volume_oid, std::size_t most, bool& more, bool& any)
    {
        const auto& v = Volume(volume_oid); const auto& nx = cp.container.superblock; const auto xid = nx.next_xid; more = false;
        const tree_walk::Tree trees[] = {{v.object_map.tree.physical_block, 11, 16, 16, nx.xid, {}}, {v.extentref_tree->physical_block, 15, 0, 0, nx.xid, {}},
            {v.snapshot_metadata_tree->physical_block, 16, 0, 0, nx.xid, {}}};
        std::unordered_map<U64, U64> objects; // Old place, number.
        struct Copy { std::size_t tree; bool root; int level; }; std::map<U64, Copy> nodes; tree_walk::Span key, value;
        std::unordered_set<U64> renamed; // Nodes of the object map whose first key changes, and with it the key above them.
        for (std::size_t t = 0; t < 3; ++t) {
            struct Parent { U64 block; int level; std::uint32_t index; }; std::unordered_map<U64, Parent> parents;
            tree_walk::Walk(source, Block, trees[t], [&](const tree_walk::Node& node) {
                bool write = Inside(leave, node.block); const bool full = nodes.size() + objects.size() >= most; if (write && full) more = true;
                for (std::uint32_t i = 0; i < node.count; ++i) {
                    if (!node.level && t) break; node.Record(i, key, value);
                    if (node.level) { parents.emplace(Le<U64>(value.data()), Parent{node.block, int(node.level), i}); continue; }
                    const auto place = Le<U64>(value.data() + 8); if (!Inside(leave, place)) continue; if (full) { more = true; break; }
                    Require(!Le<std::uint32_t>(value.data()) && Le<std::uint32_t>(value.data() + 4) == Block && objects.emplace(place, Le<U64>(key.data())).second,
                        "DriveVolumesUnsupported: a volume's object map is not of a known form."); write = true;
                    if (!i) for (auto b = node.block;;) { renamed.insert(b); const auto parent = parents.find(b); if (parent == parents.end() || parent->second.index) break; b = parent->second.block; } }
                if (!write || full) return;
                for (auto b = node.block; !nodes.contains(b);) {
                    const auto parent = parents.find(b); nodes.emplace(b, Copy{t, parent == parents.end(), parent == parents.end() ? -1 : parent->second.level - 1});
                    if (parent == parents.end()) break; b = parent->second.block; } });
        }
        any = !nodes.empty() || Inside(leave, v.superblock_object.physical_block) || Inside(leave, v.object_map.object.physical_block) ||
            Inside(leave, cp.container_object_map.object.physical_block) || Inside(leave, cp.container_object_map.tree.physical_block);
        if (!any) return true;
        BlockSet freed(nx.block_count, cp.spaceman.blocks_per_chunk); std::unordered_map<U64, U64> to; std::vector<U64> old; for (const auto& [b, n] : nodes) old.push_back(b);
        for (const auto& [b, oid] : objects) old.push_back(b);
        for (const auto b : old) freed.Add(b, 1); freed.Add(v.object_map.object.physical_block, 1); freed.Add(v.superblock_object.physical_block, 1); const auto count = freed.count; U64 gone = 0;
        for (const auto& r : leave) gone += freed.Count(r.physical_block, r.physical_block + r.block_count);
        auto super = ReadBlock(source, v.superblock_object.physical_block); auto map_object = ReadBlock(source, v.object_map.object.physical_block);
        ContainerEdit edit; edit.volume_oid = volume_oid; edit.blocks = 2 + old.size(); edit.freed_chunk_bitmaps = std::move(freed.chunks);
        edit.build = [&](U64, std::span<const U64> where, std::vector<AppleCheckpointPhysicalWrite>& writes) {
            for (std::size_t i = 0; i < old.size(); ++i) to[old[i]] = where[2 + i]; const auto place = [&](U64 b) { const auto n = to.find(b); return n == to.end() ? b : n->second; };
            for (const auto b : old) {
                auto bytes = ReadBlock(source, b);
                if (const auto n = nodes.find(b); n != nodes.end()) {
                    const auto was = bytes; const auto node = tree_walk::Open(was, Block, trees[n->second.tree], b, b, n->second.root ? -1 : n->second.level);
                    const auto at = [&](const std::byte* p) { return std::size_t(p - was.data()); };
                    for (std::uint32_t i = 0; i < node.count && (node.level || !n->second.tree); ++i) {
                        node.Record(i, key, value); const auto offset = at(value.data()) + (node.level ? 0 : 8), child = std::size_t(At(was, offset)); if (!to.contains(child)) continue;
                        Put(bytes, offset, to.at(child)); if (!node.level || (!n->second.tree && renamed.contains(child))) Put(bytes, at(key.data()) + 8, xid); }
                    Put(bytes, 8, to.at(b)); }
                else Require(VerifyObjectChecksum(bytes, Block) && At(bytes, 8) == objects.at(b), "DriveVolumesDamaged: a part of a volume's folder tree is damaged. Run Check drive.");
                Put(bytes, 0x10, xid); volume_image::Checksum(bytes); writes.push_back({to.at(b), std::move(bytes)}); }
            Put(map_object, 8, where[1]); Put(map_object, 0x10, xid); Put(map_object, 0x30, place(At(map_object, 0x30))); volume_image::Checksum(map_object); writes.push_back({where[1], map_object});
            Superblock(super, xid, edit.blocks, count, where[1], place(At(super, 0x90)), place(At(super, 0x98)), At(super, 0x58)); writes.push_back({where[0], super}); };
        if (!Commit(edit, [] {})) return false;
        Moved(gone); return true;
    }
    void MoveAll(const std::set<U64>& movable)
    {
        const char* full = "DriveVolumesFull: there is not enough free space to work with. Choose a larger size.";
        for (const auto oid : movable) {
            if (const auto jobs = FindJobs(Volume(oid)); !jobs.empty()) {
                const auto uses = FindUses(Volume(oid), LoadObjects(Volume(oid))); U64 blocks = RoundBlocks, records = RoundRecords;
                for (std::size_t done = 0; done < jobs.size();) {
                    const auto n = MoveData(oid, std::span(jobs).subspan(done), uses, blocks, records); done += n;
                    if (!n) { Require(records > 1, full); blocks = (std::max<U64>)(blocks / 4, 1); records /= 4; records = (std::max<U64>)(records, 1); } } }
            std::size_t most = RoundRecords; for (bool more = true, any = true; more;) if (!MoveMetadata(oid, most, more, any)) { Require(most > 16, full); most /= 4; more = true; }
        }
    }
};

// One checkpoint with a new space map for `blocks`, the map placed at `place`; block zero follows as the last write.
struct Switch { AppleCheckpointPublicationPlan publication; Bytes anchor; U64 free = 0; };
class Sized final : public RandomAccessSource // The same drive with more room behind it, which reads as zeros.
{
public:
    Sized(const RandomAccessSource& inner, U64 size) : inner_(inner), size_(size) {}
    U64 SizeBytes() const override { return size_; }
    bool Read(U64 at, std::size_t n, Bytes& out) const override
    {
        out.clear(); if (at > size_ || n > size_ - at) return false; const auto have = std::size_t(at < inner_.SizeBytes() ? (std::min<U64>)(n, inner_.SizeBytes() - at) : 0);
        if (have && (!inner_.Read(at, have, out) || out.size() != have)) return false; out.resize(n); return true;
    }
private:
    const RandomAccessSource& inner_; U64 size_;
};
Switch PlanSwitch(const RandomAccessSource& given, const AppleCheckpointView& cp, U64 blocks, U64 place)
{
    using volume_image::LayoutSpace, volume_image::BuildSpaceMap, volume_image::StampSpaceMap, volume_image::SetBit, volume_image::Checksum;
    const auto& nx = cp.container.superblock; const auto& sm = cp.spaceman; const auto& pool = sm.internal_pool; const auto old = nx.block_count, xid = nx.next_xid;
    const Sized source(given, (std::max)(given.SizeBytes(), (std::max)(old, blocks) * Block)); const auto geometry = Geometry(sm); const auto first_table = FirstTable(sm);
    const auto layout = LayoutSpace(blocks, geometry, first_table);
    Require(sm.devices[0].block_count == old && !sm.devices[1].block_count && !cp.container_object_map.snapshot_tree_oid && !(At(cp.container.superblock_bytes, 0x4e0)) && !At(cp.container.superblock_bytes, 0x4e8),
        "DriveVolumesUnsupported: this container's layout cannot be resized.");
    BlockSet used((std::max)(old, blocks), geometry.blocks_per_chunk);
    for (const auto& chunk : sm.chunks) if (chunk.free_count < chunk.block_count) {
        Bytes bits = chunk.allocation_bitmap; for (U64 bit = chunk.block_count; bit < geometry.blocks_per_chunk; ++bit) SetBit(bits, bit, false);
        used.chunks[std::size_t(chunk.start_block / geometry.blocks_per_chunk)] = std::move(bits); }
    const auto clear = [&](U64 first, U64 n) {
        used.Each(first, n, [&](std::size_t c, std::size_t at, std::byte bits) {
            Require(!used.chunks[c].empty() && (used.chunks[c][at] & bits) == bits, "DriveVolumesDamaged: the space map does not own itself. Run Check drive."); used.chunks[c][at] &= ~bits; }); };
    // No older checkpoint is needed any more, and the old map ends with this one.
    for (const auto& entry : sm.free_queues[1].entries) clear(entry.physical_block, entry.block_count);
    clear(pool.base_block, pool.block_count); clear(pool.bitmap_base_block, pool.bitmap_block_count);
    Require(blocks >= old || !used.Count(blocks, old), "DriveVolumesPlanFailed: something is still behind the new end."); used.Add(place, layout.ring_blocks + layout.pool_blocks);
    std::map<U64, Bytes> bitmaps; const auto chunks = layout.chunks;
    for (U64 i = 0; i < chunks; ++i) if (auto& bits = used.chunks[std::size_t(i)]; std::any_of(bits.begin(), bits.end(), [](auto b) { return b != std::byte{}; })) bitmaps.emplace(i, bits);
    auto map = BuildSpaceMap(layout, geometry, place, place + layout.ring_blocks, xid, std::move(bitmaps));

    AppleSpacemanView next; next.object = sm.object; next.object.xid = xid; next.bytes = sm.bytes; next.free_queues = sm.free_queues; next.internal_pool.active_bitmaps.resize(1);
    next.internal_pool.active_bitmaps.front().bytes.resize(Block);
    // The second device's empty table follows the first.
    next.bytes.resize(first_table); StampSpaceMap(next.bytes, map); Put(next.bytes, 0x10, xid); if (ReadU32LE(next.bytes, 0x80).value_or(0)) Put(next.bytes, 0x80, layout.xids, 4);
    auto next_oid = nx.next_oid; std::vector<AppleSpacemanPlannedWrite> nodes; std::string e;
    for (const std::size_t queue : {0, 1}) {
        auto& q = next.free_queues[queue]; if (!q.tree_oid) continue; q.entries.clear();
        q.tree_node_limit = queue ? fresh_volume::MainFreeQueueNodeLimit(blocks) : fresh_volume::InternalPoolFreeQueueNodeLimit(layout.chunks);
        const bool ok = RebuildAppleSpacemanFreeQueue(next, queue, {}, xid, next_oid, nodes, e); Require(ok, "DriveVolumesPlanFailed: " + e); Put(next.bytes, 0xc8 + queue * 0x28 + 0x18, q.tree_node_limit, 2); }
    next.object.size_bytes = std::uint32_t(next.bytes.size()); Checksum(next.bytes);
    AppleCheckpointPublicationRequest request; request.expected_checkpoint_xid = nx.xid; request.transaction_xid = xid; request.next_object_id = next_oid; Switch out; auto& plan = out.publication;
    const bool ok = PlanCheckpointEphemeralObjects(source, cp, next, nodes, {}, xid, request, e) && PlanAppleCheckpointPublication(source, cp.container, request, plan, e); Require(ok, "DriveVolumesPlanFailed: " + e);
    for (auto& w : map.writes) plan.before_superblock_writes.push_back({AppleCheckpointWriteKind::AllocatorOwned, w.physical_block, 0, std::move(w.bytes)});
    auto& super = plan.superblock_write.bytes; Put(super, 0x28, blocks); Put(super, 0x4f0, At(super, 0x4f0) & ~2ull); Put(super, 0x520, fresh_volume::EphemeralInfo(blocks, std::uint32_t(Block)));
    Put(super, 0xb4, fresh_volume::MaximumFileSystems(blocks * Block, UsedSlots(cp)), 4); Checksum(super);
    plan.published_checkpoint.superblock_bytes = super; out.anchor = super;
    const auto read_back = ParseNxSuperblock(super); Require(read_back.has_value(), "DriveVolumesPlanFailed: the new description of the container does not read back."); plan.published_checkpoint.superblock = *read_back;

    // Only free blocks and free slots of the checkpoint areas are written, the old checkpoint is chosen until block zero, and then the new one.
    const auto in = [](U64 b, U64 first, U64 n) { return b - first < n; }; std::unordered_set<U64> places; Staged staged(source, plan);
    const auto allowed = [&](U64 b) { return places.insert(b).second &&
        (in(b, place, layout.ring_blocks + layout.pool_blocks) || in(b, nx.xp_desc_base_block, nx.xp_desc_block_count) || in(b, nx.xp_data_base_block, nx.xp_data_block_count)); };
    Require(allowed(plan.superblock_write.physical_block) &&
        std::all_of(plan.before_superblock_writes.begin(), plan.before_superblock_writes.end(), [&](const auto& w) { return allowed(w.physical_block); }), "DriveVolumesPlanFailed: a write outside free space.");
    if (blocks != old) { const auto before = LoadContainerCheckpointView(staged, 0, old * Block, e);
        Require(before && before->superblock_bytes == cp.container.superblock_bytes, "DriveVolumesPlanFailed: the old state would be lost: " + e); }
    staged.Add(0, out.anchor); const OffsetRandomAccessSource resized(&staged, 0, blocks * Block); AppleCheckpointView after; const bool loaded = LoadContainer(resized, after, e);
    Require(loaded && after.container.superblock_bytes == super && after.spaceman.devices[0].free_count == map.free_blocks && after.volumes.size() == cp.volumes.size() &&
        after.container.superblock.omap_oid == nx.omap_oid, "DriveVolumesPlanFailed: the new size does not read back: " + e);
    for (std::size_t i = 0; i < cp.volumes.size(); ++i) Require(after.volumes[i].superblock_object.physical_block == cp.volumes[i].superblock_object.physical_block, "DriveVolumesPlanFailed: a volume changed.");
    out.free = map.free_blocks; return out;
}
struct Work { AppleCheckpointView cp; Census census; U64 blocks, place, need; Pairs leave, avoid; };
Work Prepare(const RandomAccessSource& source, const DriveResizeRequest& r, const DriveVolumesProgress& progress, DriveResizeResult& out)
{
    AppleCheckpointView cp; std::string e; const bool loaded = LoadContainer(source, cp, e); Require(loaded, "DriveVolumesUnreadable: the container cannot be read (" + e + "). Run Check drive.");
    const auto& nx = cp.container.superblock; const auto& sm = cp.spaceman;
    Require(nx.uuid_hex == r.container_uuid, "DriveVolumesContainerChanged: this is not the container that was shown.");
    Require(nx.block_size == Block && nx.next_oid < None - (1ull << 40) && nx.next_xid > nx.xid && !sm.devices[1].block_count, "DriveVolumesUnsupported: the container uses something this program does not know.");
    Require(ReaperIdle(source, cp.container), "DriveVolumesBusyOnMac: a Mac has not finished deleting something on this drive. Connect it to the Mac once more.");
    auto census = TakeCensus(source, cp, progress); out.block_size = Block; out.container_blocks = nx.block_count; out.free_before = sm.devices[0].free_count + sm.free_queues[1].block_count;
    out.smallest = Smallest(cp, census);
    const auto blocks = r.target_bytes ? r.target_bytes / Block : nx.block_count; Require(r.target_bytes % Block == 0, "DriveVolumesSizeInvalid: the size must be a multiple of 4096 bytes.");
    out.target_blocks = blocks; Work w{std::move(cp), std::move(census), blocks, 0, 0, {}, {}}; if (blocks == out.container_blocks) return w;
    if (blocks > out.container_blocks) { // The checkpoint area keeps its size, and four copies of the space manager have to fit.
        const bool fits = blocks <= MostBlocks && [&] { const auto n = volume_image::LayoutSpace(blocks, Geometry(w.cp.spaceman), FirstTable(w.cp.spaceman)).bytes;
            return n <= w.cp.spaceman.bytes.size() || n / Block + 3 <= w.cp.container.superblock.xp_data_block_count / 4; }();
        Require(fits, "DriveVolumesTooLarge: this container was not set up to become that large."); }
    if (blocks < out.container_blocks && blocks < out.smallest) {
        const bool zones = out.smallest == out.container_blocks && std::any_of(w.cp.spaceman.bytes.begin() + ZonesBegin, w.cp.spaceman.bytes.begin() + ZonesEnd, [](auto b) { return b != std::byte{}; });
        Require(!zones, "DriveVolumesZones: a Mac has set up this container in a way that this program cannot make smaller yet.");
        Require(false, "DriveVolumesTooSmall: the smallest size is " + std::to_string(out.smallest * Block) + " bytes."); }
    w.need = SpaceMapBlocks(w.cp.spaceman, blocks); w.place = Place(w.cp, w.census, blocks, w.need);
    if (w.census.known.Count(w.place, (std::min)(w.place + w.need, out.container_blocks))) w.leave.push_back({w.place, w.need});
    w.avoid.push_back({w.place, w.need}); if (blocks < out.container_blocks) { w.leave.push_back({blocks, out.container_blocks - blocks}); w.avoid.push_back(w.leave.back()); }
    for (const auto& x : w.leave) out.move_blocks += w.census.known.Count(x.physical_block, (std::min)(x.physical_block + x.block_count, out.container_blocks));
    return w;
}
std::string Confirmation(const DriveResizeRequest& r, std::span<const std::byte> superblock, U64 expires)
{
    Bytes seen; for (const auto& s : {std::string("drive-resize-v1"), r.identity, r.container_uuid}) {
        digest::Number(seen, s.size()); for (const auto c : s) seen.push_back(std::byte(static_cast<unsigned char>(c))); }
    for (const auto n : {r.target_bytes, r.partition_bytes, expires}) digest::Number(seen, n); seen.insert(seen.end(), superblock.begin(), superblock.end());
    return std::to_string(expires) + "-" + Hex(digest::Sha256(seen));
}
}
DriveResizeResult PrepareDriveResize(const RandomAccessSource& source, const DriveResizeRequest& r, U64 now, const DriveVolumesProgress& progress)
{
    DriveResizeResult out;
    try {
        const auto w = Prepare(source, r, progress, out); out.free_after = out.free_before;
        if (w.blocks != out.container_blocks && !out.move_blocks) out.free_after = PlanSwitch(source, w.cp, w.blocks, w.place).free; // Nothing moves: the whole plan is known now.
        else if (w.blocks != out.container_blocks) out.free_after = w.blocks - w.census.used - w.need;
        out.expires_unix = now + PreviewSeconds; out.confirm = Confirmation(r, w.cp.container.superblock_bytes, out.expires_unix);
    } catch (const std::exception& e) { out.error = Said(e); }
    return out;
}
std::string CheckDriveResize(const RandomAccessSource& source, const DriveResizeRequest& r, std::string_view confirm, U64 now)
try
{
    U64 expires = 0; const auto parsed = std::from_chars(confirm.data(), confirm.data() + confirm.size(), expires); std::string e;
    Require(parsed.ec == std::errc{} && expires >= now && expires <= now + PreviewSeconds, "DriveVolumesConfirmationExpired: the preview is too old. Look at the drive again first.");
    const auto container = LoadContainerCheckpointView(source, 0, source.SizeBytes(), e); Require(container.has_value(), "DriveVolumesUnreadable: the container cannot be read (" + e + "). Run Check drive.");
    Require(Confirmation(r, container->superblock_bytes, expires) == confirm, "DriveVolumesConfirmationMismatch: the drive is not what the preview showed. Look at it again first."); return {};
}
catch (const std::exception& e) { return Said(e); }
DriveResizeResult ApplyDriveResize(const RandomAccessSource& source, AppleCheckpointWriteTarget& target, const DriveResizeRequest& r, std::string_view confirm, U64 now, const DriveVolumesProgress& progress)
{
    DriveResizeResult out; bool switched = false;
    try {
        out.error = CheckDriveResize(source, r, confirm, now); if (!out.error.empty()) return out;
        auto w = Prepare(source, r, progress, out); out.free_after = out.free_before; if (w.blocks == out.container_blocks) return out;
        if (out.move_blocks) {
            Mover mover{source, target, std::move(w.cp), w.leave, w.avoid, progress, 0, out.move_blocks}; mover.MoveAll(w.census.movable); out.moved_blocks = mover.moved;
            // What is there now is read again from the drive, not remembered.
            std::string e; const bool loaded = LoadContainer(source, w.cp, e); Require(loaded, "DriveVolumesUnreadable: the container cannot be read (" + e + "). Run Check drive.");
            const auto left = TakeCensus(source, w.cp, {});
            for (const auto& x : w.leave) Require(!left.known.Count(x.physical_block, (std::min)(x.physical_block + x.block_count, out.container_blocks)), "DriveVolumesPlanFailed: not everything could be moved.");
        }
        const auto plan = PlanSwitch(source, w.cp, w.blocks, w.place); std::string e; out.checkpoint = plan.publication.transaction_xid;
        const bool done = ExecuteAppleCheckpointPublication(target, plan.publication, e, [&](std::string_view stage) { switched |= stage == "before-apple-checkpoint-switch"; return true; }) &&
            target.WriteBlock(0, plan.anchor) && target.Flush();
        Require(done, "DriveVolumesWriteFailed: the drive did not take all writes (" + e + ")."); out.free_after = plan.free;
    } catch (const std::exception& e) { out.error = Said(e); out.unknown = switched; }
    return out;
}
}
