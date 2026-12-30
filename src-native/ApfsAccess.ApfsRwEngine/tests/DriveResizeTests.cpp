// Making containers and their partitions larger and smaller, on drives held in memory. No disk is opened here.
// DriveResizeTests [--write DIR] [--only NAME]: also saves some of the resulting drives as image files.
// DriveResizeTests --many COUNT FILE: saves a drive with that many files at its end.
#define main DriveCheckMain
#include "DriveCheckTests.cpp"
#undef main
#include "DriveVolumes.h"
#include "../src/TreeWalk.h"
#include "../src/VolumeGptGeometry.h"
#include "../src/VolumePhysicalGeometryInternal.h"

namespace apfsaccess::rw { struct VolumePhysicalGeometryTestPeer {
    static auto Make(std::unique_ptr<VolumePhysicalGeometrySource::Impl> impl) { return std::shared_ptr<VolumePhysicalGeometrySource>(new VolumePhysicalGeometrySource(std::move(impl))); }
    using Impl = VolumePhysicalGeometrySource::Impl; }; }
namespace {
constexpr U64 Now = 1766400000; constexpr U64 GiB = 262144;
const std::string Container = std::string(31, '0') + '1';
std::filesystem::path save;
// Loses what was not flushed yet when the power goes: each such block is old, new, or half of each.
// Block zero is taken as replaced whole; TornBlockZero is about the other case.
struct Power final : AppleCheckpointWriteTarget
{
    Disk& disk; std::vector<std::pair<U64, Bytes>> waiting; U64 steps = 0, cut = ~0ull; std::mt19937_64 random; std::set<U64> free_before; bool zero_last = false;
    Power(Disk& d, U64 at = ~0ull, U64 seed = 0) : disk(d), cut(at), random(seed) {}
    void Lose() { for (auto& [b, old] : waiting) {
        const auto fate = random() % 3; auto& now = disk.At(b); if (!fate) now = old; else if (fate == 1 && b) std::copy(old.begin() + Block / 2, old.end(), now.begin() + Block / 2); } waiting.clear(); cut = 0; }
    bool Off() { if (steps < cut) return false; Lose(); return true; }
    bool ReadBlock(U64 b, std::uint32_t size, Bytes& out) override { return steps <= cut && disk.Read(b * size, size, out); }
    bool WriteBlock(U64 b, std::span<const std::byte> bytes) override
    {
        Check(bytes.size() == Block && b < disk.blocks && (b || waiting.empty()), "whole blocks inside the drive, block zero alone"); zero_last = !b; waiting.emplace_back(b, disk.At(b));
        disk.At(b).assign(bytes.begin(), bytes.end());
        if (steps >= cut) { Lose(); return false; } ++steps; return true;
    }
    bool Flush() override { if (Off()) return false; ++steps; waiting.clear(); return true; }
};
// Each key in an index node is the first key of the node below it. Reading works without that, but the format demands it.
void Indexes(const Disk& d)
{
    std::string e; const auto cp = catalog::LoadAppleCheckpointView(d, 0, d.SizeBytes(), e); Check(cp.has_value(), "opens: " + e); const auto xid = cp->container.superblock.xid;
    const auto look = [&](const tree_walk::Tree& tree, const std::function<U64(U64)>& place, const char* name) {
        std::map<U64, Bytes> above; tree_walk::Span key, value; tree_walk::Walk(d, std::uint32_t(Block), tree, [&](const tree_walk::Node& n) {
            if (n.count) { n.Record(0, key, value);
                if (const auto up = above.find(n.block);
                    up != above.end()) Check(std::equal(key.begin(), key.end(), up->second.begin(), up->second.end()), std::string(name) + ": an index key is not the first key below it"); }
            if (n.level) for (std::uint32_t i = 0; i < n.count; ++i) { n.Record(i, key, value); above[place(tree_walk::Le<U64>(value.data()))] = Bytes(key.begin(), key.end()); } }); };
    const auto same = [](U64 b) { return b; }; look({cp->container_object_map.tree.physical_block, 11, 16, 16, xid, {}}, same, "container map");
    for (const auto& v : cp->volumes) {
        std::map<U64, std::pair<U64, U64>> objects; tree_walk::Span key, value; const tree_walk::Tree map{v.object_map.tree.physical_block, 11, 16, 16, xid, {}}; look(map, same, "object map");
        tree_walk::Walk(d, std::uint32_t(Block), map, [&](const tree_walk::Node& n) {
            if (!n.level) for (std::uint32_t i = 0; i < n.count; ++i) {
                n.Record(i, key, value); auto& at = objects[tree_walk::Le<U64>(key.data())]; const auto x = tree_walk::Le<U64>(key.data() + 8); if (x >= at.first) at = {x, tree_walk::Le<U64>(value.data() + 8)}; } });
        const auto find = [&](U64 oid) { return objects.at(oid).second; }; look({v.root_tree.physical_block, 14, 0, 0, xid, find}, find, "folder tree");
        look({v.extentref_tree->physical_block, 15, 0, 0, xid, {}}, same, "used space"); look({v.snapshot_metadata_tree->physical_block, 16, 0, 0, xid, {}}, same, "snapshots"); }
}
// Every block of every file, found the way a mount finds it: object, place in the file, content.
using Files = std::map<std::tuple<std::string, U64, U64>, Bytes>;
Files Contents(const Disk& d)
{
    Indexes(d); std::string e; const auto cp = catalog::LoadAppleCheckpointView(d, 0, d.SizeBytes(), e); Check(cp.has_value(), "opens: " + e); Files out; tree_walk::Span key, value;
    const auto xid = cp->container.superblock.xid;
    for (const auto& v : cp->volumes) {
        std::map<U64, std::pair<U64, U64>> objects;
        tree_walk::Walk(d, std::uint32_t(Block), tree_walk::Tree{v.object_map.tree.physical_block, 11, 16, 16, xid, {}}, [&](const tree_walk::Node& n) {
            if (!n.level) for (std::uint32_t i = 0; i < n.count; ++i) {
                n.Record(i, key, value); auto& at = objects[tree_walk::Le<U64>(key.data())]; const auto x = tree_walk::Le<U64>(key.data() + 8); if (x >= at.first) at = {x, tree_walk::Le<U64>(value.data() + 8)}; } });
        tree_walk::Walk(d, std::uint32_t(Block), tree_walk::Tree{v.root_tree.physical_block, 14, 0, 0, xid, [&](U64 oid) { return objects.at(oid).second; }}, [&](const tree_walk::Node& n) {
            if (!n.level) for (std::uint32_t i = 0; i < n.count; ++i) { n.Record(i, key, value); const auto head = tree_walk::Le<U64>(key.data()); if (head >> 60 != 8) continue;
                const auto count = (tree_walk::Le<U64>(value.data()) & ((1ull << 56) - 1)) / Block, first = tree_walk::Le<U64>(value.data() + 8), logical = tree_walk::Le<U64>(key.data() + 8);
                for (U64 j = 0; first && j < count; ++j) {
                    Bytes b; Check(d.Read((first + j) * Block, Block, b), "file data can be read"); b.resize(24);
                    Check(out.emplace(std::tuple{v.superblock.uuid_hex, head << 4 >> 4, logical / Block + j}, b).second, "each place once"); } } }); }
    return out;
}
// Unlike in a new test drive, every block of file data is different.
Disk Filled(World& w)
{
    for (const auto& r : w.extents) for (U64 i = 0, first = Get(r.key, 0) & ((1ull << 60) - 1); i < (Get(r.value, 0) & ((1ull << 60) - 1)); ++i) {
        Bytes b(Block); for (std::size_t at = 0; at < Block; at += 8) Put(b, at, (first + i) * 0x9e3779b97f4a7c15ull ^ at * 0xff51afd7ed558ccdull); w.disk.data[first + i] = std::move(b); }
    return w.disk;
}
DriveResizeRequest To(U64 blocks) { return {Container, "drive-a", blocks * Block, 0}; }
DriveResizeResult Look(const Disk& d, U64 blocks) { return PrepareDriveResize(d, To(blocks), Now); }
DriveResizeResult Do(Disk& d, Power& power, U64 blocks)
{
    const auto p = Look(d, blocks); Check(p.error.empty(), "preview: " + p.error); const auto had = d.blocks; d.blocks = std::max(had, blocks);
    auto r = ApplyDriveResize(d, power, To(blocks), p.confirm, Now); if (r.error.empty()) d.blocks = blocks; else if (blocks > had && Get(d.At(0), 0x28) == had) d.blocks = had; return r;
}
DriveResizeResult Do(Disk& d, U64 blocks)
{ Power power(d); auto r = Do(d, power, blocks); Check(r.error.empty(), r.error);
    Check(power.zero_last && d.At(0) == [&] { std::string e; return catalog::LoadContainerCheckpointView(d, 0, d.SizeBytes(), e)->superblock_bytes; }(), "block zero is written last");
    const auto free = Look(d, blocks).free_before; Check(r.free_after == free, "free space as said: " + std::to_string(r.free_after) + " / " + std::to_string(free)); return r; }
void Refused(const Disk& d, U64 blocks, const std::string& code) { const auto r = Look(d, blocks); Check(r.error.starts_with(code + ": ") && r.confirm.empty(), code + " expected: " + r.error); }
void Keep(const Disk& d, const std::string& name) { if (!save.empty()) d.Save(save / (name + ".img")); }
double Seconds(std::chrono::steady_clock::time_point start) { return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count(); }

void Sizes()
{
    for (const auto& [from, to] : std::vector<std::pair<U64,
        U64>>{{131072, 2 * GiB}, {2 * GiB, 131072 + 256}, {8 * GiB, 119 * GiB}, {119 * GiB, 8 * GiB}, {31'275'000, 488'000'000}, {488'000'000, 31'275'008}, {4 * GiB, 4'394'582'272},
            {4'394'582'272, 4 * GiB}, {8192, 131072}, {GiB, GiB + 1}, {GiB + 1, GiB + 32768}, {488'000'000, 487'999'999}}) {
        auto d = Fresh(from, to > 4 * GiB && from > 4 * GiB ? 3 : 1); const auto start = std::chrono::steady_clock::now(); const auto r = Do(d, to); const auto took = Seconds(start);
        Clean(Run(d), "resized"); std::cout << "  " << double(from) / GiB << " -> " << double(to) / GiB << " GiB: " << took << " s, " << r.move_blocks << " blocks moved\n";
        if (to < 20 * GiB) Keep(d, "size-" + std::to_string(from) + "-" + std::to_string(to)); }
    for (const U64 from : {U64{8192}, U64{32768}, U64{131072}, GiB}) for (const auto to : {GiB, 119 * GiB, U64{488'000'000}, U64{4'394'582'272}}) if (to > from) { // As far as the checkpoint area of a small drive allows.
        auto d = Fresh(from); const auto look = Look(d, to); std::cout << "  " << from << " -> " << to << ": " << (look.error.empty() ? "yes" : look.error) << '\n';
        if (look.error.empty()) { Do(d, to); Clean(Run(d), "much larger"); } else Refused(d, to, "DriveVolumesTooLarge"); }
    Refused(Fresh(GiB), 1ull << 41, "DriveVolumesTooLarge"); Refused(Fresh(GiB), INT64_MAX / Block, "DriveVolumesTooLarge");
    Pass("empty drives, 32 MB to 18 TB, both ways");
}
void Moving()
{
    for (const U64 skip : {U64{0}, U64{300000}, U64{131000}, GiB + 200000}) {
        auto rich = Rich(false, 2 * GiB, skip); auto d = Filled(rich);
        const auto files = Contents(d); const auto least = Look(d, 2 * GiB).smallest; Check(least < GiB, "a small drive's worth: " + std::to_string(least)); const auto r = Do(d, least);
        Check(!skip || r.moved_blocks >= 600, "files moved: " + std::to_string(r.moved_blocks));
        Clean(Run(d, true), "smaller"); Check(Contents(d) == files, "every file is as it was"); Keep(d, "moved-" + std::to_string(skip)); Refused(d, least - 1, "DriveVolumesTooSmall");
        Do(d, 3 * GiB); Clean(Run(d, true), "larger again"); Check(Contents(d) == files, "every file is as it was, larger again"); }
    World many(3 * GiB); many.next = 200000; many.scattered = true; many.Skip(200000); for (U64 i = 0; i < 40000; ++i) many.File(100000 + i, 2, "picture number " + std::to_string(i) + ".jpg", 1 + i % 2);
    many.Settle(); auto d = Filled(many); const auto files = Contents(d); const auto least = Look(d, 3 * GiB).smallest; Do(d, least); Clean(Run(d, true), "40000 files, smaller");
    Check(Contents(d) == files, "40000 files are as they were"); Keep(d, "many"); Do(d, 5 * GiB); Check(Contents(d) == files, "40000 files are as they were, larger again");
    Pass("files in the way: sparse, shared, linked, with attributes, and very many");
}
// Many files in many pieces with holes between them, sizes at random, there and back.
void Scattered()
{
    std::mt19937_64 random(7); U64 moved = 0;
    for (unsigned round = 0; round < 12; ++round) {
        World w(2 * GiB); w.scattered = round % 2; const unsigned n = 400 + unsigned(random() % 1500); w.next = 5000;
        for (unsigned i = 0; i < n && w.end < 440000; ++i) {
            const U64 id = 100 + i * 2; const auto parts = 1 + random() % 4; const int refs = random() % 5 ? 1 : 2; std::vector<std::array<U64, 3>> runs; U64 size = 0;
            for (U64 p = 0; p < parts; ++p) { if (random() % 3 == 0) w.Skip(1 + random() % (random() % 20 ? 40 : 9000)); const auto count = 1 + random() % (random() % 50 ? 12 : 3000);
                runs.push_back({size, w.Take(id, count, refs), count}); size += count; }
            for (int copy = 0; copy < refs; ++copy) {
                w.Inode({id + copy, 2, "f" + std::to_string(id + copy), 0100644, 1, size * Block, size * Block}); w.Refs(id + copy, 1);
                for (const auto& [at, block, count] : runs) w.Run(id + copy, at * Block, block, count); } }
        w.Settle(); auto d = Filled(w); Clean(Run(d, true), "the test drive itself"); const auto files = Contents(d);
        for (unsigned step = 0; step < 6; ++step) {
            const auto look = Look(d, d.blocks); Check(look.error.empty(), look.error);
            const auto to = step % 2 ? d.blocks + 1 + random() % (GiB / 2) : step == 0 ? look.smallest : look.smallest + random() % (d.blocks - look.smallest); if (to == d.blocks) continue;
            const auto r = Do(d, to); moved += r.moved_blocks; Clean(Run(d, true), "round " + std::to_string(round) + " step " + std::to_string(step));
            Check(Contents(d) == files, "every file is as it was"); if (round < 3 && !step) Keep(d, "scattered-" + std::to_string(round)); } }
    std::cout << "  " << moved << " blocks moved\n"; Pass("scattered files, random sizes");
}
void PowerCuts()
{
    World tiny(GiB); tiny.Skip(150000);
    for (U64 i = 0; i < 40; ++i) { tiny.File(100 + i, 2, "file " + std::to_string(i), 1 + i % 5); if (i % 7 == 0) tiny.Skip(3); }
    const auto shared = tiny.Take(200, 4, 2);
    for (const U64 id : {200, 201}) { tiny.Inode({id, 2, "twin " + std::to_string(id), 0100644, 1, 4 * Block, 4 * Block}); tiny.Refs(id, 1); tiny.Run(id, 0, shared, 4); }
    tiny.Settle();
    auto disk = Filled(tiny); const auto files = Contents(disk); const auto least = Look(disk, GiB).smallest; Check(least < 150000, "the files are in the way");
    for (const U64 to : {least, GiB + U64{40000}}) {
        auto whole = disk; Power all(whole); Check(Do(whole, all, to).error.empty(), "works"); unsigned old_size = 0, new_size = 0, half = 0;
        for (U64 cut = 0; cut < all.steps; ++cut) for (U64 seed = 0; seed < 3; ++seed) {
            auto d = disk; Power power(d, cut, cut * 10 + seed); const auto r = Do(d, power, to); Check(r.error.starts_with("DriveVolumesWriteFailed"), "failure is reported: " + r.error + " at " + std::to_string(cut));
            const auto report = Run(d, true); for (const auto& p : report.problems) Check(p.code == "LastSaveIncomplete" || p.code == "ResizeUnfinished",
                "after a power cut at " + std::to_string(cut) + ": " + Words(report)); Check(Contents(d) == files, "every file is as it was after the cut");
            if (!seed && !save.empty()) { auto kept = d; kept.blocks = std::max(disk.blocks, to); Keep(kept, "cut-" + std::to_string(to) + "-" + std::to_string(cut)); } // The partition is the larger one.
            const auto now = Look(d, d.blocks); (now.container_blocks == to ? new_size : now.move_blocks || Get(d.At(0), 0x10) == Get(disk.At(0), 0x10) ? old_size : half)++;
            if (now.container_blocks != to) { Do(d, to); } Clean(Run(d, true), "done after the cut at " + std::to_string(cut)); Check(Contents(d) == files, "every file is as it was at the end"); }
        std::cout << "  " << all.steps << " writes and flushes, three times each: " << old_size + half << " cuts left the old size, " << new_size << " the new one\n"; }
    Pass("power cuts at every write and flush, with torn and lost blocks; the same command finishes");
}
void TornBlockZero() // A drive with 512-byte sectors that writes only a part of block zero: it opens all the same.
{
    for (const bool used_by_mac : {false, true}) for (const auto& [from, to] : std::vector<std::pair<U64, U64>>{{GiB, 2 * GiB}, {2 * GiB, GiB}, {31'275'000, 488'000'000}, {8192, 131072}}) {
        auto d = Fresh(from); const auto old = d.At(0); std::string e; unsigned differ = 0;
        // A Mac counts its writes in the superblock, and leaves block zero as it was when it mounted the drive.
        if (used_by_mac) for (U64 i = 0, first = Get(old, 0x70); i < (Get(old, 0x68) & 0xffffffff); ++i) if (d.At(first + i)[0x20] == std::byte{'N'}) d.Edit(first + i, 0x3d8, 123456);
        Do(d, to); const auto now = d.At(0);
        for (std::size_t at = 0; at < Block; at += 512) differ += !std::equal(old.begin() + at, old.begin() + at + 512, now.begin() + at);
        for (unsigned part = 1; part < 255; ++part) {
            auto torn = d; torn.blocks = std::max(from, to); auto& b = torn.At(0); // The partition is made smaller after this.
            for (unsigned s = 0; s < 8; ++s) if (!(part >> s & 1)) std::copy(old.begin() + s * 512, old.begin() + (s + 1) * 512, b.begin() + s * 512);
            const auto view = catalog::LoadContainerCheckpointView(torn, 0, torn.SizeBytes(), e);
            Check(view && view->superblock.block_count == (part & 1 ? to : from), "a torn block zero: " + e); }
        std::cout << "  " << from << " -> " << to << " blocks" << (used_by_mac ? ", used by a Mac: " : ": ") << differ << " of 8 sectors of block zero change" << '\n';
        Check(from < 32768 || used_by_mac || differ == 1, "one sector changes, so it is the old or the new one"); }
    Pass("torn block zero");
}
void Beside()
{
    auto w = Rich(true, 2 * GiB, 300000); auto d = Filled(w); const auto look = Look(d, 2 * GiB);
    Check(look.error.empty() && look.smallest >= 300000 && look.smallest < 2 * GiB, "a volume with snapshots stays where it is"); Refused(d, 200000, "DriveVolumesTooSmall"); Do(d, look.smallest);
    Clean(Run(d, true), "smaller beside snapshots"); Keep(d, "snapshots"); Do(d, 5 * GiB); Clean(Run(d, true), "larger with snapshots");
    auto full = Fresh(2 * GiB, 4); Refused(full, 3 * 131072, "DriveVolumesTooSmall"); Do(full, 3 * 131072 + 256); Clean(Run(full), "four volumes need more than 1.5 GiB");
    // An image with a volume in a place that its size does not usually have: the place stays.
    auto odd = Fresh(100000, 1); for (U64 b = 0; b < 16; ++b) if (odd.At(b)[0x20] == std::byte{'N'} && odd.At(b)[0x21] == std::byte{'X'}) { const auto oid = Get(odd.At(b), 0xb8); odd.Edit(b, 0xb8, 0); odd.Edit(b, 0xc0, oid); odd.Edit(b, 0xb4, 2ull); }
    Do(odd, 120000); Check(Look(odd, 120000).error.empty() && (Get(odd.At(0), 0xb4) & 0xffffffff) == 2, "a volume beyond the usual number stays"); Do(odd, 100000);
    auto zones = Fresh(2 * GiB); zones.Edit(281, 0x158, 4096); Refused(zones, GiB, "DriveVolumesZones"); Refused(Fresh(GiB), 1, "DriveVolumesTooSmall"); auto other = To(GiB / 2);
    other.container_uuid[0] = '9'; Check(PrepareDriveResize(Fresh(GiB), other, Now).error.starts_with("DriveVolumesContainerChanged"), "another container");
    World lost(2 * GiB); lost.File(50, 2, "a", 10); lost.Skip(300000); ++lost.end; lost.Settle(); const auto stuck = Look(lost.disk, GiB);
    Check(stuck.smallest > 300000 && stuck.error.starts_with("DriveVolumesTooSmall"), "a block in use by nobody known is never cut off");
    auto w2 = Rich(false, GiB, 100000); auto stop = Filled(w2); const auto files = Contents(stop); const auto p = Look(stop, 60000); Check(p.error.empty(), p.error); Power power(stop);
    unsigned asked = 0; const auto r = ApplyDriveResize(stop, power, To(60000), p.confirm, Now, [&](U64 done, U64) { return !done || ++asked < 2; });
    Check(r.error.starts_with("DriveVolumesCancelled") && !r.unknown, "stopped: " + r.error); Clean(Run(stop, true), "stopped"); Check(Contents(stop) == files, "stopped with every file");
    Check(CheckDriveResize(stop, To(60000), p.confirm, Now).starts_with("DriveVolumesConfirmationMismatch"), "the drive has changed");
    Check(CheckDriveResize(stop, To(60000), Look(stop, 60000).confirm, Now + 301).starts_with("DriveVolumesConfirmationExpired"), "too late");
    Check(CheckDriveResize(stop, To(60001), Look(stop, 60000).confirm, Now).starts_with("DriveVolumesConfirmationMismatch"), "another size"); Pass("volumes that stay, refusals, stopping, confirmations");
}
// The partition table, on a drive with 512- or 4096-byte sectors.
struct Table final : catalog::RandomAccessSource
{
    std::map<U64, Bytes> data; U64 size = 0; std::uint32_t sector = 512; U64 steps = 0, cut = ~0ull;
    U64 SizeBytes() const override { return size; }
    bool Read(U64 at, std::size_t n, Bytes& out) const override {
        out.assign(n, {}); if (at > size || n > size - at) return false; for (U64 i = 0; i < n; ++i) if (const auto s = data.find((at + i) / sector); s != data.end()) out[i] = s->second[(at + i) % sector]; return true; }
    bool Write(U64 at, std::span<const std::byte> b) {
        Check(at % sector == 0 && b.size() == sector && (!steps || true), "one sector"); if (steps >= cut) { if (cut % 2) data[at / sector] = Bytes(b.begin(), b.end()); return false; } ++steps;
        data[at / sector].assign(b.begin(), b.end()); return true; }
    bool Set(U64 at, U64 length, std::string& e) try {
        volume_geometry::PublishPartition(volume_geometry::PlanPartition(*this, {sector, at, {}, {}}, length), [&](U64 o, auto b) { return Write(o, b); }, [&] {
            if (steps >= cut) return false; ++steps; return true; }, *this); return true; } catch (const std::exception& x) { e = x.what(); return false; }
};
struct EmptyDrive final : DriveEraseTarget
{
    Table disk; std::string Identity() const override { return "drive"; } std::uint32_t SectorBytes() const override { return disk.sector; } bool Current() const override { return true; }
    bool Flush() override { return true; } bool AnnounceNewTable() override { return true; } U64 SizeBytes() const override { return disk.size; }
    bool Read(U64 at, std::size_t n, Bytes& out) const override { return disk.Read(at, n, out); } bool Write(U64 at, std::span<const std::byte> b) override {
        for (std::size_t i = 0; i < b.size(); i += disk.sector) disk.data[(at + i) / disk.sector].assign(b.begin() + i, b.begin() + i + disk.sector); return true; }
};
// The same through the class that holds a real drive, with this table in the drive's place.
void HeldDrive(const Table& before, U64 at, U64 to)
{
    const auto guid = [&](U64 place) { Bytes b; before.Read(place, 16, b); std::array<std::byte, 16> out; constexpr int order[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
        for (int i = 0; i < 16; ++i) out[i] = b[order[i]]; return out; };
    RawSnapshotBinding binding; auto& m = binding.media; m.logical_sector_bytes = before.sector; m.disk_size_bytes = before.size; m.partition_offset_bytes = m.base_offset_bytes = at;
    m.disk_guid = guid(before.sector + 56); m.partition_guid = guid(2 * before.sector + 128 + 16);
    struct Hold { Table t; bool there = true; unsigned refreshed = 0; };
    const auto hold = [&](Hold& h) {
        auto impl = std::make_unique<VolumePhysicalGeometryTestPeer::Impl>(); impl->original = binding; impl->current = [&h] { return h.there; };
        impl->read = [&h](U64 o, std::size_t n, Bytes& out) { Check(o % h.t.sector == 0 && n % h.t.sector == 0, "whole sectors"); return h.t.Read(o, n, out); };
        impl->write = [&h](U64 o, std::span<const std::byte> b) { return h.t.Write(o, b); }; impl->flush = [&h] { if (h.t.steps >= h.t.cut) return false; ++h.t.steps; return true; };
        impl->refresh = [&h] { ++h.refreshed; return true; };
        return VolumePhysicalGeometryTestPeer::Make(std::move(impl)); };
    const auto set = [&](Hold& h) { try { SetPartitionLength(hold(h), to); return std::string(); } catch (const std::exception& x) { return std::string(x.what()); } };
    auto wanted = before; std::string e; Check(wanted.Set(at, to, e), e); Hold all{before}; const auto said = set(all);
    Check(said.empty() && all.t.data == wanted.data && all.refreshed == 1, "a held drive gets its new length, and Windows is told: " + said);
    for (U64 cut = 0; cut < all.t.steps; ++cut) {
        Hold h{before}; h.t.cut = cut; Check(!set(h).empty() && !h.refreshed, "a stop is reported"); h.t.cut = ~0ull; Check(set(h).empty() && h.t.data == wanted.data, "the same again finishes it on a held drive"); }
    Hold gone{before}; gone.there = false; Check(!set(gone).empty() && gone.t.data == before.data, "an unplugged drive is not written to");
    const auto right = m; m.disk_guid[0] ^= std::byte{1}; Hold a{before}; Check(set(a) == "VolumeGptDiskMismatch" && a.t.data == before.data, "another disk is not written to");
    m = right; m.partition_guid[0] ^= std::byte{1}; Hold b{before}; Check(set(b) == "VolumeGptSelectedPartitionMismatch" && b.t.data == before.data, "another partition is not written to");
}
void Partitions()
{
    for (const std::uint32_t sector : {512u, 4096u}) {
        EmptyDrive drive; drive.disk.size = 8 * GiB * Block; drive.disk.sector = sector; DriveEraseRequest request; request.volumes = {{"One", false, {}}};
        const auto erase = PrepareDriveErase(drive, request, 1000); Check(ApplyDriveErase(drive, request, erase.confirm, 1001).erased, "erased"); auto d = drive.disk;
        const auto made = catalog::ParseGpt(d, 0, d.SizeBytes()); Check(made && made->partitions.size() == 2, "two partitions");
        const auto at = made->partitions[1].start_bytes, length = made->partitions[1].size_bytes; const auto look = [&](const Table& t) {
            return volume_geometry::PlanPartition(t, {sector, at, {}, {}}, 0); }; Check(look(d).length_bytes == length && look(d).most_bytes >= length, "the length is found"); std::string e;
        const auto read = [&](const Table& t) {
            const auto g = catalog::ParseGpt(t, 0, t.SizeBytes()); return g && g->partitions.size() == 2 && g->partitions[0].size_bytes == made->partitions[0].size_bytes ? g->partitions[1].size_bytes : 0; };
        auto larger = d; larger.size += GiB * Block; const auto most = look(larger).most_bytes; Check(most > length + (GiB - 20000) * Block && look(larger).writes.empty(), "a larger disk has more room");
        for (const auto& [from, to] : std::vector<std::pair<const Table*, U64>>{{&d, 1ull << 30}, {&d, look(d).most_bytes}, {&larger, most}, {&larger, length}, {&larger, 1ull << 30}}) {
            auto all = *from; const bool ok = all.Set(at, to, e); Check(ok, e); Check(read(all) == to && look(all).length_bytes == to, "the new length");
            const auto again = volume_geometry::PlanPartition(all, {sector, at, {}, {}}, to); Check(again.writes.empty(), "nothing is left to do");
            { auto alone = all; alone.data[1].assign(sector, {}); Check(look(alone).length_bytes == to, "the second copy is whole and at the end"); }
            for (U64 cut = 0; cut < all.steps; ++cut) {
                auto t = *from; t.cut = cut; Check(!t.Set(at, to, e), "stopped"); t.cut = ~0ull; const auto now = look(t).length_bytes;
                Check(now == to || now == look(*from).length_bytes, "the old or the new length after a stop"); const bool fine = t.Set(at, to, e);
                Check(fine && t.data == all.data, "the same again finishes it: " + e); } }
        Check(!d.Set(at, look(d).most_bytes + 4096, e) && e == "VolumeGptTargetBeyondUsableSpace", "past the end"); auto bad = d; bad.data[1][90] ^= std::byte{1};
        bad.data[d.size / sector - 1][90] ^= std::byte{1}; Check(!bad.Set(at, 1ull << 30, e) && e == "VolumeGptUnreadable", "both copies damaged");
        const auto refuses = [&](const volume_geometry::PartitionPlace& place, const std::string& code) {
            std::string said; try { volume_geometry::PlanPartition(d, place, 0); } catch (const std::exception& x) { said = x.what(); } Check(said == code, code + " expected: " + said); };
        const std::array<std::byte, 16> other{}; refuses({sector, at, other, {}}, "VolumeGptDiskMismatch"); refuses({sector, at, {}, other}, "VolumeGptSelectedPartitionMismatch");
        refuses({sector, made->partitions[0].start_bytes, {}, {}}, "VolumeGptSelectedPartitionMismatch"); // Not an APFS partition.
        HeldDrive(d, at, 1ull << 30); }
    Pass("partition tables: both sector sizes, larger disks, a stop at every write");
}
}
// A drive with that many files at its end, and as much free space before them.
void ManyFiles(U64 count, const std::filesystem::path& path)
{
    World w((count * 36 / 10 + 300000) / PerChunk * PerChunk); w.next = count * 2 + 100000; w.scattered = true; U64 folder = 0; w.Skip(count * 7 / 4 + 100000);
    for (U64 i = 0; i < count; ++i) { if (i % 200 == 0) w.Inode({folder = 100000 + i, 2, "folder " + std::to_string(i / 200), 0040755, 0});
        w.File(100000 + count + i, folder, "picture number " + std::to_string(i) + ".jpg", 1 + i % 2); }
    w.Settle(); w.disk.Save(path);
}
int main(int argc, char** argv)
{
    try {
        if (argc == 4 && std::string(argv[1]) == "--many") { ManyFiles(std::stoull(argv[2]), argv[3]); return 0; }
        std::string only; for (int i = 1; i + 1 < argc; i += 2) { if (std::string(argv[i]) == "--write") save = argv[i + 1]; else only = argv[i + 1]; }
        const std::vector<std::pair<std::string,
            void (*)()>> tests{{"sizes", Sizes}, {"moving", Moving}, {"beside", Beside}, {"scattered", Scattered}, {"cuts", PowerCuts}, {"zero", TornBlockZero}, {"table", Partitions}};
        for (const auto& [name, test] : tests) if (only.empty() || only == name) test();
        std::cout << "PASS " << checks << " checks\n"; return 0; }
    catch (const std::exception& e) { std::cout << "FAIL " << e.what() << '\n'; return 1; }
}
