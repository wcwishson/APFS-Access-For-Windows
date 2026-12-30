// Adding and deleting volumes, on drives held in memory. No disk is opened here.
// DriveVolumesTests [--write DIR]: also saves some of the resulting drives as image files.
#define main DriveCheckMain
#include "DriveCheckTests.cpp"
#undef main
#include "DriveVolumes.h"
#include "ApfsSnapshotStore.h"
#include "NativeApfsReader.h"
#include "VolumePhysicalMedia.h"

namespace {
constexpr U64 Now = 1766400000;
const std::string Container = std::string(31, '0') + '1';
// Loses what was not flushed yet when the power goes: each such block is old, new, or half of each.
// Block zero is one sector that is only ever replaced whole, as on every eject.
struct Power final : AppleCheckpointWriteTarget
{
    Disk& disk; std::vector<std::pair<U64, Bytes>> waiting; U64 writes = 0, flushes = 0, cut = ~0ull; std::mt19937_64 random; std::set<U64> touched; bool lying = false;
    Power(Disk& d, U64 at = ~0ull, U64 seed = 0) : disk(d), cut(at), random(seed) {}
    bool Off() { if (writes + flushes < cut) return false; Lose(); return true; }
    void Lose() { for (auto& [b, old] : waiting) {
        const auto fate = random() % 3; auto& now = disk.At(b); if (!fate) now = old; else if (fate == 1 && b) std::copy(old.begin() + Block / 2, old.end(), now.begin() + Block / 2); } waiting.clear(); }
    bool ReadBlock(U64 b, std::uint32_t size, Bytes& out) override { return writes + flushes <= cut && disk.Read(b * size, size, out); }
    bool WriteBlock(U64 b, std::span<const std::byte> bytes) override
    {
        Check(bytes.size() == Block && b < disk.blocks && (b || (waiting.empty() && flushes == 2)), "whole blocks inside the container, block zero last"); waiting.emplace_back(b, disk.At(b));
        disk.At(b).assign(bytes.begin(), bytes.end()); touched.insert(b);
        if (writes + flushes >= cut) { Lose(); return false; } ++writes; return true;
    }
    bool Flush() override { if (Off()) return false; ++flushes; waiting.clear(); return true; }
};
DriveVolumesRequest Add(const std::string& name, bool case_sensitive = false, U64 quota = 0) {
    DriveVolumesRequest r; r.container_uuid = Container; r.identity = "drive-a"; r.name_utf8 = name; r.case_sensitive = case_sensitive; r.quota_bytes = quota; return r; }
DriveVolumesRequest Delete(const std::string& uuid) { DriveVolumesRequest r; r.change = DriveVolumesChange::Delete; r.container_uuid = Container; r.identity = "drive-a"; r.volume_uuid = uuid; return r; }
DriveVolumesRequest Take(const std::string& name) { auto r = Delete(std::string(31, '0') + '2'); r.change = DriveVolumesChange::TakeSnapshot; r.name_utf8 = name; return r; }
DriveVolumesRequest Drop(U64 xid) { auto r = Take(""); r.change = DriveVolumesChange::DeleteSnapshot; r.snapshot_xid = xid; return r; }
DriveVolumesRequest Rename(const std::string& name) { auto r = Take(name); r.change = DriveVolumesChange::Rename; return r; }
DriveVolumesRequest Limit(U64 bytes) { auto r = Take(""); r.change = DriveVolumesChange::Limit; r.quota_bytes = bytes; return r; }
std::string Uuid(unsigned n) { return std::string(31, '0') + char('2' + n); }
DriveVolumesResult Do(const Disk& from, Power& power, const DriveVolumesRequest& r)
{ const auto p = PrepareDriveVolumes(from, r, Now); Check(p.error.empty(), "preview: " + p.error); Check(!power.writes, "a preview writes nothing"); return ApplyDriveVolumes(power.disk, power, r, p.confirm, Now + 5); }
catalog::ContainerCheckpointView Newest(const Disk& d) { std::string e; auto v = catalog::LoadContainerCheckpointView(d, 0, d.SizeBytes(), e); Check(v.has_value(), e); return *v; }
DriveVolumesResult Do(Disk& d, const DriveVolumesRequest& r) {
    Power power(d); const auto out = Do(d, power, r); Check(out.error.empty(), out.error); Check(power.flushes == 3 && d.At(0) == Newest(d).superblock_bytes, "one checkpoint, and block zero is its copy"); return out; }
catalog::AppleCheckpointView Whole(const Disk& d) { std::string e; auto v = catalog::LoadAppleCheckpointView(d, 0, d.SizeBytes(), e); Check(v.has_value(), e); return *v; }
void Refused(const Disk& d, const DriveVolumesRequest& r, const std::string& code) {
    const auto p = PrepareDriveVolumes(d, r, Now); Check(p.error.starts_with(code + ": ") && p.confirm.empty(), code + " expected: " + p.error); std::cout << "  " << p.error << '\n'; }

void Sizes(const std::filesystem::path& save)
{
    for (const auto blocks : {U64{8192}, U64{131072}, U64{262144}, U64{2} << 20, U64{31'275'000}, U64{488'000'000}, U64{4'394'582'406}}) {
        auto d = Fresh(blocks); const auto most = std::min<U64>(100, (blocks + 131071) / 131072); std::vector<std::string> made; const auto start = std::chrono::steady_clock::now(); const auto pages = d.data.size();
        const auto before = PrepareDriveVolumes(d, Add("x"), Now); if (most == 1) { Check(before.error.starts_with("DriveVolumesTooMany"), before.error); Refused(d, Delete(Uuid(0)), "DriveVolumesLastVolume"); continue; }
        for (U64 i = 1; i < most; ++i) {
            const auto r = Do(d, Add("Fotos \xc3\xbc " + std::to_string(i), i % 2 == 0, i % 3 == 0 ? 5000000 + i : 0)); made.push_back(r.volume_uuid);
            Check(r.volumes_after == i + 1 && r.free_before - r.free_after == 6, "six blocks a volume, " + std::to_string(r.free_before - r.free_after));
            if (i == 1 || i + 1 == most) Clean(Run(d), "added"); }
        const auto cp = Whole(d); Check(cp.volumes.size() == most, "all volumes are there");
        for (const auto& v : cp.volumes) if (v.superblock.uuid_hex == made[0]) Check(v.superblock.name_utf8 == "Fotos \xc3\xbc 1" && (v.superblock.incompatible_features & 1) &&
            !v.superblock.space.quota_block_count, "as asked");
        for (const auto& v : cp.volumes) if (made.size() > 2 && v.superblock.uuid_hex == made[2]) Check(v.superblock.space.quota_block_count == (5000003 + 4095) / 4096, "size limit");
        Refused(d, Add("One more"), "DriveVolumesTooMany"); if (!save.empty() && blocks < U64{2} << 28) d.Save(save / ("added-" + std::to_string(blocks) + ".img"));
        std::shuffle(made.begin(), made.end(), std::mt19937_64(blocks)); DriveVolumesResult last; for (const auto& uuid : made) last = Do(d, Delete(uuid)); Clean(Run(d), "deleted");
        Check(last.free_after == before.free_before && Whole(d).volumes.size() == 1, "all space is back"); if (!save.empty() && blocks < U64{2} << 28) d.Save(save / ("deleted-" + std::to_string(blocks) + ".img"));
        std::cout << "  " << blocks / 262144 << " GiB, " << most << " volumes and back: " << std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() << " s, " << d.data.size() - pages << " blocks touched\n"; }
    Pass("1 to 100 volumes, from 32 MB to 18 TB");
}
// Nothing that the old state needs is overwritten, and so nothing of another volume either.
void Spares(const Disk& before, const Power& power, const std::string& what)
{
    const auto cp = Whole(before); const auto& nx = cp.container.superblock; const auto& pool = cp.spaceman.internal_pool;
    for (const auto b : power.touched) {
        if (!b) continue;
        const auto in = [&](U64 first, U64 count) { return b >= first && b < first + count; };
        if (in(nx.xp_desc_base_block, nx.xp_desc_block_count) || in(nx.xp_data_base_block, nx.xp_data_block_count) || in(pool.bitmap_base_block, pool.bitmap_block_count) ||
            in(pool.base_block, pool.block_count)) continue;
        const auto& queue = cp.spaceman.free_queues[1].entries; if (std::any_of(queue.begin(), queue.end(), [&](const auto& e) { return in(e.physical_block, e.block_count); })) continue; // Released by an earlier save.
        const auto& bits = cp.spaceman.chunks[b / PerChunk].allocation_bitmap;
        Check(bits.empty() || (bits[b % PerChunk / 8] >> b % 8 & std::byte{1}) == std::byte{}, what + ": a block in use was overwritten: " + std::to_string(b)); }
}
void PowerCuts()
{
    auto plain = Fresh(524288); auto rich = Rich(false, 524288).disk; Do(rich, Add("Second")); auto kept = rich; const auto taken = Do(kept, Take("Monday")).checkpoint; auto many = rich; const auto second = Do(many, Add("Third", true)).volume_uuid; unsigned old_state = 0, new_state = 0;
    for (const auto& [what, disk, request] :
        {std::tuple{"add to an empty drive", &plain, Add("New")}, std::tuple{"add beside files", &rich, Add("New", true, 1 << 30)}, std::tuple{"delete a volume with files", &rich, Delete(Uuid(0))},
            std::tuple{"delete an empty volume", &many, Delete(second)}, std::tuple{"take a snapshot", &rich, Take("Monday")}, std::tuple{"delete a snapshot", &kept, Drop(taken)}, std::tuple{"rename", &kept, Rename("Another name")}}) {
        const auto old_xid = Newest(*disk).superblock.xid; auto done = *disk; Power whole(done); Check(Do(*disk, whole, request).error.empty(), what); Spares(*disk, whole, what); Clean(Run(done, true), what);
        for (U64 cut = 0; cut < whole.writes + whole.flushes; ++cut) for (U64 seed = 0; seed < 4; ++seed) {
            auto d = *disk; Power power(d, cut, seed + cut * 100); const auto r = Do(*disk, power, request);
            Check(r.error.starts_with("DriveVolumesWriteFailed: "), std::string(what) + ": failure is reported: " + r.error);
            const auto xid = Newest(d).superblock.xid; Check(xid == old_xid || (xid == old_xid + 1 && r.unknown), std::string(what) + ": the old or the new state"); ++(xid == old_xid ? old_state : new_state);
            const auto check = Run(d, true); Check(check.outcome == DriveCheckOutcome::Clean && (!check.problem_count || (check.problem_count == 1 && check.Found("LastSaveIncomplete"))),
                std::string(what) + " cut at " + std::to_string(cut) + ": " + Words(check));
            if (xid == old_xid) { Do(d, request); Clean(Run(d, true), "done after the power cut"); } } }
    std::cout << "  " << old_state << " cuts left the old state, " << new_state << " the new one\n"; Pass("power cuts at every write and flush, with torn and lost blocks");
}
void Contents(const std::filesystem::path& save)
{
    const auto w = Rich(false, 262144); auto d = w.disk; const auto empty = PrepareDriveVolumes(Fresh(262144), Add("x"), Now).free_before; Do(d, Add("Second", true)); auto before = d; Power power(d);
    const auto r = Do(before, power, Delete(Uuid(0)));
    Check(r.error.empty() && r.files == w.files && r.folders == w.folders && r.name_utf8 == "Test 0", "what goes is named: " + r.error + std::to_string(r.files)); Spares(before, power, "delete");
    const auto report = Run(d, true); Clean(report, "deleted"); Check(report.volumes == 1 && !report.files, "only the empty volume is left");
    Check(r.free_after == empty && r.free_before + 600 < empty, "all space of the files is back: " + std::to_string(r.free_after) + " of " + std::to_string(empty)); if (!save.empty()) d.Save(save / "rich-deleted.img");
    auto cycles = Rich(false, 262144).disk; U64 free = 0; for (unsigned i = 0; i < 300; ++i) {
        const auto one = Do(cycles, Add("Cycle " + std::to_string(i))); if (!i) free = one.free_after; Check(one.free_after == free, "no space gets lost"); Do(cycles, Delete(one.volume_uuid)); }
    Clean(Run(cycles, true), "300 times added and deleted"); if (!save.empty()) cycles.Save(save / "cycles.img"); Pass("volumes with files, 300 rounds");
}
// The snapshots of an ordinary volume open the way the app opens them.
void Opens(Disk& d, std::size_t snapshots, std::size_t files)
{
    using namespace apfsaccess::catalog;
    const auto w = Whole(d); const auto& nx = w.container.superblock; std::string error; std::vector<ApfsSnapshotInfo> all;
    const ApfsSnapshotScope scope{0, nx.block_count * Block, Container, w.volumes[0].superblock.uuid_hex, w.volumes[0].superblock.object_id, nx.xid};
    Check(ApfsSnapshotStore::List(d, scope, all, error) && all.size() == snapshots, "the snapshots to open: " + error);
    const auto path = std::filesystem::absolute("opens.img"); d.Save(path);
    for (const auto& one : all) {
        MetadataStore::VolumeContext c; c.device_path = path.wstring(); c.volume_object_id = scope.volume_oid; c.container_uuid_hex = Container;
        MetadataStore store(c); const bool opened = store.OpenSnapshot(0, one.identity.name_utf8, error);
        Check(opened && store.CheckpointXid() == one.identity.snapshot_xid, "open " + one.identity.name_utf8 + ": " + error);
        Check(store.CommittedInodeCount() >= files, "its files"); }
    std::filesystem::remove(path);
}
void Snapshots()
{
    auto d = Rich(false, 262144).disk; const auto files = Run(d, true).files; const auto count = [&] { return Get(d.At(Whole(d).volumes[0].superblock_object.physical_block), 0xd8); }; std::vector<U64> taken; U64 free = 0;
    for (const std::string name : {"Monday", "Fotos \xc3\xbc", "2026-12-24 09:15"}) { const auto r = Do(d, Take(name)); if (!free) free = r.free_before; taken.push_back(r.checkpoint); Clean(Run(d, true), "taken"); }
    Check(count() == 3 && Run(d, true).files == files, "three snapshots, the same files"); Refused(d, Take("Monday"), "DriveVolumesSnapshotNameExists"); Refused(d, Take(""), "DriveVolumesNameInvalid");
    Refused(d, Drop(taken[2] + 1), "DriveVolumesSnapshotMissing"); auto other = Take("x"); other.volume_uuid = Uuid(7); Refused(d, other, "DriveVolumesVolumeMissing");
    DriveVolumesResult last; for (const auto xid : {taken[1], taken[0], taken[2]}) { last = Do(d, Drop(xid)); Clean(Run(d, true), "dropped"); }
    Check(!count() && last.free_after + 8 > free, "all space is back: " + std::to_string(last.free_after) + " of " + std::to_string(free));
    auto two = Rich(false, 262144).disk; Do(two, Add("Second")); Do(two, Take("x")); Clean(Run(two, true), "beside another volume"); auto plain = Fresh(262144); Do(plain, Take("x")); Opens(plain, 1, 1); Refused(two, Delete(Uuid(0)), "DriveVolumesHasSnapshots"); Pass("snapshots");
}
void Names()
{
    for (const bool snapshots : {false, true}) {
        auto d = Rich(snapshots, 262144).disk; Do(d, Add("Second")); const auto first = [&] { return Whole(d).volumes[0].superblock; }; const auto before = first(); const auto free = PrepareDriveVolumes(d, Add("x"), Now).free_before;
        const std::string name = "\xc3\x9c" "bung " + std::string(40, 'x'); Do(d, Rename(name)); Check(first().name_utf8 == name, "the new name"); Do(d, Rename("B")); Check(first().name_utf8 == "B", "a shorter one");
        const auto limit = (before.space.allocated_block_count + 10) * Block; Do(d, Limit(limit - 5)); Check(first().space.quota_block_count * Block == limit, "the limit");
        Refused(d, Limit((before.space.allocated_block_count - 1) * Block), "DriveVolumesQuotaBelowUsedSpace"); Do(d, Limit(0)); Check(!first().space.quota_block_count, "no limit");
        Refused(d, Rename(""), "DriveVolumesNameInvalid"); Refused(d, Limit(2ull << 40), "DriveVolumesQuotaInvalid"); auto other = Rename("x"); other.volume_uuid = Uuid(7); Refused(d, other, "DriveVolumesVolumeMissing");
        const auto now = first(); Check(now.space.allocated_block_count == before.space.allocated_block_count && now.root_oid == before.root_oid && now.file_count == before.file_count && Whole(d).volumes[1].superblock.name_utf8 == "Second", "nothing else changed");
        Check(PrepareDriveVolumes(d, Add("x"), Now).free_before == free, "no space is lost"); Clean(Run(d, true), "renamed and limited"); }
    Pass("names and limits");
}
void Full()
{
    const auto fill = [](U64 count) { World w(524288); w.File(50, 2, "small", 3); w.File(51, 2, "large", count); w.Settle(); return w; }; const auto rest = 524288 - fill(1).end + 1;
    for (const U64 left : {1, 2, 7, 8, 9, 30}) {
        auto d = fill(rest - left).disk; const auto add = PrepareDriveVolumes(d, Add("Second"), Now);
        Check(left >= 8 == add.error.empty() && (left >= 8 || add.error.starts_with("DriveVolumesFull: ")), "eight free blocks are needed: " + std::to_string(left) + add.error); if (left < 8) continue;
        Check(add.free_before == left, "free space"); Do(d, Add("Second")); Clean(Run(d), "added to a full drive"); const auto gone = Do(d, Delete(Uuid(0)));
        Clean(Run(d), "deleted from a full drive"); Check(gone.free_after > 500000, "the space is back"); }
    Pass("full drives");
}
void Refusals()
{
    auto d = Rich(false, 524288).disk; const auto second = Do(d, Add("Second")).volume_uuid;
    Refused(d, Add(""), "DriveVolumesNameInvalid"); Refused(d, Add(std::string("a\0b", 3)), "DriveVolumesNameInvalid"); Refused(d, Add("x", false, 1000), "DriveVolumesQuotaInvalid");
    Refused(d, Add("x", false, 2ull << 40), "DriveVolumesQuotaInvalid"); Refused(d, Delete(Uuid(7)), "DriveVolumesVolumeMissing");
    auto other = Add("x"); other.container_uuid = Uuid(5); Refused(d, other, "DriveVolumesContainerChanged");
    auto snapshots = Rich(true, 524288).disk; Do(snapshots, Add("Second")); Refused(snapshots, Delete(Uuid(0)), "DriveVolumesHasSnapshots");
    Clean(Run(snapshots, true), "a volume beside one with snapshots"); Do(snapshots, Delete(Whole(snapshots).volumes[1].superblock.uuid_hex)); Clean(Run(snapshots, true), "and gone again");
    World w = Rich(false, 524288); Do(w.disk, Add("Second")); const auto super = Whole(w.disk).volumes[0].superblock_object.physical_block;
    const auto edited = [&](std::size_t at, U64 value, unsigned width = 8) { auto x = w.disk; x.Edit(super, at, value, width); return x; };
    Refused(edited(0x108, 0), Delete(Uuid(0)), "DriveVolumesEncrypted"); Refused(edited(0x48, 100), Delete(Uuid(0)), "DriveVolumesUnsupported");
    Refused(edited(0x3d0, 99), Delete(Uuid(0)), "DriveVolumesUnsupported"); Refused(edited(0x58, 5000), Delete(Uuid(0)), "DriveVolumesCountWrong");
    auto twice = w; twice.Change(2, Get(w.extents[0].key, 0) & ((1ull << 60) - 1), 0, 1ull << 60 | 30); Refused(twice.disk, Delete(Uuid(0)), "DriveVolumesDamaged");
    auto broken = w.disk; broken.At(w.extent_nodes[1])[2000] ^= std::byte{1}; Refused(broken, Delete(Uuid(0)), "DriveVolumesDamaged"); auto dying = w.disk; dying.dead.insert(w.extent_nodes[1]);
    Refused(dying, Delete(Uuid(0)), "DriveVolumesReadFailed");
    for (const auto& r : {Add("x"), Delete(second)}) { // The confirmation is for this drive, this request, this state and five minutes.
        const auto p = PrepareDriveVolumes(d, r, Now); Check(p.error.empty(), p.error); Power power(d); const auto apply = [&](const DriveVolumesRequest& q, const std::string& confirm, U64 now) {
            const auto x = ApplyDriveVolumes(d, power, q, confirm, now); Check(!power.writes && !x.unknown, "nothing written"); return x.error; };
        const auto word = [&](const DriveVolumesRequest& q, const std::string& confirm, U64 now, const std::string& code) {
            const auto error = apply(q, confirm, now); Check(error.starts_with(code), code + " expected: " + error); };
        word(r, p.confirm, Now + 301, "DriveVolumesConfirmationExpired"); word(r, "", Now, "DriveVolumesConfirmationExpired"); auto q = r; q.identity = "drive-b";
        word(q, p.confirm, Now, "DriveVolumesConfirmationMismatch");
        q = r; q.name_utf8 += "y"; word(q, p.confirm, Now, "DriveVolumesConfirmationMismatch"); auto later = d; Do(later, Add("between")); Power late(later);
        Check(ApplyDriveVolumes(later, late, r, p.confirm, Now).error.starts_with("DriveVolumesConfirmationMismatch") && !late.writes, "the drive changed"); }
    unsigned asked = 0; Check(PrepareDriveVolumes(w.disk, Delete(Uuid(0)), Now, [&](U64, U64) { return ++asked < 3; }).error.starts_with("DriveVolumesCancelled"), "cancelled"); Pass("refusals and confirmations");
}
}
int main(int argc, char** argv)
{
    try {
        const std::filesystem::path save = argc == 3 && std::string(argv[1]) == "--write" ? argv[2] : "";
        // Change logs that earlier versions wrote for an image have this name.
        Check(VolumeRecoveryIdentity(nullptr, "0123456789abcdef0123456789abcdef", 1024) == "apfs-recovery-v1-WVKE13IPjSlr_Z5IwPcvKrjiGK0qI70Te0nB3wHDe-o", "the name in an image's change log");
        Snapshots(); Names(); Full(); Refusals(); Contents(save); PowerCuts(); Sizes(save);
        std::cout << "PASS " << checks << " checks\n"; return 0; }
    catch (const std::exception& e) { std::cout << "FAIL " << e.what() << '\n'; return 1; }
}
