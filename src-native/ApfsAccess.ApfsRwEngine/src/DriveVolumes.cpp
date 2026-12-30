#include "AppleVolumeTransaction.h"
#include "DriveVolumesInternal.h"
#include "FreshVolumeLayout.h"
#include "NativeVolumeRename.h"
#include "Digest.h"
#include <charconv>
#include <bit>
#include <windows.h>
#include <bcrypt.h>

namespace apfsaccess::rw
{
namespace
{
using namespace drive_volumes;
using Change = DriveVolumesChange;
std::string RandomUuid()
{
    std::array<std::byte, 16> b; Require(BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(b.data()), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0, "DriveVolumesRandomFailed: Windows gave no random number.");
    b[6] = (b[6] & std::byte{0x0f}) | std::byte{0x40}; b[8] = (b[8] & std::byte{0x3f}) | std::byte{0x80}; return Hex(b);
}
std::uint64_t Quota(const AppleCheckpointView& cp, const DriveVolumesRequest& r) // In blocks.
{
    const auto quota = r.quota_bytes / Block + (r.quota_bytes % Block != 0);
    Require(!quota || (quota >= 256 && quota <= cp.container.superblock.block_count), "DriveVolumesQuotaInvalid: the size limit must be at least 1 MB and at most the size of the container.");
    return quota;
}
const AppleVolumeCheckpointView& Wanted(const AppleCheckpointView& cp, const DriveVolumesRequest& r, DriveVolumesResult& out)
{
    const auto v = std::find_if(cp.volumes.begin(), cp.volumes.end(), [&](const auto& x) { return x.superblock.uuid_hex == r.volume_uuid; });
    Require(v != cp.volumes.end(), "DriveVolumesVolumeMissing: this volume is not on the drive any more.");
    const auto& s = v->superblock; out.volume_uuid = s.uuid_hex; out.name_utf8 = s.name_utf8; out.volume_oid = s.object_id; out.files = s.file_count; out.folders = s.directory_count;
    return *v;
}
void PlanAdd(const AppleCheckpointView& cp, const DriveVolumesRequest& r, std::uint64_t now, ContainerEdit& edit, DriveVolumesResult& out)
{
    const auto& nx = cp.container.superblock; const auto slots = Le<std::uint32_t>(cp.container.superblock_bytes.data() + 0xb4);
    Require(ValidNativeVolumeLabel(r.name_utf8), "DriveVolumesNameInvalid: this name cannot be used for an APFS volume.");
    const auto quota = Quota(cp, r);
    Require(slots && slots <= 100, "DriveVolumesDamaged: the list of volumes is not as expected. Run Check drive.");
    for (std::uint32_t i = 0; i < slots && !edit.slot; ++i) if (!Le<std::uint64_t>(cp.container.superblock_bytes.data() + 0xb8 + 8 * i)) edit.slot = i;
    Require(edit.slot.has_value(), "DriveVolumesTooMany: a container of this size holds at most " + std::to_string(slots) + " volumes.");
    out.volume_uuid = RandomUuid(); out.name_utf8 = r.name_utf8; out.volume_oid = edit.volume_oid = nx.next_oid; edit.new_object_ids = 2; edit.blocks = 6;
    fresh_volume::NewVolume made{{r.name_utf8, r.case_sensitive, out.volume_uuid}, nx.next_oid, 0, *edit.slot, quota, now * 1000000000ull, {}};
    edit.build = [made](std::uint64_t xid, std::span<const std::uint64_t> blocks, std::vector<AppleCheckpointPhysicalWrite>& writes) mutable {
        made.xid = xid; std::copy_n(blocks.begin(), 6, made.blocks.begin());
        for (auto& [block, bytes] : fresh_volume::BuildNewVolume(made)) writes.push_back({block, std::move(bytes)}); };
}
void PlanRemove(const RandomAccessSource& source, const AppleCheckpointView& cp, const DriveVolumesRequest& r, const DriveVolumesProgress& progress, ContainerEdit& edit, DriveVolumesResult& out)
{
    const auto& nx = cp.container.superblock; std::string e;
    const auto* const v = &Wanted(cp, r, out); const auto& s = v->superblock; edit.volume_oid = s.object_id;
    Require(cp.volumes.size() > 1, "DriveVolumesLastVolume: this is the only volume. Erase the drive instead.");
    Require((s.fs_flags & kFsFlagUnencrypted) != 0, "DriveVolumesEncrypted: encrypted volumes cannot be deleted here yet.");
    Bytes super; Require(source.Read(v->superblock_object.physical_block * Block, Block, super), "DriveVolumesReadFailed: the drive could not be read.");
    const auto at = [&](std::size_t offset) { return Le<std::uint64_t>(super.data() + offset); };
    Require(!at(0xd8) && !v->object_map.snapshot_tree_oid, "DriveVolumesHasSnapshots: this volume has snapshots. Delete them first.");
    // Pending rollback or encryption work, sealed contents, a system/data pair: things that own blocks elsewhere.
    Require(CheckAppleVolumeWriteFeatures(nx, s, e) && !at(0xa0) && !at(0xa8) && !at(0x3c8) && !at(0x3d0) && !at(0x400) && !s.fext_tree_oid && s.group_hex.empty() && !s.space.reserve_block_count,
        "DriveVolumesUnsupported: this volume uses something this program cannot delete safely.");
    Require(ReaperIdle(source, cp.container) && std::none_of(cp.container.mappings.begin(), cp.container.mappings.end(), [&](const auto& m) { return m.file_system_oid == s.object_id; }),
        "DriveVolumesBusyOnMac: a Mac has not finished deleting something on this drive. Connect it to the Mac once more.");
    const auto total = s.space.allocated_block_count + 1; BlockSet used(nx.block_count, cp.spaceman.blocks_per_chunk); std::uint64_t next = 0;
    const auto look = [&](std::uint64_t done) { if (progress && done >= next) { Require(progress((std::min)(done, total), total), "DriveVolumesCancelled: nothing was changed."); next = done + total / 200 + 1; } };
    UsedBlocks(source, *v, nx.xid, true, [&](std::uint64_t first, std::uint64_t n) { used.Add(first, n); look(used.count); });
    // Older versions of the app counted the volume's superblock too.
    Require(used.count == total || used.count + 1 == total, "DriveVolumesCountWrong: the volume does not use as many blocks as it notes. Run Check drive.");
    const auto& sm = cp.spaceman; const auto& pool = sm.internal_pool;
    for (const auto& [first, n] : {std::pair<std::uint64_t, std::uint64_t>{0, 1}, {nx.xp_desc_base_block, nx.xp_desc_block_count}, {nx.xp_data_base_block, nx.xp_data_block_count},
        {pool.base_block, pool.block_count}, {pool.bitmap_base_block, pool.bitmap_block_count}, {nx.omap_oid, 1}, {cp.container_object_map.tree.physical_block, 1}}) used.MustMiss(first, n);
    std::uint64_t others = 0;
    for (const auto& other : cp.volumes) if (other.superblock.object_id != s.object_id)
        UsedBlocks(source, other, nx.xid, false, [&](std::uint64_t first, std::uint64_t n) {
            used.MustMiss(first, n); if (++others % 65536 == 0 && progress) Require(progress(total, total), "DriveVolumesCancelled: nothing was changed."); });
    for (std::uint32_t i = 0; i < 100 && !edit.slot; ++i) if (Le<std::uint64_t>(cp.container.superblock_bytes.data() + 0xb8 + 8 * i) == s.object_id) edit.slot = i;
    edit.freed_chunk_bitmaps = std::move(used.chunks);
}
void PlanSnapshot(const RandomAccessSource& source, const AppleCheckpointView& cp, const DriveVolumesRequest& r, std::uint64_t now,
    AppleTransactionCommitPlan& plan, AppleCheckpointView& after, DriveVolumesResult& out)
{
    const auto& s = Wanted(cp, r, out).superblock;
    Require((s.fs_flags & kFsFlagUnencrypted) != 0, "DriveVolumesEncrypted: snapshots of encrypted volumes cannot be changed here yet.");
    Require(ReaperIdle(source, cp.container), "DriveVolumesBusyOnMac: a Mac has not finished deleting something on this drive. Connect it to the Mac once more.");
    VolumeSnapshotRequest request; request.volume_object_id = s.object_id; std::string e;
    if (r.change == Change::DeleteSnapshot) request.remove_xid = r.snapshot_xid; else { request.name_utf8 = r.name_utf8; request.created_ns = now * 1000000000ull; }
    if (!PlanVolumeSnapshot(source, cp, request, plan, e)) Require(false,
        e == "VolumeSnapshotMissing" ? "DriveVolumesSnapshotMissing: this snapshot is not there any more." :
        e == "VolumeSnapshotNameExists" ? "DriveVolumesSnapshotNameExists: there is already a snapshot with this name." :
        e == "VolumeSnapshotNameInvalid" ? "DriveVolumesNameInvalid: this name cannot be used for a snapshot." :
        e == "VolumeSnapshotUnsupported" ? "DriveVolumesUnsupported: this volume uses something this program does not know, so its snapshots stay as they are." :
        e == "AppleSpacemanMainPoolExhausted" || e == "AppleVolumeQuotaExceeded" ? "DriveVolumesFull: there is no space left for this. Delete a file first." : "DriveVolumesPlanFailed: " + e);
    const Staged staged(source, plan.publication); const bool loaded = LoadContainer(staged, after, e);
    Require(loaded && after.volumes.size() == cp.volumes.size(), "DriveVolumesPlanFailed: the result does not read back: " + e);
}
void PlanSuperblock(const RandomAccessSource& source, const AppleCheckpointView& cp, const DriveVolumesRequest& r,
    AppleVolumeTransactionPlan& plan, AppleCheckpointView& after, DriveVolumesResult& out)
{
    const auto& v = Wanted(cp, r, out); const auto& s = v.superblock; Bytes super; std::string e;
    Require(source.Read(v.superblock_object.physical_block * Block, Block, super), "DriveVolumesReadFailed: the drive could not be read.");
    if (r.change == Change::Rename) {
        Require(ValidNativeVolumeLabel(r.name_utf8), "DriveVolumesNameInvalid: this name cannot be used for an APFS volume.");
        std::fill_n(super.begin() + 0x2c0, 256, std::byte{}); std::transform(r.name_utf8.begin(), r.name_utf8.end(), super.begin() + 0x2c0, [](char c) { return std::byte(static_cast<unsigned char>(c)); }); }
    else {
        const auto quota = Quota(cp, r); Require(!quota || quota >= s.space.allocated_block_count, "DriveVolumesQuotaBelowUsedSpace: the volume already uses more space than this.");
        Require(!quota || quota >= s.space.reserve_block_count, "DriveVolumesQuotaInvalid: more than this is reserved for the volume.");
        for (unsigned i = 0; i < 8; ++i) super[0x50 + i] = std::byte(static_cast<unsigned char>(quota >> 8 * i)); }
    if (!PlanVolumeSuperblock(source, cp, s.object_id, std::move(super), {}, plan, e)) Require(false,
        e == "AppleSpacemanMainPoolExhausted" ? "DriveVolumesFull: the drive is completely full. Delete a file first." :
        e.starts_with("AppleVolume") || e.starts_with("AppleContainer") ? "DriveVolumesUnsupported: this volume uses something this program does not know. (" + e + ")" : "DriveVolumesPlanFailed: " + e);
    const Staged staged(source, plan.commit.publication); const bool loaded = LoadContainer(staged, after, e); Require(loaded, "DriveVolumesPlanFailed: the result does not read back: " + e);
}
DriveVolumesResult Plan(const RandomAccessSource& source, const DriveVolumesRequest& r, std::uint64_t now, const DriveVolumesProgress& progress,
    AppleVolumeTransactionPlan& plan, Bytes& superblock)
{
    AppleCheckpointView cp, after; std::string e; const bool loaded = LoadContainer(source, cp, e); Require(loaded, "DriveVolumesUnreadable: the container cannot be read (" + e + "). Run Check drive.");
    const auto& nx = cp.container.superblock; superblock = cp.container.superblock_bytes;
    Require(nx.uuid_hex == r.container_uuid, "DriveVolumesContainerChanged: this is not the container that was shown.");
    Require(nx.block_size == Block && nx.next_oid < None - 4096 && nx.next_xid > nx.xid, "DriveVolumesUnsupported: the container uses something this program does not know.");
    DriveVolumesResult out; ContainerEdit edit;
    const bool volumes = r.change == Change::Add || r.change == Change::Delete;
    if (r.change == Change::Add) PlanAdd(cp, r, now, edit, out); else if (volumes) PlanRemove(source, cp, r, progress, edit, out);
    else if (r.change == Change::Rename || r.change == Change::Limit) PlanSuperblock(source, cp, r, plan, after, out); else PlanSnapshot(source, cp, r, now, plan.commit, after, out);
    if (volumes && !PlanContainerEdit(source, cp, edit, plan, after, e))
        Require(false, e == "AppleSpacemanMainPoolExhausted" ? "DriveVolumesFull: the drive is completely full. Delete a file first." : "DriveVolumesPlanFailed: " + e);
    out.block_size = Block; out.container_blocks = nx.block_count; out.free_before = cp.spaceman.devices[0].free_count + cp.spaceman.free_queues[1].block_count;
    out.free_after = after.spaceman.devices[0].free_count + after.spaceman.free_queues[1].block_count; out.volumes_after = after.volumes.size(); out.checkpoint = nx.next_xid;
    return out;
}
std::string Confirmation(const DriveVolumesRequest& r, std::span<const std::byte> superblock, std::uint64_t expires)
{
    Bytes seen; const auto text = [&](std::string_view s) { digest::Number(seen, s.size()); for (const auto c : s) seen.push_back(std::byte(static_cast<unsigned char>(c))); };
    for (const auto& s : {std::string("drive-volumes-v1"), r.identity, r.container_uuid, r.name_utf8, r.volume_uuid}) text(s);
    for (const std::uint64_t n : {std::uint64_t(r.change), r.snapshot_xid, std::uint64_t(r.case_sensitive), r.quota_bytes, expires}) digest::Number(seen, n);
    seen.insert(seen.end(), superblock.begin(), superblock.end()); return std::to_string(expires) + "-" + Hex(digest::Sha256(seen));
}
}
std::vector<AppleSnapshotRecord> DriveSnapshots(const RandomAccessSource& source, const std::string& container_uuid, const std::string& volume_uuid)
{
    AppleCheckpointView cp; std::string e; const bool loaded = LoadContainer(source, cp, e); Require(loaded, "DriveVolumesUnreadable: the container cannot be read (" + e + "). Run Check drive.");
    Require(cp.container.superblock.uuid_hex == container_uuid, "DriveVolumesContainerChanged: this is not the container that was shown.");
    const auto v = std::find_if(cp.volumes.begin(), cp.volumes.end(), [&](const auto& o) { return o.superblock.uuid_hex == volume_uuid; });
    Require(v != cp.volumes.end(), "DriveVolumesVolumeMissing: this volume is not there any more.");
    std::vector<AppleSnapshotRecord> out; const bool read = ApfsSnapshotStore::List(source, cp, v->superblock.object_id, out, e); Require(read, "DriveVolumesUnreadable: the snapshots cannot be read (" + e + "). Run Check drive.");
    return out;
}
DriveVolumesResult PrepareDriveVolumes(const RandomAccessSource& source, const DriveVolumesRequest& r, std::uint64_t now, const DriveVolumesProgress& progress)
try
{
    AppleVolumeTransactionPlan plan; Bytes superblock; auto out = Plan(source, r, now, progress, plan, superblock); if (r.change == Change::Add) { out.volume_uuid.clear(); out.volume_oid = 0; }
    out.expires_unix = now + PreviewSeconds; out.confirm = Confirmation(r, superblock, out.expires_unix); return out;
}
catch (const std::exception& e) { DriveVolumesResult out; out.error = Said(e); return out; }
DriveVolumesResult ApplyDriveVolumes(const RandomAccessSource& source, AppleCheckpointWriteTarget& target, const DriveVolumesRequest& r,
    std::string_view confirm, std::uint64_t now, const DriveVolumesProgress& progress)
{
    DriveVolumesResult out; bool switched = false;
    try {
        std::uint64_t expires = 0; const auto parsed = std::from_chars(confirm.data(), confirm.data() + confirm.size(), expires); std::string e;
        Require(parsed.ec == std::errc{} && expires >= now && expires <= now + PreviewSeconds, "DriveVolumesConfirmationExpired: the preview is too old. Look at the drive again first.");
        const auto container = LoadContainerCheckpointView(source, 0, source.SizeBytes(), e); Require(container.has_value(), "DriveVolumesUnreadable: the container cannot be read (" + e + "). Run Check drive.");
        Require(Confirmation(r, container->superblock_bytes, expires) == confirm, "DriveVolumesConfirmationMismatch: the drive is not what the preview showed. Look at it again first.");
        AppleVolumeTransactionPlan plan; Bytes superblock; out = Plan(source, r, now, progress, plan, superblock);
        Require(superblock == container->superblock_bytes, "DriveVolumesConfirmationMismatch: the drive changed. Look at it again first.");
        // Block zero is a copy of the newest superblock, as macOS leaves it on a clean eject. It is not needed to open the new state.
        const auto& first = plan.commit.publication.superblock_write.bytes;
        const bool done = ExecuteAppleCheckpointPublication(target, plan.commit.publication, e, [&](std::string_view stage) { switched |= stage == "before-apple-checkpoint-switch"; return true; }) &&
            target.WriteBlock(0, first) && target.Flush();
        Require(done, "DriveVolumesWriteFailed: the drive did not take all writes (" + e + ").");
    } catch (const std::exception& e) { out.error = Said(e); out.unknown = switched; }
    return out;
}
}
