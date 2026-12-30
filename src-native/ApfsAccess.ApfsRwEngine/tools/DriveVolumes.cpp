// Adds a volume to an APFS drive or image, deletes one with everything in it, takes or deletes a
// snapshot, renames a volume or limits its size, or changes the size of the container and its partition. Without --confirm it only checks, and prints the
// confirmation that the real run needs. --snapshots only lists the snapshots of a volume.
//
// DriveVolumes --image FILE | --device \\.\PhysicalDriveN --bus N --vendor V --product P --serial S [--instance ID] --offset BYTES --size BYTES
//   --container UUID [--wal OID=FILE for each volume]
//   --add NAME [--case-sensitive] [--quota BYTES] | --delete UUID | --resize BYTES|max | --snapshots UUID |
//   --volume UUID --snapshot-add NAME | --snapshot-delete XID | --rename NAME | --limit BYTES     [--confirm TOKEN]
// No limit: --limit 0.
// A stopped resize is finished by the same command. The disk space after a larger partition must be free.
// JSON lines on stdout: "progress" lines while it works, then one "result" line.
// Exit 0: done; 1: refused, nothing changed; 2: bad options; 3: the last write failed, look at the drive again.
#include "Arguments.h"
#include "ChangeLogs.h"
#include "ContainerRead.h"
#include "DriveUse.h"
#include "DriveVolumes.h"
#include <chrono>
#include <iostream>
#include <set>
#include <sstream>

namespace {
using namespace apfsaccess;
using namespace apfsaccess::rw;
std::string Json(std::string_view value)
{
    std::string out = "\""; constexpr char hex[] = "0123456789abcdef";
    for (const unsigned char c : value) {
        if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
        else if (c < 32) { out += "\\u00"; out += hex[c >> 4]; out += hex[c & 15]; }
        else out += static_cast<char>(c);
    }
    return out + '"';
}
std::string Json(std::uint64_t value) { return Json(std::to_string(value)); }
// What can be done: the option that asks for it, its name in the answer, and whether it is about one volume.
using Change = DriveVolumesChange;
struct Action { const wchar_t* option; const char* name; Change change; bool of_volume; };
constexpr Action Actions[] = {{L"--resize", "resize", Change::Add, false}, {L"--add", "volume-add", Change::Add, false}, {L"--delete", "volume-delete", Change::Delete, false},
    {L"--snapshot-add", "snapshot-add", Change::TakeSnapshot, true}, {L"--snapshot-delete", "snapshot-delete", Change::DeleteSnapshot, true},
    {L"--rename", "volume-rename", Change::Rename, true}, {L"--limit", "volume-limit", Change::Limit, true},
    {L"--snapshots", "snapshots", Change::Delete, false}};
std::uint64_t Now() { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count()); }
}
int wmain(int argc, wchar_t** argv)
{
    using namespace volume_image_cli; DriveVolumesResult result; DriveVolumesRequest r; DriveResizeResult size_result; volume_geometry::PartitionPlan partition; const Action* asked = nullptr; bool commit = false, resize = false; int code = 2;
    try {
        const auto bad = [] { return std::runtime_error("OptionInvalid: an option is unknown, repeated or missing."); };
        std::set<std::wstring> known = {L"--image", L"--device", L"--bus", L"--vendor", L"--product", L"--serial", L"--instance", L"--offset", L"--size",
            L"--container", L"--volume", L"--quota", L"--confirm"};
        for (const auto& action : Actions) known.insert(action.option);
        std::map<std::wstring, std::wstring> args; std::map<std::uint64_t, std::filesystem::path> logs;
        for (int i = 1; i < argc; ++i) {
            const std::wstring key = argv[i]; if (key == L"--case-sensitive") { r.case_sensitive = true; continue; }
            if (++i >= argc) throw bad(); const std::wstring value = argv[i];
            if (key == L"--wal") { const auto at = value.find(L'='); if (at == value.npos || !logs.emplace(Number(value.substr(0, at)), value.substr(at + 1)).second) throw bad(); }
            else if (!known.contains(key) || !args.emplace(key, value).second) throw bad();
        }
        const auto has = [&](const wchar_t* key) { return args.contains(key); };
        const bool device = has(L"--device"); commit = has(L"--confirm");
        for (const auto& action : Actions) if (has(action.option)) { if (asked) throw bad(); asked = &action; }
        if (!asked || device == has(L"--image") || !has(L"--container") || asked->of_volume != has(L"--volume") || has(L"--offset") != has(L"--size")) throw bad();
        resize = asked == Actions; const bool list = asked == std::end(Actions) - 1; r.change = asked->change; const auto& wanted = args.at(asked->option);
        if ((resize || r.change != Change::Add) && (has(L"--quota") || r.case_sensitive)) throw bad();
        if (list && commit) throw bad();
        if (device) for (const auto key : {L"--bus", L"--vendor", L"--product", L"--serial", L"--offset"}) if (!has(key)) throw bad();
        r.container_uuid = Utf8(args.at(L"--container")); if (asked->of_volume) r.volume_uuid = Utf8(args.at(L"--volume"));
        if (resize) {} else if (r.change == Change::Delete) r.volume_uuid = Utf8(wanted); else if (r.change == Change::DeleteSnapshot) { r.snapshot_xid = Number(wanted); if (!r.snapshot_xid) throw bad(); }
        else if (r.change == Change::Limit) r.quota_bytes = Number(wanted); else r.name_utf8 = Utf8(wanted);
        if (has(L"--quota")) { r.quota_bytes = Number(args.at(L"--quota")); if (!r.quota_bytes) throw bad(); }
        const auto offset = has(L"--offset") ? Number(args.at(L"--offset")) : 0, size = has(L"--size") ? Number(args.at(L"--size")) : 0;
        RawHardwareQualification drive; drive.kind = RawHardwareIdentityKind::QualifiedSerialTuple;
        if (device) { const auto bus = Number(args.at(L"--bus")); if (bus > 255) throw bad(); drive.bus_type = static_cast<std::uint32_t>(bus);
            drive.vendor = Utf8(args.at(L"--vendor")); drive.product = Utf8(args.at(L"--product")); drive.qualified_serial = Utf8(args.at(L"--serial")); }
        const bool most = resize && args.at(L"--resize") == L"max"; auto target = resize && !most ? Number(args.at(L"--resize")) : 0; if (resize && !most && (target < 1048576 || target % 4096)) throw bad();
        code = 1; std::string error; std::vector<std::unique_ptr<WriteAheadLog>> leases;
        std::optional<DriveUse> use;
        if (resize || (!list && (r.change == Change::Delete || r.change == Change::DeleteSnapshot))) {
            use.emplace(args.at(device ? L"--device" : L"--image"), DriveUse::Kind::TakesAway);
            if (use->OtherIsThere()) throw std::runtime_error("DriveVolumesSnapshotIsOpen: a snapshot of this drive is open. Close it first.");
        }
        const std::wstring instance = has(L"--instance") ? args.at(L"--instance") : L"";
        auto held = device ? container_read::OpenDrive(args.at(L"--device"), instance, offset, size, drive, error) :
            container_read::OpenImage(args.at(L"--image"), offset, size, error);
        if (!held) throw std::runtime_error("DriveVolumesUnavailable: the drive cannot be opened alone; a program may be using it. (" + error + ")");
        if (list) {
            std::ostringstream rows;
            for (const auto& s : DriveSnapshots(*held, r.container_uuid, r.volume_uuid))
                rows << (rows.tellp() > 0 ? "," : "") << "{\"xid\":" << Json(s.xid) << ",\"name\":" << Json(s.name_utf8) << ",\"createTimeNs\":" << Json(s.create_time_ns) << "}";
            std::cout << "{\"type\":\"result\",\"schemaVersion\":1,\"operation\":\"snapshots\",\"success\":true,\"error\":\"\",\"snapshots\":[" << rows.str() << "]}\n"; return 0;
        }
        r.identity = held->identity;
        std::set<std::uint64_t> volumes; if (const auto cp = catalog::LoadContainerCheckpointView(*held, 0, held->SizeBytes(), error)) volumes.insert(cp->superblock.fs_oids.begin(), cp->superblock.fs_oids.end());
        CheckLogs(logs, volumes, r.container_uuid, held->binding, leases);
        const auto progress = [](std::uint64_t done, std::uint64_t total) {
            std::cout << "{\"type\":\"progress\",\"done\":" << done << ",\"total\":" << total << "}\n" << std::flush; return std::cout.good(); };
        if (resize) {
            try { partition = held->Partition(); } catch (const std::exception& e) { throw std::runtime_error(std::string("DriveVolumesPartitionTable: the drive's partition table cannot be used. (") + e.what() + ")"); }
            const auto now = partition.length_bytes / 4096 * 4096; if (most) target = partition.most_bytes == INT64_MAX / 4096 * 4096 ? now : partition.most_bytes;
            const DriveResizeRequest q{r.container_uuid, r.identity, target, now};
            const auto partition_length = [&](std::uint64_t bytes) { // Needs the drive for itself, so the container is let go first.
                if (auto* image = dynamic_cast<container_read::HeldImage*>(held.get())) { image->SetPartition(bytes); return; }
                const auto binding = *held->binding; held.reset(); const auto disk = VolumePhysicalGeometrySource::OpenExclusiveRaw(binding, instance, error, args.at(L"--device"));
                if (!disk) throw std::runtime_error(error); SetPartitionLength(disk, bytes); };
            const std::string too_large = "DriveVolumesTooLarge: the disk has no free space for that right after the partition.";
            if (!commit) { size_result = PrepareDriveResize(*held, q, Now(), progress); if (size_result.error.empty() && target > partition.most_bytes) size_result.error = too_large; }
            else {
                const auto confirm = Utf8(args.at(L"--confirm")); size_result.error = target > partition.most_bytes ? too_large : CheckDriveResize(*held, q, confirm, Now()); const auto confirmed = Now();
                if (size_result.error.empty()) { size_result = PrepareDriveResize(*held, q, confirmed, progress); }
                bool begun = false;
                try {
                    if (size_result.error.empty() && target > now) {
                        begun = true; partition_length(target); held.reset();
                        held = device ? container_read::OpenDrive(args.at(L"--device"), instance, offset, target, drive, error) :
                            container_read::OpenImage(args.at(L"--image"), offset, target, error); if (!held) throw std::runtime_error(error); }
                    if (size_result.error.empty()) size_result = ApplyDriveResize(*held, held->Target(), q, confirm, confirmed, progress);
                    if (size_result.error.empty() && target < now) { begun = true; partition_length(target); }
                } catch (const std::exception& e) { size_result.error =
                    std::string("DriveVolumesPartitionUnfinished: the partition does not have its new size yet. Nothing is lost; do the same again. (") + e.what() + ")"; size_result.unknown = begun; }
            }
            if (size_result.error.empty() && !commit && target == now && size_result.target_blocks == size_result.container_blocks) size_result.error = "DriveVolumesSameSize: it already has this size.";
            result.error = size_result.error; result.unknown = size_result.unknown;
        }
        else result = commit ? ApplyDriveVolumes(*held, held->Target(), r, Utf8(args.at(L"--confirm")), Now(), progress) : PrepareDriveVolumes(*held, r, Now(), progress);
        if (held && !held->Current() && result.error.empty() && !commit) result.error = "DriveVolumesDriveChanged: the drive was unplugged or changed.";
        code = result.error.empty() ? 0 : result.unknown ? 3 : 1;
    } catch (const std::exception& e) { result.error = e.what(); }
    std::ostringstream out;
    out << "{\"type\":\"result\",\"schemaVersion\":1,\"operation\":\"" << (asked ? asked->name : "") << "\",\"stage\":\""
        << (commit ? "apply" : "preview") << "\",\"success\":" << (code ? "false" : "true") << ",\"unknown\":" << (result.unknown ? "true" : "false") << ",\"error\":" << Json(result.error);
    if (resize && size_result.block_size) { // Also when it was refused: the window shows what is possible.
        const auto bytes = [&](std::uint64_t blocks) { return Json(blocks * size_result.block_size); };
        const auto& s = size_result;
        out << ",\"containerBytes\":" << bytes(s.container_blocks) << ",\"targetBytes\":" << bytes(s.target_blocks) << ",\"partitionBytes\":" << Json(partition.length_bytes)
            << ",\"smallestBytes\":" << bytes(s.smallest) << ",\"largestBytes\":" << Json(partition.most_bytes)
            << ",\"moveBytes\":" << bytes(s.move_blocks) << ",\"movedBytes\":" << bytes(s.moved_blocks)
            << ",\"freeBytesBefore\":" << bytes(s.free_before) << ",\"freeBytesAfter\":" << bytes(s.free_after) << ",\"checkpointXid\":" << Json(s.checkpoint);
        if (!commit && !code) out << ",\"expiresUnixSeconds\":" << Json(size_result.expires_unix) << ",\"confirm\":" << Json(size_result.confirm);
    }
    if (!code && !resize) {
        out << ",\"volume\":{\"uuid\":" << Json(result.volume_uuid) << ",\"oid\":" << Json(result.volume_oid) << ",\"name\":" << Json(result.name_utf8);
        if (r.change != Change::Add) out << ",\"files\":" << Json(result.files) << ",\"folders\":" << Json(result.folders);
        else out << ",\"caseSensitive\":" << (r.case_sensitive ? "true" : "false") << ",\"quotaBytes\":" << Json(r.quota_bytes);
        out << "},\"containerBytes\":" << Json(result.container_blocks * result.block_size) << ",\"freeBytesBefore\":" << Json(result.free_before * result.block_size)
            << ",\"freeBytesAfter\":" << Json(result.free_after * result.block_size) << ",\"volumesAfter\":" << Json(result.volumes_after) << ",\"checkpointXid\":" << Json(result.checkpoint);
        if (!commit) out << ",\"expiresUnixSeconds\":" << Json(result.expires_unix) << ",\"confirm\":" << Json(result.confirm);
    }
    std::cout << out.str() << "}\n"; return code;
}
