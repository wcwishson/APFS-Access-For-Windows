// Erases a whole drive as APFS. Without --confirm it only shows what is on the
// drive and prints the confirmation that the real run needs.
//
// DriveErase --device \\.\PhysicalDriveN --bus N --vendor V --product P --serial S --size BYTES [--instance ID]
//   --volume NAME | --case-sensitive-volume NAME [more volumes] [--confirm TOKEN]
// One JSON line on stdout. Exit 0: done; 1: refused or failed, see "oldContentsGone"; 2: bad options.
#include "Arguments.h"
#include "DriveErase.h"
#include "DriveUse.h"
#include <chrono>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

namespace {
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
std::uint64_t Now() { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count()); }
}
int wmain(int argc, wchar_t** argv)
{
    using namespace volume_image_cli; std::string error; std::ostringstream out; bool commit = false, done = false; int code = 2;
    try {
        const std::set<std::wstring> required = {L"--device", L"--bus", L"--vendor", L"--product", L"--serial", L"--size"}, optional = {L"--instance", L"--confirm"};
        std::map<std::wstring, std::wstring> args; DriveEraseRequest request;
        for (int i = 1; i < argc; ++i) {
            const std::wstring key = argv[i];
            if (++i >= argc) throw std::runtime_error("DriveEraseOptionInvalid");
            if (key == L"--volume" || key == L"--case-sensitive-volume") { request.volumes.push_back({Utf8(argv[i]), key != L"--volume", {}}); continue; }
            if ((!required.contains(key) && !optional.contains(key)) || !args.emplace(key, argv[i]).second)
                throw std::runtime_error("DriveEraseOptionInvalid");
        }
        if (request.volumes.empty()) throw std::runtime_error("DriveEraseOptionMissing");
        for (const auto& name : required) if (!args.contains(name)) throw std::runtime_error("DriveEraseOptionMissing");
        DriveEraseSelection drive; drive.device = args.at(L"--device"); if (args.contains(L"--instance")) drive.instance = args.at(L"--instance");
        const auto bus = Number(args.at(L"--bus")); if (bus > 255) throw std::runtime_error("DriveEraseOptionInvalid");
        drive.bus_type = static_cast<std::uint32_t>(bus); drive.vendor = Utf8(args.at(L"--vendor")); drive.product = Utf8(args.at(L"--product"));
        drive.serial = Utf8(args.at(L"--serial")); drive.size_bytes = Number(args.at(L"--size"));
        commit = args.contains(L"--confirm"); code = 1;
        const DriveUse use(drive.device, DriveUse::Kind::TakesAway);
        if (use.OtherIsThere()) throw std::runtime_error("DriveEraseSnapshotIsOpen: a snapshot of this drive is open. Close it first.");
        const auto target = OpenDriveForErase(drive, commit, error); if (!target) throw std::runtime_error(error);
        if (!commit) {
            const auto preview = PrepareDriveErase(*target, request, Now()); error = preview.error; done = error.empty();
            out << ",\"containerBytes\":" << Json(preview.container_bytes) << ",\"expiresUnixSeconds\":" << Json(preview.expires_unix) << ",\"confirm\":" << Json(preview.confirm) << ",\"partitions\":[";
            bool first = true;
            for (const auto& p : preview.partitions) {
                out << (first ? "" : ",") << "{\"offsetBytes\":" << Json(p.offset) << ",\"sizeBytes\":" << Json(p.bytes) << ",\"type\":" << Json(p.type) << ",\"name\":" << Json(p.name_utf8) << '}'; first = false; }
            out << ']';
        } else {
            const auto result = ApplyDriveErase(*target, request, Utf8(args.at(L"--confirm")), Now()); error = result.error; done = result.erased;
            out << ",\"oldContentsGone\":" << (result.changed ? "true" : "false") << ",\"windowsInformed\":" << (result.announced ? "true" : "false");
            if (done) {
                out << ",\"offsetBytes\":" << Json(result.container_offset) << ",\"containerBytes\":" << Json(result.container.block_count * 4096)
                    << ",\"containerUuid\":" << Json(result.container.uuid_hex) << ",\"volumes\":[";
                for (const auto& volume : result.container.volumes) out << (&volume == result.container.volumes.data() ? "" : ",") << "{\"uuid\":" << Json(volume.uuid_hex)
                    << ",\"name\":" << Json(volume.name_utf8) << ",\"caseSensitive\":" << (volume.case_sensitive ? "true" : "false") << '}';
                out << ']';
            }
        }
        if (done) code = 0;
    } catch (const std::exception& e) { error = e.what(); }
    std::cout << "{\"schemaVersion\":1,\"operation\":\"drive-erase\",\"stage\":\"" << (commit ? "apply" : "preview") << "\",\"success\":" << (done ? "true" : "false")
        << ",\"error\":" << Json(error) << out.str() << "}\n";
    return code;
}
