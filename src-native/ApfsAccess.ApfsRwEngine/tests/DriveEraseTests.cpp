// Erasing a whole drive, on drives held in memory. No disk is opened here.
#include "ApfsContainerCatalog.h"
#include "DriveErase.h"
#include "../src/VolumePhysicalHostDisks.h"
#include <winioctl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>

using namespace apfsaccess;
using namespace apfsaccess::rw;
namespace {
constexpr std::uint64_t GiB = 1ull << 30, Page = 4096, Now = 1766400000;
using Bytes = std::vector<std::byte>;
unsigned checks = 0;
void Check(bool ok, const std::string& what) { ++checks; if (!ok) throw std::runtime_error(what); }
void Pass(const char* what) { std::cout << "PASS " << what << '\n'; }
// Keeps the pages that were written. Unwritten ones read as `filler`: old contents.
struct Drive final : DriveEraseTarget
{
    std::uint64_t size; std::uint32_t sector; std::byte filler{};
    std::map<std::uint64_t, Bytes> pages; std::string identity = "drive-a"; bool present = true, announce = true;
    std::uint64_t writes = 0, written = 0, reads = 0; std::optional<std::uint64_t> fail_at, corrupt_at;
    Drive(std::uint64_t bytes, std::uint32_t sector_bytes = 512) : size(bytes), sector(sector_bytes) {}
    std::uint64_t SizeBytes() const override { return size; }
    std::uint32_t SectorBytes() const override { return sector; }
    std::string Identity() const override { return identity; }
    bool Current() const override { return present; }
    bool Read(std::uint64_t at, std::size_t count, Bytes& out) const override
    {
        if (at > size || count > size - at || at % sector || count % sector) return false; out.assign(count, filler);
        for (std::size_t done = 0; done < count;) {
            const auto offset = at + done, inside = offset % Page, part = (std::min<std::uint64_t>)(Page - inside, count - done);
            if (const auto page = pages.find(offset / Page); page != pages.end()) std::copy_n(page->second.begin() + inside, part, out.begin() + done);
            done += static_cast<std::size_t>(part);
        }
        return true;
    }
    void Store(std::uint64_t at, std::span<const std::byte> bytes)
    {
        for (std::size_t done = 0; done < bytes.size();) {
            const auto offset = at + done, inside = offset % Page, part = (std::min<std::uint64_t>)(Page - inside, bytes.size() - done);
            auto& page = pages.try_emplace(offset / Page, Page, filler).first->second;
            std::copy_n(bytes.begin() + done, part, page.begin() + inside); done += static_cast<std::size_t>(part);
        }
    }
    bool Write(std::uint64_t at, std::span<const std::byte> bytes) override
    {
        Check(at <= size && bytes.size() <= size - at && at % sector == 0 && bytes.size() % sector == 0 && !bytes.empty(), "writes are whole sectors on the drive");
        const auto index = writes++;
        if (fail_at && index >= *fail_at) { if (index == *fail_at) Store(at, bytes.first(bytes.size() / sector / 2 * sector)); return false; } // Power went mid-write.
        Store(at, bytes); written += bytes.size();
        if (corrupt_at == index) pages.at(at / Page)[at % Page] ^= std::byte{1};
        return true;
    }
    bool Flush() override { return !fail_at || writes <= *fail_at; }
    bool AnnounceNewTable() override { return announce; }
};
struct Window final : catalog::RandomAccessSource
{
    const Drive& drive; std::uint64_t base, size;
    Window(const Drive& d, std::uint64_t b, std::uint64_t s) : drive(d), base(b), size(s) {}
    std::uint64_t SizeBytes() const override { return size; }
    bool Read(std::uint64_t at, std::size_t count, Bytes& out) const override
    {
        if (at > size || count > size - at) return false; const auto begin = at / Page * Page, end = (std::min)((at + count + Page - 1) / Page * Page, size);
        Bytes bytes; if (!drive.Read(base + begin, static_cast<std::size_t>(end - begin), bytes)) return false;
        out.assign(bytes.begin() + (at - begin), bytes.begin() + (at - begin) + count); return true;
    }
};
DriveEraseRequest Named(std::string name, bool case_sensitive = false, unsigned more = 0)
{
    DriveEraseRequest r; r.volumes.push_back({std::move(name), case_sensitive, {}});
    for (unsigned i = 1; i <= more; ++i) r.volumes.push_back({"Volume " + std::to_string(i), i % 2 == 1, {}});
    return r;
}
DriveEraseResult Erase(Drive& drive, const DriveEraseRequest& request = Named("New Drive"))
{
    const auto preview = PrepareDriveErase(drive, request, Now); Check(preview.error.empty() && preview.container_bytes, "preview: " + preview.error);
    Check(!drive.writes, "a preview writes nothing"); return ApplyDriveErase(drive, request, preview.confirm, Now + 10);
}
bool HasTable(const Drive& drive)
{
    Bytes head; Check(drive.Read(0, 2 * drive.sector, head), "table reads");
    return head[510] == std::byte{0x55} && catalog::ReadU64LE(head, drive.sector) == 0x5452415020494645ull;
}
void Verify(const Drive& drive, const DriveEraseResult& result, const DriveEraseRequest& request)
{
    const auto preview = PrepareDriveErase(drive, request, Now); Check(preview.error.empty() && preview.partitions.size() == 2, "both partitions listed");
    const auto &efi = preview.partitions[0], &apfs = preview.partitions[1];
    Check(efi.type == "efi" && efi.name_utf8 == "EFI System Partition" && efi.offset == (drive.sector == 512 ? 20480 : 24576) &&
        efi.bytes == (drive.sector == 512 ? 209715200 : 314572800), "EFI partition as Disk Utility makes it");
    const auto& made = result.container;
    Check(apfs.type == "apfs" && apfs.offset == efi.offset + efi.bytes && apfs.offset == result.container_offset && apfs.bytes == made.block_count * Page &&
        drive.size - apfs.offset - apfs.bytes < 64 * 1024, "APFS takes the rest of the drive");
    const Window container(drive, apfs.offset, apfs.bytes); std::string error; const auto cp = catalog::LoadAppleCheckpointView(container, 0, apfs.bytes, error);
    Check(cp.has_value(), "the new container opens: " + error); const auto& nx = cp->container.superblock;
    Check(nx.uuid_hex == made.uuid_hex && nx.block_count == made.block_count && cp->volumes.size() == request.volumes.size(), "one container with every asked volume");
    for (std::size_t i = 0; i < cp->volumes.size(); ++i) {
        const auto& found = cp->volumes[i].superblock; const auto& asked = request.volumes[i];
        Check(found.uuid_hex == made.volumes[i].uuid_hex && found.name_utf8 == asked.name_utf8 && bool(found.incompatible_features & 1) != asked.case_sensitive, "volume as asked");
    }
    if (drive.sector != 512) return; // The whole-drive reader knows 512-byte sectors only.
    catalog::ApfsContainerCatalog whole; catalog::ApfsSharedSpaceProjection space;
    const bool loads = catalog::ApfsContainerCatalog::TryLoadImage(Window(drive, 0, drive.size), "d", "d", whole, error, catalog::CatalogLoadPolicy::StrictApple);
    Check(loads, "the app's own reader opens the drive: " + error);
    Check(whole.Containers().size() == 1 && whole.Containers()[0].container_uuid_hex == made.uuid_hex && whole.Containers()[0].volumes.size() == request.volumes.size(), "the app lists the volumes");
    for (const auto& volume : whole.Containers()[0].volumes) Check(volume.read_support == catalog::VolumeReadSupport::Ordinary, "the app reads the volume");
    const bool projects = whole.TryProjectSharedSpace(made.uuid_hex, space, error); Check(projects, "free space: " + error);
}
void Sizes()
{
    for (const auto& [size, sector] : std::vector<std::pair<std::uint64_t, std::uint32_t>>{{512ull << 20, 512}, {512ull << 20, 4096}, {8 * GiB, 512}, {8 * GiB, 4096}, {119 * GiB + 7 * 512, 512},
            {1863 * GiB, 512}, {4000787030016ull, 512}, {4000787030016ull, 4096}, {8001563222016ull, 512}, {12000138625024ull, 4096}, {18000207937536ull, 512}})
        for (const unsigned more : {0u, 2u}) {
            if (more && size < 2 * GiB) continue;
            Drive drive(size, sector); drive.filler = std::byte{0xa5}; const auto request = Named("Fotos \xc3\xbc", sector == 4096, more);
            const auto result = Erase(drive, request); Check(result.erased && result.changed && result.announced && result.error.empty(), "erased: " + result.error); Verify(drive, result, request);
            std::cout << "size " << size / GiB << " GiB, volumes " << more + 1 << ", written " << drive.written / (1 << 20) << " MiB in " << drive.writes << " writes\n";
            Check(drive.written < 64ull << 20, "metadata only");
        }
    Pass("drives from 512 MiB to 18 TB");
}
void OldContents()
{
    Drive drive(4 * GiB); const auto first = Erase(drive); drive.writes = 0; const auto again = Erase(drive, Named("Second", true));
    Check(first.erased && again.erased && first.container.uuid_hex != again.container.uuid_hex, "an APFS drive erases again"); Verify(drive, again, Named("Second", true));
    Drive mbr(4 * GiB); Bytes boot(512); boot[446 + 4] = std::byte{7}; boot[446 + 9] = std::byte{8}; boot[446 + 14] = std::byte{16}; boot[510] = std::byte{0x55}; boot[511] = std::byte{0xaa}; mbr.Store(0, boot);
    const auto preview = PrepareDriveErase(mbr, Named("X"), Now);
    Check(preview.partitions.size() == 1 && preview.partitions[0].type == "windows" && preview.partitions[0].offset == 1048576 && preview.partitions[0].bytes == 536870912, "old Windows table is shown");
    Drive reused(4 * GiB); Check(Erase(reused).erased, "erased as APFS"); reused.Store(0, boot); const auto over = PrepareDriveErase(reused, Named("X"), Now);
    Check(over.partitions.size() == 1 && over.partitions[0].type == "windows", "a new boot record counts, not the GUID table left behind it");
    Drive silent(4 * GiB); silent.announce = false; const auto result = Erase(silent); Check(result.erased && !result.announced, "Windows was not told, the drive is still finished");
    Pass("previous contents");
}
void Refusals()
{
    const auto refused = [](Drive& drive, const DriveEraseRequest& r, const std::string& code) {
        const auto p = PrepareDriveErase(drive, r, Now); Check(p.error.starts_with(code) && p.confirm.empty() && !drive.writes, "refused before any write: " + p.error); };
    Drive tiny(256ull << 20); refused(tiny, Named("X"), "DriveEraseDriveTooSmall"); Drive odd(4 * GiB, 1024); refused(odd, Named("X"), "DriveEraseSectorSizeUnsupported");
    Drive drive(4 * GiB); refused(drive, Named(""), "DriveEraseNameInvalid"); refused(drive, Named(std::string(300, 'x')), "DriveEraseNameInvalid");
    refused(drive, Named("\xff"), "DriveEraseNameInvalid"); refused(drive, {}, "DriveEraseVolumeMissing"); refused(drive, Named("X", false, 8), "DriveEraseTooManyVolumes");
    const auto request = Named("X", false, 1); const auto confirm = PrepareDriveErase(drive, request, Now).confirm;
    const auto apply = [&](const DriveEraseRequest& r, std::string_view token, std::uint64_t now, const std::string& code) {
        const auto result = ApplyDriveErase(drive, r, token, now); Check(!result.erased && !result.changed && !drive.writes && result.error.starts_with(code), "apply refused before any write: " + result.error); };
    apply(request, confirm, Now + 301, "DriveEraseConfirmationExpired"); apply(request, "", Now, "DriveEraseConfirmationExpired");
    apply(Named("Y", false, 1), confirm, Now, "DriveEraseConfirmationMismatch"); apply(Named("X", true, 1), confirm, Now, "DriveEraseConfirmationMismatch");
    apply(request, confirm.substr(0, confirm.size() - 1), Now, "DriveEraseConfirmationMismatch");
    apply(Named("X"), confirm, Now, "DriveEraseConfirmationMismatch"); drive.identity = "drive-b"; apply(request, confirm, Now, "DriveEraseConfirmationMismatch"); drive.identity = "drive-a";
    drive.Store(1024, Bytes(512, std::byte{1})); apply(request, confirm, Now, "DriveEraseConfirmationMismatch"); drive.pages.clear();
    drive.present = false; apply(request, confirm, Now, "DriveEraseDriveChanged");
    std::string error; DriveEraseSelection nothing; nothing.device = L"D:\\disk.img"; Check(!OpenDriveForErase(nothing, false, error) && error.starts_with("DriveEraseDriveMissing"), "only a whole physical drive can be named");
    Pass("refusals");
}
void Containers()
{
    const auto id = [](char c) { return std::string(32, c); };
    const auto build = [](const FreshContainer& c, std::string& error) {
        std::vector<DriveWrite> writes; const bool ok = BuildFreshContainer(c, writes, error); Check(ok == error.empty() && ok != writes.empty(), "a container is whole or absent");
        if (ok) {
            Check(writes.back().offset == 0, "block zero comes last"); Drive image(c.block_count * Page); for (const auto& w : writes) image.Store(w.offset, w.bytes);
            const bool opens = catalog::LoadAppleCheckpointView(Window(image, 0, image.size), 0, image.size, error).has_value();
            Check(opens, std::to_string(c.block_count) + " blocks open: " + error);
        }
        return ok; };
    std::string error; FreshContainer c{16384, id('1'), {{"A", false, id('2')}}, Now * 1000000000ull};
    for (const std::uint64_t blocks : {16384ull, 33280ull, 262144ull}) { c.block_count = blocks; const bool ok = build(c, error); Check(ok, "small container: " + error); }
    const auto refuse = [&](const char* what, auto edit) { auto bad = c; edit(bad); Check(!build(bad, error), what); };
    refuse("too small", [](auto& b) { b.block_count = 4096; }); refuse("no volume", [](auto& b) { b.volumes.clear(); });
    refuse("container id missing", [](auto& b) { b.uuid_hex.clear(); }); refuse("empty name", [](auto& b) { b.volumes[0].name_utf8.clear(); });
    refuse("same volume id twice", [](auto& b) { b.volumes.push_back(b.volumes[0]); }); refuse("volume id is the container's", [](auto& b) { b.volumes[0].uuid_hex = b.uuid_hex; });
    Pass("containers");
}
void Cuts()
{
    Drive old(4 * GiB); const auto before = Erase(old, Named("Old", false, 1)); Check(before.erased, "drive in use"); old.writes = old.written = 0;
    auto whole = old; const auto finished = Erase(whole, Named("Second")); Check(finished.erased, "reference"); const auto total = whole.writes; unsigned kept = 0, empty = 0;
    for (std::uint64_t cut = 0; cut < total; ++cut) {
        auto drive = old; drive.fail_at = cut; const auto result = Erase(drive, Named("Second"));
        Check(!result.erased && result.changed && !result.error.empty(), "an interrupted erase is never reported as done");
        drive.fail_at.reset(); drive.writes = 0;
        // Only the last write brings a table back, so there is never a table over a half-made drive.
        const bool table = HasTable(drive); Check(!table || cut + 1 == total || cut == 0, "no table while the drive is unfinished: write " + std::to_string(cut));
        table ? ++kept : ++empty;
        catalog::ApfsContainerCatalog seen; std::string error;
        if (catalog::ApfsContainerCatalog::TryLoadImage(Window(drive, 0, drive.size), "d", "d", seen, error, catalog::CatalogLoadPolicy::StrictApple))
            for (const auto& found : seen.Containers())
                // The old one while a table for it is left; the new one once it is complete and only tables follow.
                Check(cut < 2 ? found.container_uuid_hex == before.container.uuid_hex : cut + 3 >= total && found.container_uuid_hex == result.container.uuid_hex, "a whole container or none: write " + std::to_string(cut));
        const auto again = Erase(drive, Named("Third", true, 1)); Check(again.erased, "an interrupted drive erases again: " + again.error); Verify(drive, again, Named("Third", true, 1));
    }
    std::cout << "cuts " << total << ", empty drive after " << empty << ", whole table after " << kept << '\n';
    for (const auto bad : {std::uint64_t{0}, total / 2, total - 1}) {
        auto drive = old; drive.corrupt_at = bad; const auto result = Erase(drive, Named("Second"));
        Check(!result.erased && result.error.starts_with("DriveEraseReadbackMismatch"), "a drive that stores something else is caught: " + result.error);
    }
    Pass("power loss at every write");
}
void HostVolumes()
{
    // Asks for a disk number that does not exist, so no volume is opened for writing or locked.
    std::vector<physical_host::HeldVolume> held; std::string error; const bool ok = physical_host::TakeVolumes(0xfffffff0u, held, error);
    Check(held.empty() && (ok || error.starts_with("DriveEraseVolumesUnknown")), "no volume is taken for another disk"); Pass("volume census");
}
// Sparse files for checkers outside this program: the whole drive, its container and its EFI partition.
void Export(const std::filesystem::path& folder, std::uint64_t mib, std::uint32_t sector, unsigned volumes)
{
    Drive drive(mib << 20, sector); const auto result = Erase(drive, Named("New Drive", false, volumes - 1)); Check(result.erased, result.error);
    const auto save = [&](const wchar_t* name, std::uint64_t base, std::uint64_t size) {
        const auto file = CreateFileW((folder / name).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr); DWORD got = 0; LARGE_INTEGER at{};
        Check(file != INVALID_HANDLE_VALUE && DeviceIoControl(file, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &got, nullptr), "sparse file");
        at.QuadPart = static_cast<LONGLONG>(size); bool ok = SetFilePointerEx(file, at, nullptr, FILE_BEGIN) && SetEndOfFile(file);
        for (const auto& [page, bytes] : drive.pages) if (page * Page >= base && page * Page - base < size) {
            at.QuadPart = static_cast<LONGLONG>(page * Page - base); const auto part = static_cast<DWORD>((std::min)(Page, size - (page * Page - base)));
            ok = ok && SetFilePointerEx(file, at, nullptr, FILE_BEGIN) && WriteFile(file, bytes.data(), part, &got, nullptr); }
        CloseHandle(file); Check(ok, "sparse file written"); };
    save(L"disk.bin", 0, drive.size); save(L"container.img", result.container_offset, result.container.block_count * Page); save(L"efi.bin", sector == 512 ? 20480 : 24576, sector == 512 ? 209715200 : 314572800);
}
}
int wmain(int argc, wchar_t** argv)
{
    try {
        if (argc == 6 && std::wstring_view(argv[1]) == L"--export") { Export(argv[2], std::stoull(argv[3]), static_cast<std::uint32_t>(std::stoul(argv[4])), static_cast<unsigned>(std::stoul(argv[5]))); return 0; }
        Sizes(); Containers(); OldContents(); Refusals(); Cuts(); HostVolumes(); std::cout << "PASS drive erase " << checks << " checks\n"; return 0;
    } catch (const std::exception& e) { std::cerr << "FAIL " << e.what() << '\n'; return 1; }
}
