#include "DriveErase.h"
#include "NativeVolumeRename.h"
#include "Digest.h"
#include "VolumeGptGeometry.h"
#include "VolumeBytes.h"
#include <charconv>

namespace apfsaccess::rw
{
namespace
{
using namespace volume_image;
using Guid = std::array<unsigned char, 16>; // As text order: 7c3457ef-0000-...
constexpr Guid EfiType{0xc1,0x2a,0x73,0x28,0xf8,0x1f,0x11,0xd2,0xba,0x4b,0x00,0xa0,0xc9,0x3e,0xc9,0x3b};
constexpr Guid ApfsType{0x7c,0x34,0x57,0xef,0x00,0x00,0x11,0xaa,0xaa,0x11,0x00,0x30,0x65,0x43,0xec,0xac};
constexpr Guid WindowsType{0xeb,0xd0,0xa0,0xa2,0xb9,0xe5,0x44,0x33,0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7};
constexpr Guid LinuxType{0x0f,0xc6,0x3d,0xaf,0x84,0x83,0x47,0x72,0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4};
constexpr Guid MacType{0x48,0x46,0x53,0x00,0x00,0x00,0x11,0xaa,0xaa,0x11,0x00,0x30,0x65,0x43,0xec,0xac};
constexpr unsigned GuidOrder[] = {3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15};
constexpr std::uint64_t PreviewSeconds = 300, MiB = 1ull << 20, WriteWindow = 4 * MiB;
constexpr std::uint64_t MinimumDrive = 512 * MiB;

void PutGuid(Bytes& b, std::size_t at, const Guid& guid) { for (unsigned i = 0; i < 16; ++i) b.at(at + i) = std::byte(guid[GuidOrder[i]]); }
Guid RandomGuid()
{
    Guid guid; Require(BCryptGenRandom(nullptr, guid.data(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0, "DriveEraseRandomFailed");
    guid[6] = (guid[6] & 0x0f) | 0x40; guid[8] = (guid[8] & 0x3f) | 0x80; return guid;
}
std::string Hex(std::span<const std::byte> bytes)
{
    std::string text; constexpr char digits[] = "0123456789abcdef";
    for (const auto b : bytes) { text += digits[std::to_integer<unsigned>(b) >> 4]; text += digits[std::to_integer<unsigned>(b) & 15]; }
    return text;
}
std::string Hex(const Guid& guid) { return Hex(std::as_bytes(std::span(guid))); }

struct Layout
{
    std::uint64_t sector, sectors, array_sectors, first_usable, last_usable, efi_first, efi_sectors, apfs_first, apfs_sectors;
    std::uint64_t ApfsOffset() const { return apfs_first * sector; }
    std::uint64_t ApfsBlocks() const { return apfs_sectors * sector / Block; }
};
// Where Disk Utility puts them: the EFI partition at sector 40 with 200 MiB, or at
// sector 6 with 300 MiB on drives with 4096-byte sectors; APFS takes the rest.
Layout LayoutOf(const DriveEraseTarget& drive)
{
    Layout l{}; l.sector = drive.SectorBytes(); const auto size = drive.SizeBytes();
    Require(l.sector == 512 || l.sector == 4096, "DriveEraseSectorSizeUnsupported: this drive uses a sector size APFS Access does not support.");
    Require(size % l.sector == 0 && size <= INT64_MAX, "DriveEraseSizeInvalid");
    Require(size >= MinimumDrive, "DriveEraseDriveTooSmall: the drive must have at least 512 MB.");
    l.sectors = size / l.sector; l.array_sectors = 16384 / l.sector;
    l.first_usable = 2 + l.array_sectors; l.last_usable = l.sectors - 2 - l.array_sectors;
    l.efi_first = l.sector == 512 ? 40 : 6; l.efi_sectors = l.sector == 512 ? 409600 : 76800;
    l.apfs_first = l.efi_first + l.efi_sectors;
    const auto step = Block / l.sector; l.apfs_sectors = (l.last_usable + 1 - l.apfs_first) / step * step; return l;
}
Bytes ReadAll(const catalog::RandomAccessSource& source, std::uint64_t offset, std::size_t size)
{ Bytes bytes; Require(source.Read(offset, size, bytes) && bytes.size() == size, "DriveEraseReadFailed: the drive could not be read."); return bytes; }

struct EdgeBytes { Bytes head, tail; }; // The table at each end of the drive.
EdgeBytes ReadEdges(const DriveEraseTarget& drive, const Layout& l)
{
    const auto count = l.array_sectors + 2;
    return {ReadAll(drive, 0, static_cast<std::size_t>(count * l.sector)),
        ReadAll(drive, (l.sectors - count) * l.sector, static_cast<std::size_t>(count * l.sector))};
}
std::vector<DrivePartition> Partitions(const Bytes& head, const Layout& l)
{
    std::vector<DrivePartition> found; const auto header = std::span(head).subspan(static_cast<std::size_t>(l.sector));
    const auto kind = [](const Guid& type) -> std::string {
        return type == ApfsType ? "apfs" : type == EfiType ? "efi" : type == WindowsType ? "windows" : type == LinuxType ? "linux" : type == MacType ? "mac" : "other"; };
    if (catalog::ReadU64LE(header, 0) == 0x5452415020494645ull && !catalog::BootRecordReplacesGpt(head)) {
        for (std::size_t i = 0; i < 128; ++i) {
            const auto entry = std::span(head).subspan(static_cast<std::size_t>(2 * l.sector) + i * 128, 128); Guid type{};
            for (unsigned n = 0; n < 16; ++n) type[GuidOrder[n]] = std::to_integer<unsigned char>(entry[n]);
            const auto first = catalog::ReadU64LE(entry, 32).value(), last = catalog::ReadU64LE(entry, 40).value();
            if (type == Guid{} || first > last || last >= l.sectors) continue;
            std::wstring name; for (std::size_t c = 0; c < 36; ++c) { const auto unit = catalog::ReadU16LE(entry, 56 + c * 2).value(); if (!unit) break; name += static_cast<wchar_t>(unit); }
            const auto wide = static_cast<int>(name.size());
            std::string text(static_cast<std::size_t>(WideCharToMultiByte(CP_UTF8, 0, name.data(), wide, nullptr, 0, nullptr, nullptr)), '\0');
            WideCharToMultiByte(CP_UTF8, 0, name.data(), wide, text.data(), static_cast<int>(text.size()), nullptr, nullptr);
            found.push_back({first * l.sector, (last - first + 1) * l.sector, kind(type), std::move(text)});
        }
    } else if (head[510] == std::byte{0x55} && head[511] == std::byte{0xaa}) {
        for (std::size_t at = 446; at < 510; at += 16) {
            const auto type = std::to_integer<unsigned>(head[at + 4]); const auto flag = std::to_integer<unsigned>(head[at]);
            const std::uint64_t first = catalog::ReadU32LE(head, at + 8).value(), count = catalog::ReadU32LE(head, at + 12).value();
            if (!type || type == 0xee || (flag & 0x7f) || !first || !count || first + count > l.sectors) continue;
            found.push_back({first * l.sector, count * l.sector, type == 0x83 ? "linux" : type == 0xaf ? "mac" : type == 0xef ? "efi" :
                type == 7 || type == 0xb || type == 0xc || type == 0xe || type == 6 ? "windows" : "other", {}});
        }
    }
    return found;
}
std::string Confirmation(const DriveEraseTarget& drive, const DriveEraseRequest& r, const EdgeBytes& edges, std::uint64_t expires)
{
    Bytes seen; const auto text = [&](std::string_view s) { digest::Number(seen, s.size()); for (const auto c : s) seen.push_back(std::byte(static_cast<unsigned char>(c))); };
    text("drive-erase-v1"); text(drive.Identity());
    for (const auto n : {drive.SizeBytes(), static_cast<std::uint64_t>(drive.SectorBytes()), expires, static_cast<std::uint64_t>(r.volumes.size())}) digest::Number(seen, n);
    for (const auto& volume : r.volumes) { text(volume.name_utf8); digest::Number(seen, volume.case_sensitive); }
    seen.insert(seen.end(), edges.head.begin(), edges.head.end()); seen.insert(seen.end(), edges.tail.begin(), edges.tail.end());
    return std::to_string(expires) + "-" + Hex(digest::Sha256(seen));
}
void Check(const DriveEraseTarget& drive, const DriveEraseRequest& r)
{
    Require(!r.volumes.empty(), "DriveEraseVolumeMissing: name at least one volume.");
    for (const auto& volume : r.volumes) Require(ValidNativeVolumeLabel(volume.name_utf8), "DriveEraseNameInvalid: this name cannot be used for an APFS volume.");
    Require(drive.Current(), "DriveEraseDriveChanged: the drive was unplugged or changed.");
}

// The empty FAT32 file system of the EFI partition: its first blocks up to and
// including the root directory. Everything after that is free space.
Bytes EfiFileSystem(const Layout& l, std::uint32_t serial)
{
    constexpr std::uint64_t reserved = 32; const auto s = l.sector, total = l.efi_sectors;
    std::uint64_t fat = 1; // One sector per cluster; the table needs four bytes for each and two more.
    while ((total - reserved - 2 * fat + 2) * 4 > fat * s) ++fat;
    const auto clusters = total - reserved - 2 * fat; Require(clusters >= 65525, "DriveEraseEfiLayoutInvalid");
    Bytes fs(static_cast<std::size_t>((reserved + 2 * fat + 1) * s));
    const auto text = [&](std::size_t at, std::string_view value) { for (const auto c : value) fs.at(at++) = std::byte(static_cast<unsigned char>(c)); };
    for (const std::size_t copy : {0, 6}) {
        const auto at = static_cast<std::size_t>(copy * s);
        Put(fs, at, 0x9058eb, 3); text(at + 3, "BSD  4.4"); Put(fs, at + 11, s, 2); Put(fs, at + 13, 1, 1); Put(fs, at + 14, reserved, 2); Put(fs, at + 16, 2, 1);
        Put(fs, at + 21, 0xf8, 1); Put(fs, at + 24, 32, 2); Put(fs, at + 26, 16, 2); Put(fs, at + 28, l.efi_first, 4); Put(fs, at + 32, total, 4);
        Put(fs, at + 36, fat, 4); Put(fs, at + 44, 2, 4); Put(fs, at + 48, 1, 2); Put(fs, at + 50, 6, 2); Put(fs, at + 64, 0x80, 1); Put(fs, at + 66, 0x29, 1);
        Put(fs, at + 67, serial, 4); text(at + 71, "EFI        "); text(at + 82, "FAT32   "); Put(fs, at + 510, 0xaa55, 2);
        const auto info = at + static_cast<std::size_t>(s);
        Put(fs, info, 0x41615252, 4); Put(fs, info + 484, 0x61417272, 4); Put(fs, info + 488, clusters - 1, 4); Put(fs, info + 492, 3, 4); Put(fs, info + 508, 0xaa550000, 4);
    }
    for (std::uint64_t copy = 0; copy < 2; ++copy) {
        const auto at = static_cast<std::size_t>((reserved + copy * fat) * s);
        Put(fs, at, 0x0ffffff8, 4); Put(fs, at + 4, 0x0fffffff, 4); Put(fs, at + 8, 0x0fffffff, 4);
    }
    const auto root = static_cast<std::size_t>((reserved + 2 * fat) * s); text(root, "EFI        "); Put(fs, root + 11, 0x08, 1); return fs;
}
// The new container; everything that can be wrong with the request shows here, before any write.
FreshContainer NewContainer(const Layout& l, const DriveEraseRequest& r, std::uint64_t now, std::vector<DriveWrite>& writes)
{
    FreshContainer c; c.block_count = l.ApfsBlocks(); c.uuid_hex = Hex(RandomGuid()); c.volumes = r.volumes; c.created_ns = now * 1000000000ull;
    for (auto& volume : c.volumes) volume.uuid_hex = Hex(RandomGuid());
    std::string error; if (!BuildFreshContainer(c, writes, error)) throw std::runtime_error(error == "FreshContainerTooManyVolumes" ?
        "DriveEraseTooManyVolumes: this drive is too small for so many volumes." : error);
    return c;
}
struct Table { Bytes boot_record, primary, backup; }; // primary: header, then entries; backup: entries, then header
Table NewTable(const Layout& l)
{
    const auto s = static_cast<std::size_t>(l.sector); const auto last = l.sectors - 1; Bytes entries(16384);
    const auto entry = [&](std::size_t at, const Guid& type, std::uint64_t first, std::uint64_t count, std::wstring_view name) {
        PutGuid(entries, at, type); PutGuid(entries, at + 16, RandomGuid()); Put(entries, at + 32, first); Put(entries, at + 40, first + count - 1);
        for (std::size_t i = 0; i < name.size(); ++i) Put(entries, at + 56 + i * 2, name[i], 2); };
    entry(0, EfiType, l.efi_first, l.efi_sectors, L"EFI System Partition"); entry(128, ApfsType, l.apfs_first, l.apfs_sectors, L"");
    const auto disk = RandomGuid();
    const auto header = [&](std::uint64_t here, std::uint64_t other, std::uint64_t array) {
        Bytes h(s); Put(h, 0, 0x5452415020494645ull); Put(h, 8, 0x10000, 4); Put(h, 12, 92, 4); Put(h, 24, here); Put(h, 32, other); Put(h, 40, l.first_usable); Put(h, 48, l.last_usable);
        PutGuid(h, 56, disk); Put(h, 72, array); Put(h, 80, 128, 4); Put(h, 84, 128, 4); Put(h, 88, volume_geometry::Crc32(entries), 4);
        Put(h, 16, volume_geometry::Crc32(std::span(h).first(92)), 4); return h; };
    Table t; t.primary = header(1, last, 2); t.primary.insert(t.primary.end(), entries.begin(), entries.end());
    const auto end = header(last, 1, last - l.array_sectors); t.backup = entries; t.backup.insert(t.backup.end(), end.begin(), end.end());
    t.boot_record.resize(s); Put(t.boot_record, 447, 0x000200, 3); Put(t.boot_record, 450, 0xee, 1); Put(t.boot_record, 451, 0xffffff, 3);
    Put(t.boot_record, 454, 1, 4); Put(t.boot_record, 458, (std::min<std::uint64_t>)(last, UINT32_MAX), 4); Put(t.boot_record, 510, 0xaa55, 2); return t;
}
class Writer
{
public:
    Writer(DriveEraseTarget& drive) : drive_(drive) {}
    void Write(std::uint64_t offset, std::span<const std::byte> bytes)
    {
        for (std::size_t at = 0; at < bytes.size(); at += WriteWindow) {
            const auto part = bytes.subspan(at, (std::min)(static_cast<std::size_t>(WriteWindow), bytes.size() - at));
            Require(drive_.Current() && drive_.Write(offset + at, part), "DriveEraseWriteFailed: the drive could not be written.");
            written_.push_back({offset + at, {part.size(), digest::Sha256(part)}});
        }
    }
    // Everything since the last call is on the drive and reads back as written.
    void Settle()
    {
        Require(drive_.Flush() && drive_.Current(), "DriveEraseFlushFailed: the drive did not store the changes.");
        for (const auto& [offset, content] : written_)
            Require(digest::Sha256(ReadAll(drive_, offset, content.first)) == content.second, "DriveEraseReadbackMismatch: the drive did not store the changes correctly. It may be damaged.");
        written_.clear();
    }
private:
    DriveEraseTarget& drive_;
    std::vector<std::pair<std::uint64_t, std::pair<std::size_t, digest::Digest>>> written_;
};
}
DriveErasePreview PrepareDriveErase(const DriveEraseTarget& drive, const DriveEraseRequest& r, std::uint64_t now)
{
    DriveErasePreview preview;
    try {
        Check(drive, r); const auto l = LayoutOf(drive); const auto edges = ReadEdges(drive, l);
        preview.partitions = Partitions(edges.head, l); preview.container_bytes = l.ApfsBlocks() * Block;
        std::vector<DriveWrite> writes; (void)NewContainer(l, r, now, writes);
        preview.expires_unix = now + PreviewSeconds; preview.confirm = Confirmation(drive, r, edges, preview.expires_unix);
        Require(drive.Current(), "DriveEraseDriveChanged: the drive was unplugged or changed.");
    } catch (const std::exception& e) { preview = {}; preview.error = e.what(); }
    return preview;
}
DriveEraseResult ApplyDriveErase(DriveEraseTarget& drive, const DriveEraseRequest& r, std::string_view confirm, std::uint64_t now)
{
    DriveEraseResult result;
    try {
        Check(drive, r); const auto l = LayoutOf(drive); std::uint64_t expires = 0;
        const auto parsed = std::from_chars(confirm.data(), confirm.data() + confirm.size(), expires);
        Require(parsed.ec == std::errc{} && expires >= now && expires <= now + PreviewSeconds, "DriveEraseConfirmationExpired: the preview is too old. Look at the drive again first.");
        Require(Confirmation(drive, r, ReadEdges(drive, l), expires) == confirm, "DriveEraseConfirmationMismatch: the drive is not what the preview showed. Look at it again first.");
        // Everything that can fail without the drive is done before the first write.
        std::vector<DriveWrite> container; result.container = NewContainer(l, r, now, container);
        const auto table = NewTable(l); const auto serial = RandomGuid();
        auto efi = EfiFileSystem(l, serial[0] | serial[1] << 8 | serial[2] << 16 | static_cast<std::uint32_t>(serial[3]) << 24);
        result.container_offset = l.ApfsOffset();
        Writer writer(drive); const Bytes blank(static_cast<std::size_t>(MiB));
        // The boot record and first table first: the old drive stops counting in one step.
        result.changed = true;
        writer.Write(0, std::span(blank).first(static_cast<std::size_t>(l.efi_first * l.sector)));
        writer.Write(drive.SizeBytes() - MiB, blank); writer.Settle();
        writer.Write(l.ApfsOffset(), std::span(blank).first(Block)); writer.Settle();
        writer.Write(l.efi_first * l.sector, efi);
        const auto first_block = std::move(container.back()); container.pop_back();
        for (const auto& write : container) writer.Write(l.ApfsOffset() + write.offset, write.bytes);
        writer.Settle(); writer.Write(l.ApfsOffset(), first_block.bytes); writer.Settle();
        writer.Write((l.sectors - 1 - l.array_sectors) * l.sector, table.backup); writer.Settle();
        writer.Write(l.sector, table.primary); writer.Settle();
        writer.Write(0, table.boot_record); writer.Settle();
        result.erased = true; result.announced = drive.AnnounceNewTable();
    } catch (const std::exception& e) { result.error = e.what(); }
    return result;
}
}
