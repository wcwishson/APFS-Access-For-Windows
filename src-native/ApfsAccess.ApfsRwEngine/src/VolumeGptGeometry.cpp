#include "VolumeGptGeometry.h"
#include "Digest.h"
#include <algorithm>
#include <zlib.h>
#include <array>
#include <optional>
#include <set>

namespace apfsaccess::rw::volume_geometry
{
namespace
{
using digest::Need;
std::uint64_t N(std::span<const std::byte> b, std::size_t at)
{ const auto value = catalog::ReadU64LE(b, at); Need(value.has_value(), "VolumeGptTruncated"); return *value; }
std::uint32_t D(std::span<const std::byte> b, std::size_t at)
{ const auto value = catalog::ReadU32LE(b, at); Need(value.has_value(), "VolumeGptTruncated"); return *value; }
void Put(Bytes& b, std::size_t at, std::uint64_t value, unsigned size = 8)
{ Need(at <= b.size() && size <= b.size() - at, "VolumeGptBounds"); for (unsigned i = 0; i < size; ++i) b[at + i] = std::byte(value >> (8 * i)); }
bool Zero(std::span<const std::byte> bytes)
{ return std::all_of(bytes.begin(), bytes.end(), [](auto b) { return b == std::byte{}; }); }
std::array<std::byte, 16> Guid(std::span<const std::byte> bytes, std::size_t at)
{
    Need(at <= bytes.size() && bytes.size() - at >= 16, "VolumeGptGuidBounds");
    constexpr unsigned order[] = {3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15}; std::array<std::byte,16> out{};
    for (unsigned i = 0; i < 16; ++i) out[i] = bytes[at + order[i]]; return out;
}
struct Header { std::uint64_t first, last, array_lba; std::uint32_t count, entry_bytes; };
bool ValidHeader(const Bytes& bytes)
{
    if (bytes.size() < 92 || N(bytes,0) != 0x5452415020494645ull || D(bytes,12) < 92 || D(bytes,12) > bytes.size()) return false;
    auto crc = Bytes(bytes.begin(), bytes.begin() + D(bytes,12)); Put(crc,16,0,4); return Crc32(crc) == D(bytes,16);
}
void HeaderChecksum(Bytes& header, const Bytes& array, std::uint64_t count)
{ Put(header,88,Crc32(std::span(array).first(static_cast<std::size_t>(count))),4); Put(header,16,0,4); Put(header,16,Crc32(std::span(header).first(92)),4); }
void ExactRead(const catalog::RandomAccessSource& source, std::uint64_t offset, std::size_t size, Bytes& out)
{ Need(source.Read(offset,size,out) && out.size() == size, "VolumeGptReadFailed"); }
}
std::uint32_t Crc32(std::span<const std::byte> bytes)
{ return static_cast<std::uint32_t>(crc32_z(0, reinterpret_cast<const Bytef*>(bytes.data()), bytes.size())); }
namespace
{
struct TableCopy { Header h; Bytes header, array; std::uint64_t other = 0; };
std::optional<TableCopy> ReadCopy(const catalog::RandomAccessSource& disk, std::uint32_t sector, std::uint64_t lba)
{
    TableCopy c; const auto sectors = disk.SizeBytes() / sector;
    if (!disk.Read(lba * sector, sector, c.header) || c.header.size() != sector || !ValidHeader(c.header) || D(c.header, 8) != 0x10000 || D(c.header, 12) != 92 || N(c.header, 24) != lba) return {};
    c.h = {N(c.header, 40), N(c.header, 48), N(c.header, 72), D(c.header, 80), D(c.header, 84)}; c.other = N(c.header, 32);
    if (c.h.first > c.h.last || c.h.last >= sectors || c.h.count < 128 || c.h.count > 4096 || c.h.entry_bytes != 128) return {};
    const auto bytes = std::uint64_t(c.h.count) * 128, size = (bytes + sector - 1) / sector * sector;
    if (c.h.array_lba < 2 || c.h.array_lba >= sectors || size / sector > sectors - c.h.array_lba || (c.h.array_lba <= c.h.last && c.h.array_lba + size / sector > c.h.first)) return {};
    if (!disk.Read(c.h.array_lba * sector, static_cast<std::size_t>(size), c.array) || c.array.size() != size || Crc32(std::span(c.array).first(static_cast<std::size_t>(bytes))) != D(c.header, 88)) return {};
    return c;
}
}
PartitionPlan PlanPartition(const catalog::RandomAccessSource& disk, const PartitionPlace& place, std::uint64_t length)
{
    const auto sector = place.sector_bytes; Need((sector == 512 || sector == 4096) && disk.SizeBytes() % sector == 0 && disk.SizeBytes() / sector > 128 && place.start_bytes % sector == 0, "VolumeGptResizeScopeInvalid");
    const auto end = disk.SizeBytes() / sector - 1; Bytes mbr; ExactRead(disk, 0, sector, mbr);
    Need(mbr[510] == std::byte{0x55} && mbr[511] == std::byte{0xaa} && mbr[450] == std::byte{0xee} && D(mbr, 454) == 1 && Zero(std::span(mbr).subspan(462, 48)), "VolumeGptProtectiveMbrRequired");
    const auto primary = ReadCopy(disk, sector, 1), backup = ReadCopy(disk, sector, end); Need(primary || backup, "VolumeGptUnreadable");
    const auto& base = primary ? *primary : *backup; const auto& h = base.h; const auto bytes = std::size_t(h.count) * 128; const auto array_sectors = base.array.size() / sector;
    Need(!place.disk_guid || Guid(base.header, 56) == *place.disk_guid, "VolumeGptDiskMismatch");
    constexpr std::array<std::byte,16> apfs_type{std::byte{0x7c},std::byte{0x34},std::byte{0x57},std::byte{0xef},std::byte{0},std::byte{0},std::byte{0x11},std::byte{0xaa},
        std::byte{0xaa},std::byte{0x11},std::byte{0},std::byte{0x30},std::byte{0x65},std::byte{0x43},std::byte{0xec},std::byte{0xac}};
    std::set<std::array<std::byte,16>> ids; std::vector<std::pair<std::uint64_t,std::uint64_t>> ranges; std::size_t selected = SIZE_MAX;
    for (std::size_t i = 0; i < h.count; ++i) {
        const auto entry = std::span(base.array).subspan(i * 128, 128); const auto type = Guid(entry, 0), id = Guid(entry, 16); if (Zero(type)) continue;
        const auto first = N(entry, 32), last = N(entry, 40); Need(!Zero(id) && ids.insert(id).second && first >= h.first && first <= last && last <= h.last, "VolumeGptPartitionCensusInvalid");
        ranges.emplace_back(first, last);
        if (first * sector == place.start_bytes) { Need(type == apfs_type && (!place.partition_guid || id == *place.partition_guid), "VolumeGptSelectedPartitionMismatch"); selected = i; } }
    Need(selected != SIZE_MAX, "VolumeGptSelectedPartitionMissing"); std::sort(ranges.begin(), ranges.end());
    for (std::size_t i = 1; i < ranges.size(); ++i) Need(ranges[i - 1].second < ranges[i].first, "VolumeGptOriginalPartitionsOverlap");
    // The copies may differ in what this function writes, and in nothing else.
    if (primary && backup) { auto a = primary->array, b = backup->array; Put(a, selected * 128 + 40, 0); Put(b, selected * 128 + 40, 0);
        Need(a == b && primary->h.first == backup->h.first && Guid(primary->header, 56) == Guid(backup->header, 56), "VolumeGptCopiesDisagree"); }
    const bool at_end = primary ? primary->other == end : true; const auto usable = at_end ? h.last : end - array_sectors - 1;
    Need(usable >= ranges.back().second && usable + array_sectors < end, "VolumeGptArrayInvalid");
    const auto first = place.start_bytes / sector; const auto next = std::upper_bound(ranges.begin(), ranges.end(), std::pair{first, UINT64_MAX});
    PartitionPlan plan; plan.length_bytes = (N(base.array, selected * 128 + 40) - first + 1) * sector; plan.most_bytes = ((next == ranges.end() ? usable : next->first - 1) - first + 1) * sector / 4096 * 4096;
    if (!length) return plan;
    Need(length % 4096 == 0 && length >= 1048576 && length <= plan.most_bytes, "VolumeGptTargetBeyondUsableSpace");
    auto array = base.array; Put(array, selected * 128 + 40, first + length / sector - 1);
    const auto header = [&](std::uint64_t here, std::uint64_t other, std::uint64_t array_lba) {
        auto b = base.header; Put(b, 24, here); Put(b, 32, other); Put(b, 48, usable); Put(b, 72, array_lba); HeaderChecksum(b, array, bytes); return b; };
    const auto first_array = primary ? h.array_lba : 2, last_array = backup ? backup->h.array_lba : end - array_sectors;
    Need(first_array + array_sectors <= h.first && last_array > usable && last_array + array_sectors <= end, "VolumeGptArrayInvalid");
    const auto change = [&](std::uint64_t lba, const Bytes& now) {
        Bytes old; ExactRead(disk, lba * sector, now.size(), old);
        for (std::size_t at = 0; at < now.size(); at += sector) {
            Bytes before(old.begin() + at, old.begin() + at + sector), after(now.begin() + at, now.begin() + at + sector);
            if (before != after) plan.writes.push_back({lba * sector + at, std::move(before), std::move(after)}); } };
    const auto write_primary = [&] { change(first_array, array); change(1, header(1, end, first_array)); }; const auto write_backup = [&] { change(last_array, array); change(end, header(end, 1, last_array)); };
    if (primary) { write_backup(); write_primary(); } else { write_primary(); write_backup(); } // The whole copy is the last to change.
    return plan;
}
void PublishPartition(const PartitionPlan& plan, const std::function<bool(std::uint64_t, std::span<const std::byte>)>& write, const std::function<bool()>& flush, const catalog::RandomAccessSource& disk)
{
    Bytes now; for (const auto& w : plan.writes) { ExactRead(disk, w.offset, w.before.size(), now); Need(now == w.before, "VolumeGptOriginalOrNeighborChanged"); }
    for (const auto& w : plan.writes) { Need(write(w.offset, w.after), "VolumeGptWriteFailed"); Need(flush(), "VolumeGptFlushFailed"); ExactRead(disk, w.offset, w.after.size(), now);
        Need(now == w.after, "VolumeGptReadbackFailed"); }
}
}
