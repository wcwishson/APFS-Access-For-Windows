// Checking a whole drive, on drives held in memory. No disk is opened here.
// DriveCheckTests [--write DIR]: also saves the undamaged test drives as image files.
// DriveCheckTests --loud: also prints what was found on the damaged ones.
// DriveCheckTests --many COUNT FILE: saves a drive with that many files.
#include "ApfsFormat.h"
#include "ApfsTransactionWriter.h"
#include "DriveCheck.h"
#include "DriveErase.h"
#include "../src/FreshVolumeLayout.h"
#include <windows.h>
#include <winioctl.h>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <unordered_map>

using namespace apfsaccess;
using namespace apfsaccess::rw;
namespace {
using Bytes = std::vector<std::byte>; using U64 = std::uint64_t; using Records = std::vector<catalog::BtreeRecord>;
constexpr U64 Block = 4096, PerChunk = 32768, Xid = 5, Stamp = 1766400000000000000ull;
unsigned checks = 0; bool loud = false;
void Check(bool ok, const std::string& what) { ++checks; if (!ok) throw std::runtime_error(what); }
void Pass(const char* what) { std::cout << "PASS " << what << std::endl; }
U64 Get(const Bytes& b, std::size_t at) { return catalog::ReadU64LE(b, at).value(); }
void Put(Bytes& b, std::size_t at, U64 value, unsigned width = 8) { for (unsigned i = 0; i < width; ++i) b.at(at + i) = std::byte(value >> (8 * i)); }

struct Disk final : catalog::RandomAccessSource // Only the written blocks; the others read as zeros.
{
    U64 blocks = 0; std::unordered_map<U64, Bytes> data; std::set<U64> dead, cut; mutable std::atomic<U64> reads{0}, last{0}; U64 gone_after = ~0ull;
    Disk() = default; Disk(const Disk& d) : blocks(d.blocks), data(d.data) {}
    U64 SizeBytes() const override { return blocks * Block; }
    bool Read(U64 at, std::size_t count, Bytes& out) const override
    {
        if (++reads > gone_after || at > SizeBytes() || count > SizeBytes() - at) return false; out.assign(count, {});
        for (U64 b = at / Block; b * Block < at + count; ++b) {
            if (dead.contains(b)) return false; if (cut.contains(b)) { out.resize(count / 2); return true; }
            if (const auto it = data.find(b); it != data.end()) { const auto from = (std::max)(at, b * Block), to = (std::min)(at + count, (b + 1) * Block); std::copy(it->second.begin() + (from - b * Block), it->second.begin() + (to - b * Block), out.begin() + (from - at)); } }
        return true;
    }
    Bytes& At(U64 b) { auto& x = data[b]; x.resize(Block); return x; }
    void Edit(U64 b, std::size_t at, U64 value, unsigned width = 8) { Put(At(b), at, value, width); Seal(b); }
    void Seal(U64 b) { std::string e; Check(FinalizeAppleObjectChecksum(At(b), e), e); }
    void Save(const std::filesystem::path& path) const // As a sparse file.
    {
        const auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr); DWORD got = 0; LARGE_INTEGER at{}; at.QuadPart = LONGLONG(SizeBytes());
        bool ok = file != INVALID_HANDLE_VALUE && DeviceIoControl(file, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &got, nullptr) && SetFilePointerEx(file, at, nullptr, FILE_BEGIN) && SetEndOfFile(file);
        for (const auto& [b, bytes] : data) { at.QuadPart = LONGLONG(b * Block); ok = ok && SetFilePointerEx(file, at, nullptr, FILE_BEGIN) && WriteFile(file, bytes.data(), DWORD(Block), &got, nullptr); }
        CloseHandle(file); Check(ok, "image saved");
    }
};
Disk Fresh(U64 blocks, unsigned volumes = 1, bool case_sensitive = false)
{
    FreshContainer c; c.block_count = blocks; c.uuid_hex = std::string(31, '0') + '1'; c.created_ns = Stamp;
    for (unsigned i = 0; i < volumes; ++i) c.volumes.push_back({"Test " + std::to_string(i), case_sensitive, std::string(31, '0') + char('2' + i)});
    std::vector<DriveWrite> writes; std::string error; Check(BuildFreshContainer(c, writes, error), error); Disk d; d.blocks = blocks;
    for (const auto& w : writes) for (std::size_t at = 0; at < w.bytes.size(); at += Block) d.data[(w.offset + at) / Block].assign(w.bytes.begin() + at, w.bytes.begin() + at + Block);
    return d;
}

// A drive with one volume that holds every kind of record.
struct World
{
    Disk disk; std::string error; ApfsNamePolicy names = ApfsNamePolicy::FromIncompatibleFeatures(1);
    U64 nx, space, table, queue, super, map, end; Records records, extents; std::vector<U64> nodes, leaves, extent_nodes, map_nodes; std::map<U64, U64> children; U64 files = 0, folders = 0, links = 0, next = 1000, charged = 0; bool scattered = false; // The nodes of a used drive lie in no order.
    std::vector<std::pair<U64, U64>> gaps; // Free places before the end: first block, end.
    void Skip(U64 count) { gaps.emplace_back(end, end + count); end += count; }
    explicit World(U64 blocks) : disk(Fresh(blocks))
    {
        nx = 2; space = 281; const auto sm = disk.At(space); table = Get(sm, 0xa00); const auto objects = Get(disk.At(nx), 0xa0); super = objects + 2; map = super + 1; queue = 282 + 1; end = objects + 8; charged = 5;
        // The fixture's own checkpoint is number 5, so that there is room for older snapshots.
        for (const auto b : {U64{0}, U64{1}, nx, space, U64{282}, queue, U64{284}}) disk.Edit(b, 16, Xid);
        for (const auto b : {U64{0}, nx}) disk.Edit(b, 0x60, Xid + 1);
        fresh_volume::AppendSpecialDirectories(records, false, Stamp, error);
    }
    template <class F, class... A> void Add(Records& to, F encode, A&&... a) { catalog::BtreeRecord r; Check(encode(std::forward<A>(a)..., r, error), error); to.push_back(std::move(r)); }
    static Bytes Text(const std::string& s) { Bytes b; for (const char c : s) b.push_back(std::byte(static_cast<unsigned char>(c))); b.push_back({}); return b; }
    void Name(U64 parent, U64 id, const std::string& name, unsigned type, U64 sibling = 0)
    {
        AppleDirectoryRecord d; d.parent_id = parent; d.file_id = id; d.flags = std::uint16_t(type); d.name_utf8 = name; d.date_added = Stamp; if (sibling) { Bytes s(8); Put(s, 0, sibling); d.extended_fields.push_back({1, 0, s}); }
        catalog::BtreeRecord r; Check(EncodeAppleDirectoryRecord(d, names, r, error), error); records.push_back(std::move(r)); ++children[parent];
    }
    struct Item { U64 id, parent; std::string name; unsigned mode = 0100644, links = 1; U64 size = 0, stored = 0, stream = 0, sparse = 0; bool fork = false; unsigned bsd = 0, flags = 0; bool named = true; };
    void Inode(const Item& i)
    {
        AppleInodeRecord n; n.object_id = i.id; n.parent_id = i.parent; n.private_id = i.stream ? i.stream : i.id; n.mode = std::uint16_t(i.mode); n.children_or_links = int(i.links); n.bsd_flags = i.bsd; n.internal_flags = i.flags; n.create_time = n.modification_time = n.change_time = n.access_time = Stamp;
        n.extended_fields.push_back({4, 0, Text(i.name)}); if (i.stored || i.size) { Bytes d(40); Put(d, 0, i.size); Put(d, 8, i.stored); n.extended_fields.push_back({8, 0, d}); }
        if (i.sparse) { Bytes d(8); Put(d, 0, i.sparse); n.extended_fields.push_back({13, 0x28, d}); n.internal_flags |= 0x200; }
        ApplyAppleInodeAttributeFlags(n, i.fork, false); for (auto& f : n.extended_fields) ApplyAppleXfieldFlags(f); Add(records, EncodeAppleInodeRecord, n);
        if (i.named) Name(i.parent, i.id, i.name, i.mode >> 12);
        if (i.links || i.mode >> 12 == 4 || !i.named) ++(i.mode >> 12 == 4 ? folders : i.mode >> 12 == 10 ? links : files);
    }
    void Refs(U64 id, unsigned n) { Add(records, EncodeAppleDataStreamIdRecord, AppleDataStreamIdRecord{id, n}); }
    void Run(U64 id, U64 logical, U64 block, U64 count) { Add(records, EncodeAppleFileExtentRecord, AppleFileExtentRecord{id, logical, count * Block, block, 0, std::uint32_t(Block)}); }
    U64 Take(U64 id, U64 count, int refs = 1) { const auto at = end; end += count; charged += count; Add(extents, EncodeApplePhysicalExtentRecord, ApplePhysicalExtentRecord{at, count, 1, id, refs}); return at; }
    void File(U64 id, U64 parent, const std::string& name, U64 count) { Inode({id, parent, name, 0100644, 1, count * Block - 100, count * Block}); Refs(id, 1); Run(id, 0, Take(id, count), count); }
    std::vector<U64> Tree(Records r, U64 oid, U64 at, std::uint32_t storage, std::uint32_t subtype, AppleBtreeKeyOrder order, U64 xid, U64* first_oid = nullptr)
    {
        AppleBtreeOptions o; o.block_size = std::uint32_t(Block); o.xid = xid; o.root_object_id = oid; o.root_physical_block = at; o.first_child_physical_block = end; o.first_child_object_id = first_oid ? *first_oid : end;
        o.storage_type = storage; o.subtype = subtype; o.key_order = order; o.tree_flags = (storage ? kAppleBtreePhysical : 0) | fresh_volume::TreeAlignmentFlags(subtype);
        if (order == AppleBtreeKeyOrder::ObjectMap) o.fixed_key_size = o.fixed_value_size = 16;
        if (order == AppleBtreeKeyOrder::SnapshotObjectMap) o.fixed_key_size = 8, o.fixed_value_size = 16;
        AppleSerializedBtree tree; Check(SortAppleBtreeRecords(r, order, error) && SerializeAppleBtree(r, o, tree, error), error); std::vector<U64> out;
        if (scattered && !storage) {
            for (U64 i = 0; i + 1 < tree.objects.size(); ++i) { o.child_object_ids.push_back(o.first_child_object_id + i); o.child_physical_blocks.push_back(end + i); }
            std::shuffle(o.child_physical_blocks.begin(), o.child_physical_blocks.end(), std::mt19937_64(1)); Check(SerializeAppleBtree(r, o, tree, error), error); }
        for (auto& x : tree.objects) { out.push_back(x.location.physical_block); disk.data[out.back()] = std::move(x.bytes); }
        end += out.size() - 1; charged += out.size() - 1; if (first_oid) *first_oid += out.size() - 1; return out;
    }
    catalog::BtreeRecord Mapping(U64 oid, U64 xid, U64 block) { catalog::BtreeRecord r; Check(EncodeAppleOmapRecord({oid, xid, 0, std::uint32_t(Block), block}, r, error), error); return r; }
    void Settle(bool snapshots = false) // Writes the trees and the free space.
    {
        for (auto& r : records) if (Get(r.key, 0) >> 60 == 3 && (Get(r.value, 0x50) >> 12 & 15) == 4) Put(r.value, 0x38, children[Get(r.key, 0) & ((1ull << 60) - 1)], 4);
        U64 oid = 5000; Records maps; const U64 xid = snapshots ? 4 : Xid; nodes = Tree(records, 1025, super + 3, 0, 14, AppleBtreeKeyOrder::FileSystemHashedDirectory, xid, &oid);
        if (snapshots) Snapshots(maps, oid); else extent_nodes = Tree(extents, super + 4, super + 4, catalog::kObjectPhysical, 15, AppleBtreeKeyOrder::PhysicalExtent, Xid);
        for (const auto b : nodes) { maps.push_back(Mapping(Get(disk.At(b), 8), xid, b)); if (!(Get(disk.At(b), 32) >> 16 & 0xffff)) leaves.push_back(b); }
        map_nodes = Tree(maps, super + 2, super + 2, catalog::kObjectPhysical, 11, AppleBtreeKeyOrder::ObjectMap, Xid);
        disk.Edit(map, 16, Xid); auto& s = disk.At(super); Put(s, 16, Xid); Put(s, 0xb0, next); Put(s, 0xb8, files); Put(s, 0xc0, folders); Put(s, 0xc8, links); Put(s, 0x58, charged); disk.Seal(super);
        const auto root = super - 1; disk.data[root] = {}; Tree({Mapping(1024, Xid, super)}, root, root, catalog::kObjectPhysical, 11, AppleBtreeKeyOrder::ObjectMap, Xid);
        for (auto b : {U64{0}, nx}) disk.Edit(b, 0x58, 1'000'000);
        const auto chunks = (disk.blocks + PerChunk - 1) / PerChunk; Bytes pool(Block); U64 used = 1; Check(chunks <= 126 && end < disk.blocks, "the test drive is large enough");
        for (U64 i = 0; i < chunks; ++i) {
            const auto start = i * PerChunk, count = (std::min)(PerChunk, disk.blocks - start), at = 0x28 + i * 32; Bytes b(Block); U64 taken = 0;
            const auto set = [&](U64 first, U64 stop, bool on) { for (auto n = (std::max)(first, start); n < (std::min)(stop, start + count); ++n) { b[(n - start) / 8] ^= std::byte(1 << (n - start) % 8); taken += on ? 1 : ~0ull; } };
            set(0, end, true); for (const auto& [first, stop] : gaps) set(first, stop, false); auto& t = disk.At(table); Put(t, at, Xid); Put(t, at + 20, count - taken, 4); Put(t, at + 24, taken ? table + used : 0);
            if (taken) { disk.data[table + used++] = std::move(b); } }
        disk.Edit(table, 16, Xid); for (U64 n = 0; n < used; ++n) pool[n / 8] |= std::byte(1 << n % 8);
        disk.data[Get(disk.At(space), 0xa8)] = pool; U64 room = disk.blocks - end; for (const auto& [first, stop] : gaps) room += stop - first; disk.Edit(space, 0x48, room);
    }
    void Snapshots(Records& maps, U64& oid) // "Monday" has one file more; "Tuesday" is what the volume still is.
    {
        Records monday, first, metadata, times; fresh_volume::AppendSpecialDirectories(monday, false, Stamp, error); const auto old = end++, monday_super = end++, tuesday_super = end++, monday_extents = end++, tuesday_extents = end++, list = end++; charged += 4;
        std::swap(monday, records); std::swap(first, extents); const auto kept = children; const auto counted = std::array{files, folders, links}; File(40, 2, "deleted later.txt", 3); for (auto& r : records) if (Get(r.key, 0) == (3ull << 60 | 2)) Put(r.value, 0x38, 1, 4);
        const auto monday_nodes = Tree(records, 1025, old, 0, 14, AppleBtreeKeyOrder::FileSystemHashedDirectory, 3, &oid); for (const auto b : monday_nodes) maps.push_back(Mapping(Get(disk.At(b), 8), 3, b));
        std::swap(monday, records); std::swap(first, extents); children = kept; files = counted[0]; folders = counted[1]; links = counted[2];
        Add(extents, EncodeApplePhysicalExtentRecord, ApplePhysicalExtentRecord{Get(first[0].key, 0) & ((1ull << 60) - 1), 3, 2, 40, -1});
        Tree(first, monday_extents, monday_extents, catalog::kObjectPhysical, 15, AppleBtreeKeyOrder::PhysicalExtent, 3); extent_nodes = Tree(extents, tuesday_extents, tuesday_extents, catalog::kObjectPhysical, 15, AppleBtreeKeyOrder::PhysicalExtent, 4);
        Change(2, Get(extents.back().key, 0) & ((1ull << 60) - 1), 8, ~0ull); U64 inode = 900; // An update names no owner.
        for (const auto& [name, xid, at, tree] : {std::tuple{"Monday", U64{3}, monday_super, monday_extents}, std::tuple{"Tuesday", U64{4}, tuesday_super, tuesday_extents}}) {
            auto s = disk.At(super); Put(s, 8, at); Put(s, 16, xid); Put(s, 24, catalog::kObjectPhysical | 13, 4); for (const auto zero : {0x80, 0x90, 0x98}) Put(s, zero, 0); Put(s, 0xd8, xid - 2); Put(s, 0xb0, next); Put(s, 0xb8, xid == 3 ? 1 : files); Put(s, 0xc0, xid == 3 ? 0 : folders); Put(s, 0xc8, xid == 3 ? 0 : links); disk.data[at] = std::move(s); disk.Seal(at);
            const auto text = Text(name); catalog::BtreeRecord m, n, t; m.key = Bytes(8); Put(m.key, 0, 1ull << 60 | xid); m.value = Bytes(50); Put(m.value, 0, tree); Put(m.value, 8, at); Put(m.value, 16, Stamp); Put(m.value, 24, Stamp); Put(m.value, 32, inode++); Put(m.value, 40, catalog::kObjectPhysical | 2, 4); Put(m.value, 48, text.size(), 2); m.value.insert(m.value.end(), text.begin(), text.end());
            n.key = Bytes(10); Put(n.key, 0, ~0ull >> 4 | 11ull << 60); Put(n.key, 8, text.size(), 2); n.key.insert(n.key.end(), text.begin(), text.end()); n.value = Bytes(8); Put(n.value, 0, xid); t.key = Bytes(8); Put(t.key, 0, xid); t.value = Bytes(16);
            metadata.push_back(m); metadata.push_back(n); times.push_back(t); }
        Tree(metadata, super + 5, super + 5, catalog::kObjectPhysical, 16, AppleBtreeKeyOrder::FileSystemCaseSensitive, Xid); Tree(times, list, list, catalog::kObjectPhysical, 0x13, AppleBtreeKeyOrder::SnapshotObjectMap, Xid);
        auto& o = disk.At(map); Put(o, 0x24, 2, 4); Put(o, 0x38, list); Put(o, 0x40, 4); Put(disk.At(super), 0xd8, 2); extent_nodes.push_back(super + 4); disk.Edit(super + 4, 16, Xid);
    }
    // The place of a record's value: block and offset. `key` is where its key lies.
    std::pair<U64, std::size_t> Value(U64 type, U64 id, unsigned nth = 0, std::size_t* key = nullptr)
    {
        for (const auto* list : {&leaves, &extent_nodes}) for (const auto b : *list) {
            const auto& x = disk.At(b); const auto root = Get(x, 32) & 1, count = Get(x, 36) & 0xffffffff, toc = Get(x, 40) >> 16 & 0xffff;
            for (U64 i = 0; i < count; ++i) { const auto e = Get(x, 0x38 + i * 8); const auto k = 0x38 + toc + (e & 0xffff); if (Get(x, k) == (type << 60 | id) && !nth--) { if (key) *key = k; return {b, Block - (root ? 40 : 0) - (e >> 32 & 0xffff)}; } } }
        throw std::runtime_error("no such record: " + std::to_string(type) + '/' + std::to_string(id));
    }
    void Change(U64 type, U64 id, std::size_t at, U64 value, unsigned width = 8, unsigned nth = 0) { const auto [b, v] = Value(type, id, nth); disk.Edit(b, v + at, value, width); }
    std::size_t Field(U64 id, unsigned type) // Where an extra field of a file lies in its record.
    { const auto [b, v] = Value(3, id); const auto& x = disk.At(b); const auto n = Get(x, v + 92) & 0xffff; auto at = 96 + n * 4; for (U64 i = 0;; ++i) { const auto e = Get(x, v + 96 + i * 4); if ((e & 0xff) == type) return at; at += ((e >> 16 & 0xffff) + 7) / 8 * 8; } }
};
World Rich(bool snapshots, U64 blocks = 65536, U64 skip = 0) // `skip`: free blocks before the first file.
{
    World w(blocks); if (skip) w.Skip(skip); w.Inode({16, 2, "Docs", 0040755, 0}); w.Inode({17, 16, "Fotos \xc3\xbc", 0040755, 0}); w.File(20, 2, "a.txt", 2);
    w.Inode({21, 2, "big.bin", 0100644, 1, 10 * Block, 10 * Block, 0, 4 * Block}); w.Refs(21, 1); w.Run(21, 0, w.Take(21, 3), 3); w.Run(21, 3 * Block, 0, 4); w.Run(21, 7 * Block, w.Take(21, 3), 3);
    w.Inode({22, 2, "one name", 0100644, 2, 10, Block, 0, 0, false, 0, 0, false}); w.Refs(22, 1); w.Run(22, 0, w.Take(22, 1), 1); w.Name(2, 22, "one name", 8, 23); w.Name(16, 22, "other name", 8, 24);
    for (const auto& [sibling, parent, name] : {std::tuple{23, 2, "one name"}, std::tuple{24, 16, "other name"}}) { w.Add(w.records, EncodeAppleSiblingLinkRecord, AppleSiblingLinkRecord{22, U64(sibling), U64(parent), name}); w.Add(w.records, EncodeAppleSiblingMapRecord, AppleSiblingMapRecord{U64(sibling), 22}); }
    w.Inode({25, 16, "original", 0100644, 1, Block, Block, 0, 0, false, 0, 0x400}); w.Inode({26, 16, "copy", 0100644, 1, Block, Block, 25, 0, false, 0, 0x410}); w.Refs(25, 2); w.Run(25, 0, w.Take(25, 1), 1);
    const auto shared = w.Take(27, 4, 2); w.Inode({27, 16, "part 1", 0100644, 1, 4 * Block, 4 * Block}); w.Refs(27, 1); w.Run(27, 0, shared, 4); w.Inode({33, 16, "part 2", 0100644, 1, 5 * Block, 5 * Block}); w.Refs(33, 1); w.Run(33, 0, shared, 4); w.Run(33, 4 * Block, w.Take(33, 1), 1);
    w.Inode({28, 2, "shortcut", 0120755, 1}); w.Add(w.records, EncodeAppleXattrRecord, AppleXattrRecord{28, "com.apple.fs.symlink", 6, World::Text("a.txt")});
    Bytes fork(48); Put(fork, 0, 30); Put(fork, 8, 6000); Put(fork, 16, 2 * Block); w.Inode({29, 2, "with fork", 0100644, 1, 0, 0, 0, 0, true}); w.Add(w.records, EncodeAppleXattrRecord, AppleXattrRecord{29, "com.apple.ResourceFork", 1, fork}); Put(w.records.back().value, 2, 48, 2); w.Run(30, 0, w.Take(30, 2), 2);
    w.Add(w.records, EncodeAppleXattrRecord, AppleXattrRecord{29, "note", 2, World::Text("hello")});
    Bytes packed(20); Put(packed, 4, 3, 4); Put(packed, 8, 3); packed[16] = std::byte{0xff}; packed[17] = packed[18] = packed[19] = std::byte{'x'}; w.Inode({31, 2, "packed", 0100644, 1, 0, 0, 0, 0, false, 0x20}); w.Add(w.records, EncodeAppleXattrRecord, AppleXattrRecord{31, "com.apple.decmpfs", 2, packed});
    w.Inode({32, 2, "0x20-dead", 0100644, 0, 0, 0, 0, 0, false, 0, 0, false}); --w.files; w.Name(3, 32, "0x20-dead", 8);
    for (U64 i = 0; i < 300; ++i) w.File(100 + i, 17, "file " + std::to_string(i), 1 + i % 3);
    w.Settle(snapshots); return w;
}
DriveCheckReport Run(const catalog::RandomAccessSource& d, bool files = false, std::size_t table = 24'000'000) { DriveCheckOptions o; o.read_files = files; o.extent_table = table; return CheckDrive(d, o); }
std::string Words(const DriveCheckReport& r) { std::string s = r.error; for (const auto& p : r.problems) s += "\n  " + p.code + (p.error ? " [error] " : " [warning] ") + p.path.value_or("-") + ": " + p.text; return s; }
void Clean(const DriveCheckReport& r, const std::string& what) { Check(r.outcome == DriveCheckOutcome::Clean && !r.problem_count, what + ": " + Words(r)); }

void Undamaged(const std::filesystem::path& save)
{
    for (const auto blocks : {U64{8192}, U64{32768}, U64{131072}, U64{2} << 20, U64{30} << 20, U64{488000000}, U64{4'394'582'406}}) { const auto d = Fresh(blocks, blocks > 1 << 20 ? 3 : 1, blocks == 131072); const auto r = Run(d, true); Clean(r, "a new drive"); Check(r.volumes == (blocks > 1 << 20 ? 3u : 1u) && r.files == 0 && r.folders == 0, "volumes counted"); }
    for (const bool snapshots : {false, true}) {
        const auto w = Rich(snapshots); if (!save.empty()) w.disk.Save(save / (snapshots ? "snapshots.img" : "rich.img"));
        const auto r = Run(w.disk, true); Clean(r, snapshots ? "snapshots" : "every kind of record"); Check(r.files == w.files + w.links && r.folders == 2, "files counted");
        U64 data = 0; for (const auto& e : w.extents) if (Get(e.value, 0) >> 60 == 1) data += Get(e.value, 0) & 0xffffffff; Check(r.file_bytes == (data + (snapshots ? 3 : 0)) * Block, "every file byte is read once");
        for (const std::size_t table : {16, 50, 333}) { const auto part = Run(w.disk, true, table); Clean(part, "in several passes"); Check(part.file_bytes == r.file_bytes, "several passes read the same"); }
    }
    Pass("undamaged drives from 32 MB to 18 TB, every kind of record, snapshots");
}
struct Whole final : DriveEraseTarget // An empty drive for the app's own erase.
{
    Disk disk; std::string Identity() const override { return "drive"; } std::uint32_t SectorBytes() const override { return 512; } bool Current() const override { return true; } bool Flush() override { return true; } bool AnnounceNewTable() override { return true; }
    U64 SizeBytes() const override { return disk.SizeBytes(); } bool Read(U64 at, std::size_t n, Bytes& out) const override { return disk.Read(at, n, out); }
    bool Write(U64 at, std::span<const std::byte> b) override { for (std::size_t i = 0; i < b.size(); i += 512) std::copy_n(b.begin() + i, 512, disk.At((at + i) / Block).begin() + (at + i) % Block); return true; }
};
void Erased(const std::filesystem::path& save)
{
    Whole drive; drive.disk.blocks = 1 << 20; DriveEraseRequest request; request.volumes = {{"One", false, {}}, {"Two", true, {}}}; const auto preview = PrepareDriveErase(drive, request, 1000); const auto made = ApplyDriveErase(drive, request, preview.confirm, 1001); Check(made.erased, made.error);
    const auto table = catalog::ParseGpt(drive, 0, drive.SizeBytes()); Check(table && table->partitions.size() == 2, "two partitions"); const auto& p = table->partitions[1]; const catalog::OffsetRandomAccessSource container(&drive, p.start_bytes, p.size_bytes);
    const auto r = Run(container); Clean(r, "an erased drive"); Check(r.volumes == 2, "both volumes"); if (!save.empty()) drive.disk.Save(save / "whole.img"); Pass("a drive erased by the app");
}
void Damage()
{
    struct Case { const char* what; std::function<void(World&)> edit; const char* code; const char* path = nullptr; };
    const std::vector<Case> cases = {
        {"checksum of a file node", [](World& w) { w.disk.At(w.leaves[1])[2000] ^= std::byte{1}; }, "ChecksumWrong"},
        {"unreadable file node", [](World& w) { w.disk.dead.insert(w.leaves[1]); }, "BlockUnreadable"},
        {"short read of a file node", [](World& w) { w.disk.cut.insert(w.leaves[1]); }, "BlockUnreadable"},
        {"node type", [](World& w) { w.disk.Edit(w.leaves[1], 24, 5, 4); }, "TreeDamaged"},
        {"node number", [](World& w) { w.disk.Edit(w.leaves[1], 8, 77); }, "TreeDamaged"},
        {"old copy of a node", [](World& w) { w.disk.Edit(w.leaves[1], 16, 2); }, "TreeDamaged"},
        {"node from the future", [](World& w) { w.disk.Edit(w.extent_nodes[0], 16, 9); }, "TreeDamaged"},
        {"node level", [](World& w) { w.disk.Edit(w.leaves[1], 34, 3, 2); }, "TreeDamaged"},
        {"record count of a node", [](World& w) { w.disk.Edit(w.leaves[1], 36, 60000, 4); }, "TreeDamaged"},
        {"record place", [](World& w) { w.disk.Edit(w.leaves[1], 0x38, 5000, 2); }, "TreeDamaged"},
        {"record size", [](World& w) { w.disk.Edit(w.leaves[1], 0x38 + 6, 4000, 2); }, "TreeDamaged"},
        {"key order", [](World& w) { std::size_t k; const auto [b, v] = w.Value(3, 150, 0, &k); w.disk.Edit(b, k, 3ull << 60 | 100); }, "TreeDamaged"},
        {"index entry", [](World& w) { const auto b = w.nodes.back(); auto& x = w.disk.At(b); const auto k = 0x38 + (Get(x, 40) >> 16 & 0xffff) + (Get(x, 0x40) & 0xffff); w.disk.Edit(b, k, Get(x, k) + 1); }, "TreeDamaged"},
        {"two index entries to one node", [](World& w) { const auto b = w.nodes.back(); auto& x = w.disk.At(b); w.disk.Edit(b, Block - 40 - (Get(x, 0x40) >> 32 & 0xffff), Get(x, Block - 40 - (Get(x, 0x38) >> 32 & 0xffff))); }, "TreeDamaged"},
        {"record total", [](World& w) { w.disk.Edit(w.nodes.back(), Block - 16, 3); }, "TreeCountWrong"},
        {"container map", [](World& w) { w.disk.Edit(w.super - 2, 0x30, 99); }, "TreeDamaged"},
        {"volume description", [](World& w) { w.disk.At(w.super)[0x90] ^= std::byte{1}; }, "MetadataDamaged"},
        {"volume map object", [](World& w) { w.disk.Edit(w.map, 24, 5, 4); }, "MetadataDamaged"},
        {"volume map entry", [](World& w) { auto& x = w.disk.At(w.map_nodes[0]); w.disk.Edit(w.map_nodes[0], Block - 40 - (Get(x, 0x38) >> 16 & 0xffff) + 8, w.super); }, "SpaceUsedTwice"},
        {"volume map entry outside", [](World& w) { auto& x = w.disk.At(w.map_nodes[0]); w.disk.Edit(w.map_nodes[0], Block - 40 - (Get(x, 0x38) >> 16 & 0xffff) + 8, 1ull << 40); }, "AddressInvalid"},
        {"file parent", [](World& w) { w.Change(3, 20, 0, 16); }, "NameMismatch"},
        {"file name in its record", [](World& w) { w.Change(3, 20, w.Field(20, 4), 'b', 1); }, "NameMismatch"},
        {"link count", [](World& w) { w.Change(3, 20, 0x38, 2, 4); }, "LinkCountWrong", "/a.txt"},
        {"folder count", [](World& w) { w.Change(3, 17, 0x38, 2, 4); }, "FolderCountWrong", "/Docs/Fotos \xc3\xbc"},
        {"file kind", [](World& w) { w.Change(3, 20, 0x50, 0010644, 2); }, "TypeWrong", "/a.txt"},
        {"invalid mode", [](World& w) { w.Change(3, 20, 0x50, 0, 2); }, "RecordDamaged"},
        {"file size", [](World& w) { w.Change(3, 20, w.Field(20, 8), 90000); }, "FileSizeWrong", "/a.txt"},
        {"allocated size", [](World& w) { w.Change(3, 26, w.Field(26, 8) + 8, 90112); }, "FileSizeWrong", "/Docs/copy"},
        {"sparse size", [](World& w) { w.Change(3, 21, w.Field(21, 13), 1); }, "SparseSizeWrong", "/big.bin"},
        {"extra field size", [](World& w) { w.Change(3, 20, 98, 500, 2); }, "RecordDamaged"},
        {"name to a missing file", [](World& w) { w.Change(9, 2, 0, 777, 8, 0); }, "FileMissing", "/"},
        {"name kind", [](World& w) { w.Change(9, 16, 16, 4, 2, 0); }, "TypeWrong"},
        {"name hash", [](World& w) { std::size_t k; const auto [b, v] = w.Value(9, 17, 299, &k); w.disk.Edit(b, k + 8, (Get(w.disk.At(b), k + 8) & 0xffffffff) + 1024, 4); }, "NameInvalid", "/Docs/Fotos \xc3\xbc"},
        {"list of names: parent", [](World& w) { w.Change(5, 22, 0, 17, 8, 1); }, "HardLinkWrong", "/one name"},
        {"list of names: text", [](World& w) { w.Change(5, 22, 10, 'X', 1, 1); }, "HardLinkWrong", "/one name"},
        {"map of names", [](World& w) { w.Change(12, 24, 0, 20); }, "HardLinkWrong"},
        {"number of sharing files", [](World& w) { w.Change(6, 25, 0, 1, 4); }, "ShareCountWrong", "/Docs/original"},
        {"contents of a copy", [](World& w) { w.Change(3, 26, 8, 555); }, "FileContentsMissing", "/Docs/copy"},
        {"contents order", [](World& w) { std::size_t k; const auto [b, v] = w.Value(8, 21, 1, &k); w.disk.Edit(b, k + 8, 5 * Block); }, "FileContentsMissing", "/big.bin"},
        {"contents address", [](World& w) { w.Change(8, 20, 8, 1ull << 33); }, "RecordDamaged"},
        {"contents in space of nobody", [](World& w) { w.Change(8, 20, 8, 60000); }, "SpaceNotReserved", "/a.txt"},
        {"contents of another file", [](World& w) { const auto [b, v] = w.Value(8, 101); w.Change(8, 100, 8, Get(w.disk.At(b), v + 8)); }, "ShareCountWrong"},
        {"attribute stream size", [](World& w) { w.Change(4, 29, 20, Block); }, "FileSizeWrong", "/with fork"},
        {"attribute flags", [](World& w) { w.Change(4, 29, 0, 3, 2); }, "RecordDamaged", "/with fork"},
        {"attribute length", [](World& w) { w.Change(4, 29, 2, 9, 2, 1); }, "RecordDamaged"},
        {"link target", [](World& w) { std::size_t k; const auto [b, v] = w.Value(4, 28, 0, &k); w.disk.Edit(b, k + 12, 'X', 1); }, "LinkTargetMissing", "/shortcut"},
        {"compressed contents", [](World& w) { std::size_t k; const auto [b, v] = w.Value(4, 31, 0, &k); w.disk.Edit(b, k + 12, 'X', 1); }, "CompressedDataMissing", "/packed"},
        {"next file number", [](World& w) { w.disk.Edit(w.super, 0xb0, 300); }, "NextNumberWrong"},
        {"space kept for a volume", [](World& w) { w.disk.Edit(w.super, 0x48, 100); }, "CountWrong"},
        {"reference count", [](World& w) { std::size_t k; w.Change(2, Get(w.disk.At(w.Value(8, 27).first), w.Value(8, 27).second + 8), 16, 1, 4); }, "ShareCountWrong", "/Docs/part 1"},
        {"reserved length", [](World& w) { const auto [b, v] = w.Value(8, 21); w.Change(2, Get(w.disk.At(b), v + 8), 0, 1ull << 60 | 2); }, "SpaceNotReserved", "/big.bin"},
        {"overlapping reservation", [](World& w) { const auto [b, v] = w.Value(8, 101); w.Change(2, Get(w.disk.At(b), v + 8), 0, 1ull << 60 | 5); }, "SpaceUsedTwice"},
        {"file count", [](World& w) { w.disk.Edit(w.super, 0xb8, 5); }, "CountWrong"},
        {"folder count of the volume", [](World& w) { w.disk.Edit(w.super, 0xc0, 5); }, "CountWrong"},
        {"used blocks of the volume", [](World& w) { w.disk.Edit(w.super, 0x58, 5); }, "CountWrong"},
        {"size limit below the used space", [](World& w) { w.disk.Edit(w.super, 0x50, 1); }, "SizeLimitWrong"},
        {"size limit below the space kept for a volume", [](World& w) { w.disk.Edit(w.super, 0x48, 100001); w.disk.Edit(w.super, 0x50, 100000); }, "SizeLimitWrong"},
        {"used block marked free", [](World& w) { const auto [b, v] = w.Value(8, 20); const auto at = Get(w.disk.At(b), v + 8); auto& t = w.disk.At(w.table); w.disk.At(Get(t, 0x28 + 24))[at / 8] &= std::byte(~(1 << at % 8)); w.disk.Edit(w.table, 0x28 + 20, (Get(t, 0x28 + 20) & 0xffffffff) + 1, 4); w.disk.Edit(w.space, 0x48, Get(w.disk.At(w.space), 0x48) + 1); }, "UsedSpaceMarkedFree", "/a.txt"},
        {"free block marked used", [](World& w) { auto& t = w.disk.At(w.table); w.disk.At(Get(t, 0x28 + 24))[4000] |= std::byte{1}; w.disk.Edit(w.table, 0x28 + 20, (Get(t, 0x28 + 20) & 0xffffffff) - 1, 4); w.disk.Edit(w.space, 0x48, Get(w.disk.At(w.space), 0x48) - 1); }, "SpaceLost"},
        {"free count of a part", [](World& w) { w.disk.Edit(w.table, 0x28 + 20, 5, 4); }, "FreeSpaceCountWrong"},
        {"free count", [](World& w) { w.disk.Edit(w.space, 0x48, 5); }, "FreeSpaceCountWrong"},
        {"free space table", [](World& w) { w.disk.Edit(w.table, 0x28 + 8, 5); }, "SpaceMapDamaged"},
        {"free space table address", [](World& w) { w.disk.Edit(w.space, 0xa00, 5); }, "SpaceMapDamaged"},
        {"free space map in itself", [](World& w) { w.disk.At(Get(w.disk.At(w.space), 0xa8))[0] = std::byte{1}; }, "SpaceMapDamaged"},
        {"chunk map unreadable", [](World& w) { w.disk.dead.insert(Get(w.disk.At(w.table), 0x28 + 24)); }, "SpaceMapDamaged"},
        {"used block about to be freed", [](World& w) { Records r(1); r[0].key = Bytes(16); Put(r[0].key, 0, 4); Put(r[0].key, 8, w.super); r[0].value = Bytes(8); Put(r[0].value, 0, 2); AppleBtreeOptions o; o.block_size = 4096; o.xid = Xid; o.root_object_id = 0x4002; o.root_physical_block = w.queue; o.storage_type = catalog::kObjectEphemeral; o.subtype = 9; o.key_order = AppleBtreeKeyOrder::SpacemanFreeQueue; o.fixed_key_size = 16; o.fixed_value_size = 8; o.minimum_longest_key = 16; o.minimum_longest_value = 8; o.tree_flags = kAppleBtreeEphemeral | kAppleBtreeUint64Keys | kAppleBtreeSequentialInsert | kAppleBtreeAllowGhosts;
            AppleSerializedBtree t; Check(SerializeAppleBtree(r, o, t, w.error), w.error); w.disk.data[w.queue] = t.objects[0].bytes; w.disk.Edit(w.space, 0xf0, 2); }, "UsedSpaceMarkedFree"},
        {"count of blocks about to be freed", [](World& w) { w.disk.Edit(w.space, 0xf0, 9); }, "FreeSpaceCountWrong"},
        {"beginning of the drive saved in part", [](World& w) { w.disk.At(0)[0x3d8] ^= std::byte{1}; }, "StartIncomplete"},
        {"beginning of the drive", [](World& w) { w.disk.At(0)[0x70] ^= std::byte{64}; }, "ContainerDamaged"},
        {"only saved state", [](World& w) { w.disk.At(1)[0x30] ^= std::byte{1}; }, "ContainerDamaged"},
    };
    for (const auto& c : cases) {
        auto w = Rich(false); c.edit(w); const auto r = Run(w.disk); bool found = false; const std::string_view codes(c.code);
        for (const auto& p : r.problems) found |= codes.find(p.code) != codes.npos && (!c.path || p.path == c.path);
        Check(found && r.outcome != DriveCheckOutcome::Incomplete, std::string("damage not reported: ") + c.what + Words(r));
        std::cout << "  " << c.what << ": " << r.problem_count << (r.outcome == DriveCheckOutcome::Clean ? " warning(s)" : " problem(s)") << (loud ? Words(r) : "") << '\n';
    }
    World circle(65536); circle.Inode({16, 17, "one", 0040755, 0}); circle.Inode({17, 16, "two", 0040755, 0}); circle.Settle(); Check(Run(circle.disk).Found("FolderLoop"), "folders in a circle");
    auto w = Rich(true); w.disk.Edit(w.super, 0xd8, 1); Check(Run(w.disk).Found("SnapshotListWrong"), "snapshot count");
    auto x = Rich(true); x.disk.Edit(x.super + 5, Block - 40 - 57, 12345); Check(Run(x.disk).problem_count > 0, "snapshot list");
    Pass("damage in every structure is reported");
}
void Reading()
{
    auto w = Rich(false); const auto [b, v] = w.Value(8, 20); const auto at = Get(w.disk.At(b), v + 8); w.disk.dead.insert(at + 1); auto r = Run(w.disk, true);
    Check(r.outcome == DriveCheckOutcome::Problems && r.problem_count == 1 && r.problems[0].code == "FileUnreadable" && r.problems[0].path == "/a.txt" && r.problems[0].text.starts_with("4096 bytes"), "a bad block in a file: " + Words(r));
    Clean(Run(w.disk), "file contents are only read when asked");
    const auto total = [&] { Disk d(w.disk); Run(d, true); return d.reads.load(); }(); unsigned stops = 0;
    for (U64 after = 0; after < total; after += 1 + total / 60) { Disk d(w.disk); d.gone_after = after; r = Run(d, true); Check(r.outcome == DriveCheckOutcome::Incomplete && (r.error.starts_with("DriveGone") || r.error.starts_with("DriveUnreadable")), "an unplugged drive: " + r.error + Words(r)); ++stops; }
    auto part = Rich(false); part.disk.blocks = 60000; Check(Run(part.disk).Found("ContainerTooLarge"), "a cut off drive");
    auto older = Rich(false); older.disk.data[4] = older.disk.At(2); older.disk.Edit(4, 16, Xid + 1); r = Run(older.disk); Check(r.outcome == DriveCheckOutcome::Clean && r.problem_count == 1 && r.Found("LastSaveIncomplete"), "an unfinished last save: " + Words(r));
    auto resized = older; resized.disk.Edit(4, 40, resized.disk.blocks - 1); r = Run(resized.disk); Check(r.outcome == DriveCheckOutcome::Clean && r.problem_count == 1 && r.Found("ResizeUnfinished"), "an interrupted resize: " + r.error + Words(r));
    std::atomic<U64> asked{0}; DriveCheckOptions o; o.read_files = true; o.cancelled = [&] { return ++asked > 30; }; r = CheckDrive(w.disk, o); Check(r.outcome == DriveCheckOutcome::Incomplete && r.error.starts_with("Cancelled: "), "cancelled");
    auto e = Rich(false); e.disk.Edit(e.super, 0x108, 0); e.disk.data[e.super + 3].assign(Block, std::byte{0x5a}); r = Run(e.disk); Check(r.outcome == DriveCheckOutcome::Clean && r.problem_count == 1 && r.Found("EncryptedNotChecked"), "an encrypted volume: " + Words(r));
    auto f = Fresh(65536); f.Edit(0, 0x40, 0x102); f.Edit(2, 0x40, 0x102); r = Run(f); Check(r.error.starts_with("FusionNotSupported: "), "Fusion Drive: " + r.error);
    Disk none; none.blocks = 5000; Check(Run(none).error.starts_with("NotApfs: "), "not APFS"); Disk empty; Check(Run(empty).outcome == DriveCheckOutcome::Incomplete, "nothing at all");
    std::cout << "  unplugged at " << stops << " points\n"; Pass("reading errors, unplugging, cancelling, encrypted and Fusion drives");
}
void Random(unsigned rounds)
{
    std::mt19937_64 random(20261222); const std::array worlds = {Rich(false), Rich(true)}; std::array<std::vector<U64>, 2> places; std::map<DriveCheckOutcome, unsigned> outcomes; const auto start = std::chrono::steady_clock::now(); double longest = 0;
    for (unsigned i = 0; i < 2; ++i) for (const auto& [b, bytes] : worlds[i].disk.data) if (std::any_of(bytes.begin(), bytes.end(), [](auto c) { return c != std::byte{}; })) places[i].push_back(b);
    for (auto& p : places) std::sort(p.begin(), p.end());
    for (unsigned n = 0; n < rounds; ++n) {
        const auto which = n % 2; Disk d(worlds[which].disk);
        for (U64 edits = 1 + random() % 4; edits; --edits) {
            const auto b = places[which][random() % places[which].size()]; const auto width = 1u << random() % 4; const auto at = (random() % 3 ? random() % 0x200 : random() % Block) / width * width; auto& x = d.At(b); const auto old = Get(x, (std::min<std::size_t>)(at, Block - 8));
            const U64 values[] = {0, ~0ull, old + 1, old - 1, old ^ 1ull << random() % 64, random(), old << 8, 0x7fffffffffffffffull}; Put(x, at, values[random() % 8], width); std::string ignored; if (random() % 8) FinalizeAppleObjectChecksum(x, ignored); }
        const auto from = std::chrono::steady_clock::now(); ++outcomes[Run(d, n % 5 == 0, n % 3 ? 24'000'000 : 64).outcome]; longest = (std::max)(longest, std::chrono::duration<double>(std::chrono::steady_clock::now() - from).count()); }
    Check(longest < 10, "a damaged drive never holds up the check");
    std::cout << "  " << rounds << " drives in " << std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() << " s: " << outcomes[DriveCheckOutcome::Problems] << " with problems, " << outcomes[DriveCheckOutcome::Clean] << " clean or warnings, " << outcomes[DriveCheckOutcome::Incomplete] << " not finished; longest " << longest << " s\n";
    Pass("random damage");
}
void Many(U64 count, const std::filesystem::path& path)
{
    World w((count * 2 + 200000) / PerChunk * PerChunk); w.next = count * 2 + 100000; w.scattered = true; U64 folder = 0;
    for (U64 i = 0; i < count; ++i) { if (i % 200 == 0) w.Inode({folder = 100000 + i, 2, "folder " + std::to_string(i / 200), 0040755, 0}); w.File(100000 + count + i, folder, "picture number " + std::to_string(i) + ".jpg", 1 + i % 2); }
    w.Settle(); const auto start = std::chrono::steady_clock::now(); const auto r = Run(w.disk); std::cout << count << " files checked from memory in " << std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() << " s, " << r.metadata_blocks << " blocks\n"; Clean(r, "many files"); if (!path.empty()) w.disk.Save(path);
}
}
int main(int argc, char** argv)
{
    try {
        if (argc >= 3 && std::string(argv[1]) == "--many") { Many(std::stoull(argv[2]), argc > 3 ? argv[3] : ""); return 0; }
        loud = argc == 2 && std::string(argv[1]) == "--loud"; const std::filesystem::path save = argc == 3 && std::string(argv[1]) == "--write" ? argv[2] : "";
        Undamaged(save); Erased(save); Damage(); Reading(); Random(1500);
        std::cout << "PASS " << checks << " checks\n"; return 0;
    } catch (const std::exception& e) { std::cout << "FAIL " << e.what() << '\n'; return 1; }
}
