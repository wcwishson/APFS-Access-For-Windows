#include "DriveCheck.h"
#include "ApfsFormat.h"
#include "ApfsNameCodec.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstring>
#include <deque>
#include <future>
#include <map>
#include <mutex>
#include <set>

// How it works: each tree is read level by level, a window of neighbouring nodes at a time and
// in the order they lie on the drive; one thread reads ahead while the other checks, in key
// order. What one record says about another file goes into compact sorted tables (64 bytes a
// file, 24 an extent), compared when the tree is done. All blocks found in use are marked in
// one bitmap, which also catches two owners and loops, and is compared with the drive's own.
namespace apfsaccess::rw
{
namespace
{
using namespace catalog;
using Bytes = std::vector<std::byte>;
using Span = std::span<const std::byte>;
using U8 = std::uint8_t; using U16 = std::uint16_t; using U32 = std::uint32_t; using U64 = std::uint64_t;
constexpr U64 IdMask = (1ull << 60) - 1, None = ~0ull;
constexpr std::size_t WindowNodes = 16384, MostIndexNodes = 65536, PieceBlocks = 256, GapBlocks = 32;
constexpr std::size_t MostListed = 200, MostWarnings = 100;
constexpr U64 FirstFileId = 16;

template <class T> T Le(const std::byte* p) { T v; std::memcpy(&v, p, sizeof v); return v; }
template <class T> T Get(Span s, std::size_t at) { return at + sizeof(T) <= s.size() ? Le<T>(s.data() + at) : T{}; }
U64 Up(U64 value, U64 unit) { return value / unit + (value % unit != 0); }
struct Stop { std::string error; };

U32 NameTag(Span name) // Tells names apart in the tables.
{
    U32 h = 2166136261u; for (const auto c : name) h = (h ^ U32(c)) * 16777619u;
    return h ? h : 1;
}
// In a unit that also tells it from the other size of the same sentence.
std::string Size(U64 bytes, U64 other = 0)
{
    const char* unit = "bytes";
    for (const char* next : {"KB", "MB", "GB", "TB"})
    {
        if (bytes < 10240 || (bytes != other && bytes / 1024 == other / 1024)) break;
        bytes /= 1024; other /= 1024; unit = next;
    }
    return std::to_string(bytes) + ' ' + unit;
}

std::string SizeText(const std::string& what, U64 size, U64 allocated, U64 covered)
{
    return allocated != covered ? what + " takes up " + Size(covered, allocated) + " instead of the noted " + Size(allocated, covered) + "." : what + " is noted as " + Size(size) + " long, but has only " + Size(covered) + " of space.";
}

// One bit a block, 4 KB for each part of the drive that holds something but is not full.
class BlockSet
{
public:
    void Reset(U64 blocks, U32 chunk) { size_ = blocks; per_ = chunk; chunks_.clear(); chunks_.resize(Up(blocks, chunk)); used_.assign(chunks_.size(), 0); }
    bool Mark(U64 first, U64 count) // False when a block was marked before.
    {
        bool fresh = true;
        Parts(first, count, [&](std::size_t c, U32 at, U32 end) {
            if (used_[c] == per_) { fresh = false; return; }
            if (!chunks_[c]) chunks_[c] = std::make_unique<U64[]>(per_ / 64);
            for (; at < end; at = (at / 64 + 1) * 64) {
                const auto mask = Bits(at, end); auto& word = chunks_[c][at / 64];
                if (word & mask) fresh = false;
                used_[c] += std::popcount(mask & ~word); word |= mask;
            }
            if (used_[c] == per_) chunks_[c].reset();
        });
        return fresh;
    }
    bool Holds(U64 first, U64 count) const
    {
        bool all = true;
        Parts(first, count, [&](std::size_t c, U32 at, U32 end) {
            for (; at < end && all; at = (at / 64 + 1) * 64) all = (Word(c, at / 64) & Bits(at, end)) == Bits(at, end); });
        return all;
    }
    U64 Word(std::size_t chunk, U32 word) const { return used_[chunk] == per_ ? None : chunks_[chunk] ? chunks_[chunk][word] : 0; }
    U64 Size() const { return size_; }
private:
    static U64 Bits(U32 at, U32 end) { const auto low = at % 64, n = (std::min)(end - at, 64 - low); return (n == 64 ? None : (1ull << n) - 1) << low; }
    template <class F> void Parts(U64 first, U64 count, F&& f) const
    {
        for (const auto end = first + count; first < end;) {
            const auto c = first / per_, stop = (std::min)(end, (c + 1) * per_); f(std::size_t(c), U32(first - c * per_), U32(stop - c * per_)); first = stop; }
    }
    U64 size_ = 0; U32 per_ = 32768; std::vector<std::unique_ptr<U64[]>> chunks_; std::vector<U32> used_;
};

// ---- trees --------------------------------------------------------------------------------
enum class Order { Objects, Queue, Number, Records, HashedRecords };
enum class Home { Mapped, Physical, Memory }; // How a node names its children.
struct Mapping { U64 oid, xid, block; U32 flags, seen; };
struct ObjectMap
{
    std::vector<Mapping> items; U64 blocks = 0; // items by oid, then xid; blocks: the map's own
    std::vector<U64> snapshots; bool complete = false;
    Mapping* Find(U64 oid, U64 xid)
    {
        auto it = std::upper_bound(items.begin(), items.end(), std::pair(oid, xid), [](const auto& k, const Mapping& m) { return k < std::pair(m.oid, m.xid); });
        return it != items.begin() && (--it)->oid == oid ? &*it : nullptr;
    }
};
struct Volume;
struct Tree
{
    const char* what; Home home; Order order; U32 subtype; U64 root; Volume* volume = nullptr; ObjectMap* map = nullptr; U64 xid = None;
    U32 pass = 1; bool snapshot = false, again = false; // again: a repeated walk, blocks are claimed already
    U64 nodes = 0, records = 0; U32 breaks = 0; bool complete = true; // breaks: damaged nodes that were left out
};
struct Child { U64 oid, block, xid; Span key; };
constexpr U32 InfoBytes = 40;
struct Node
{
    const std::byte *base = nullptr, *keys = nullptr, *end = nullptr; U32 count = 0, key_bytes = 0, value_bytes = 0, fixed_key = 0, fixed_value = 0; U16 level = 0; U64 xid = 0;
    // False when the record reaches outside its area. A record without a value gives a null span.
    bool Record(U32 i, Span& key, Span& value) const
    {
        const auto* entry = base + 0x38 + i * (fixed_key ? 4 : 8);
        const U32 k = Le<U16>(entry), kn = fixed_key ? fixed_key : Le<U16>(entry + 2), v = Le<U16>(entry + (fixed_key ? 2 : 4)), vn = fixed_key ? fixed_value : Le<U16>(entry + 6);
        if (k + kn > key_bytes) return false;
        key = {keys + k, kn}; value = {};
        if (v == 0xffff) return true;
        if (v > value_bytes || vn > v) return false;
        value = {end - v, vn}; return true;
    }
};
bool KeyValid(Order order, Span k)
{
    if (order == Order::Objects || order == Order::Queue) return k.size() == 16;
    if (order == Order::Number) return k.size() == 8;
    if (k.size() < 8 || (Le<U64>(k.data()) & IdMask) == 0) return false;
    const auto named = [&](std::size_t at, std::size_t length) { return length && k.size() == at + length && k.back() == std::byte{}; };
    switch (Le<U64>(k.data()) >> 60) {
    case 1: case 2: case 3: case 6: case 7: case 10: case 12: return k.size() == 8;
    case 5: case 8: case 13: return k.size() == 16;
    case 4: case 11: return named(10, Get<U16>(k, 8));
    case 9: return order == Order::HashedRecords ? named(12, Get<U32>(k, 8) & 0x3ff) : named(10, Get<U16>(k, 8));
    default: return false;
    }
}
int Compare(Order order, Span a, Span b)
{
    const auto number = [](U64 x, U64 y) { return x < y ? -1 : x > y; };
    const auto x = Le<U64>(a.data()), y = Le<U64>(b.data());
    if (order == Order::Number) return number(x, y);
    if (order == Order::Objects || order == Order::Queue) return x != y ? number(x, y) : number(Le<U64>(a.data() + 8), Le<U64>(b.data() + 8));
    if ((x & IdMask) != (y & IdMask)) return number(x & IdMask, y & IdMask);
    const auto type = x >> 60; if (type != y >> 60) return number(type, y >> 60);
    std::size_t at = 10;
    if (type == 5 || type == 8 || type == 13) return number(Le<U64>(a.data() + 8), Le<U64>(b.data() + 8));
    if (type == 9 && order == Order::HashedRecords) {
        const auto h = Le<U32>(a.data() + 8) >> 10, g = Le<U32>(b.data() + 8) >> 10; if (h != g) return number(h, g); at = 12; }
    else if (type != 4 && type != 9 && type != 11) return 0;
    const auto n = std::memcmp(a.data() + at, b.data() + at, (std::min)(a.size(), b.size()) - at);
    return n ? n : number(a.size(), b.size());
}
std::pair<U32, U32> FixedSizes(Order order, bool leaf)
{
    if (order == Order::Objects) return {16, leaf ? 16 : 8};
    if (order == Order::Queue) return {16, 8};
    return order == Order::Number ? std::pair<U32, U32>{8, leaf ? 16 : 8} : std::pair<U32, U32>{0, 0};
}

// ---- what a volume's records say about each other -----------------------------------------
enum : U8 { HasInode = 1, HasStream = 2, HasExtents = 4, Deleted = 8, Reached = 16, OnPath = 32 };
struct Object { U64 id, parent, covered; U32 name, links, refs; U8 type, flags; }; // An inode, a data stream, or both.
struct Link { U64 file, parent; U32 name; U8 type; bool sibling; }; // A name in a folder.
struct Sibling { U64 id, file, parent; U32 name; U8 kind; }; // 0 name in a folder, 1 link record, 2 map record
struct Use { U64 stream, inode, size, allocated; bool attribute; }; // A stream that does not carry its file's own id.
enum : U64 { InFile = 0, New = 1ull << 62, Update = 2ull << 62, KindMask = 3ull << 62 };
struct Extent { U64 start, owner; U32 count; std::int32_t refs; };
struct Snapshot { U64 xid; std::string name; U64 super, extents; };
struct Volume
{
    std::string name; U64 oid = 0, block = 0, features = 0, next_id = 0, highest = 0, allocated = 0; Bytes super; ApfsNamePolicy names;
    bool encrypted = false, sealed = false, complete = true; U32 breaks = 0;
    ObjectMap map; Tree catalog{}; std::vector<U64> extent_trees; std::vector<Snapshot> snapshots;
    std::vector<Object> objects; std::vector<Link> links; std::vector<Sibling> siblings; std::vector<Use> uses;
    std::vector<Extent> extents; U64 from = 0, to = None; // The part of the drive `extents` covers.
    std::array<U64, 4> counts{}; // files, folders, symbolic links, others
};
struct Current // The records of one id, which follow each other.
{
    U64 id = 0, parent = 0, stream = 0, size = 0, allocated = 0, covered = 0, holes = 0, sparse = 0, children = 0, extents = 0;
    U32 name = 0, links = 0, refs = 0, bsd = 0, siblings = 0; U64 first_parent = 0; U32 first_name = 0; U16 mode = 0;
    bool inode = false, has_stream = false, gap = false, target = false, compressed = false, partial = false;
};

class Checker
{
public:
    Checker(const RandomAccessSource& source, const DriveCheckOptions& options, DriveCheckReport& report) : source_(source), options_(options), report_(report) {}
    void Run();
private:
    enum class State : U8 { Good, BadSum, Unreadable };
    struct Batch
    {
        std::vector<U64> blocks; std::unique_ptr<std::byte[]> bytes; std::vector<State> state; bool sums = true;
        std::vector<U32> order; std::vector<std::pair<U32, U32>> pieces; std::atomic<std::size_t> next{0}; std::future<void> helper;
    };
    // Reading
    void Look() const { if (stop_ || (options_.cancelled && options_.cancelled())) { stop_ = true; throw Stop{"Cancelled: The check was stopped."}; } }
    bool Read(U64 block, U64 count, Bytes& out) const;
    void Present() const;
    void Work(Batch&) const;
    std::unique_ptr<Batch> Start(std::vector<U64> blocks, bool sums = true) const;
    static void Finish(const Checker& self, Batch& b) { self.Work(b); if (b.helper.valid()) b.helper.get(); }
    Span At(const Batch& b, std::size_t i) const { return {b.bytes.get() + i * block_, block_}; }
    // Reporting
    void Add(const char* code, bool error, std::string text, const Volume* v = nullptr, U64 inode = 0);
    void Bad(const char* code, std::string text, const Volume* v = nullptr, U64 inode = 0) { Add(code, true, std::move(text), v, inode); }
    void Tick(const char* stage, const Volume* v, U64 done, U64 total);
    std::optional<std::string> Path(const Volume&, U64 inode);
    U64 FileOf(const Volume&, U64 stream);
    // Structures
    bool InDrive(U64 first, U64 count) const { return count && first < blocks_ && count <= blocks_ - first; }
    bool Claim(U64 first, U64 count, const char* what, const Volume* v = nullptr, U64 inode = 0);
    std::optional<Bytes> ReadObject(U64 block, U64 oid, U32 type, const char* what, const Volume* v, U64 most_xid);
    const char* Open(const Tree&, const Child&, Span, State, int level, Node&) const;
    template <class F> void Walk(Tree&, F&& leaf);
    template <class F> void Visit(Tree&, const Child&, const Child* next, Span, State, int level, bool root, F& leaf, std::vector<Child>& below, U32 longest[2], Bytes& info);
    bool Locate(Tree&, U64 oid, U64 xid, bool leaf, Child&);
    bool Seek(Tree, Span key, Bytes& found_key, Bytes& found_value);
    void LoadMap(ObjectMap&, U64 block, Volume*);
    // Parts of the check
    void CheckVolume(U64 oid, const Mapping&);
    void Snapshots(Volume&);
    void Record(Volume&, Current&, Span key, Span value, bool snapshot);
    bool Inode(Current&, Span value);
    void Hold(Volume&, U64 start, U64 count, U64 owner, std::int32_t refs) const;
    Tree ExtentTree(Volume& v, U64 root) const { return {"list of space used by files", Home::Physical, Order::Records, kObjectTypeBlockRefTree, root, &v}; }
    void Streams(Volume&);
    void Loops(Volume&);
    void Leave(Volume&, Current&);
    static const char* NameProblem(const Volume&, Span name, std::optional<U32> packed);
    void Files(Volume&);
    void Siblings(Volume&);
    void ExtentTrees(Volume&);
    void Sweep(Volume&);
    void Contents(Volume&);
    void Counts(Volume&);
    void Space(const ContainerCheckpointView&);
    void Unlisted(U64 first, U64 count);
    void FreeQueue(Span sm, unsigned index, U64 base, BlockSet& in);

    const RandomAccessSource& source_; const DriveCheckOptions& options_; DriveCheckReport& report_;
    U32 block_ = 4096; U64 blocks_ = 0, xid_ = 0; BlockSet used_; std::vector<std::unique_ptr<Volume>> volumes_; ObjectMap container_;
    std::map<U64, CheckpointMapping> memory_; std::set<U64> memory_seen_; bool complete_ = true, quiet_ = false, naming_ = false; U64 errors_ = 0, warnings_ = 0;
    std::chrono::steady_clock::time_point last_tick_{}; mutable std::atomic<bool> stop_{false};
    friend DriveCheckReport apfsaccess::rw::CheckDrive(const RandomAccessSource&, const DriveCheckOptions&);
};

// ---- reading ------------------------------------------------------------------------------
bool Checker::Read(U64 block, U64 count, Bytes& out) const
{
    Look();
    if (source_.Read(block * block_, std::size_t(count * block_), out) && out.size() == count * block_) return true;
    Present(); return false;
}
void Checker::Present() const // After a failed read: is it one bad place, or is the drive gone?
{
    Look(); Bytes first; if (source_.Read(0, block_, first) && first.size() == block_) return;
    Look(); throw Stop{"DriveGone: The drive stopped answering. It may have been unplugged."};
}
void Checker::Work(Batch& b) const
{
    Bytes data, one;
    for (std::size_t p; (p = b.next++) < b.pieces.size();) {
        const auto [from, to] = b.pieces[p]; const auto first = b.blocks[b.order[from]], count = b.blocks[b.order[to - 1]] - first + 1;
        const bool whole = Read(first, count, data);
        for (auto i = from; i < to; ++i) {
            const auto at = b.order[i]; const std::byte* found = whole ? data.data() + (b.blocks[at] - first) * block_ : nullptr;
            if (!whole && Read(b.blocks[at], 1, one)) found = one.data();
            if (!found) { b.state[at] = State::Unreadable; continue; }
            std::memcpy(b.bytes.get() + std::size_t(at) * block_, found, block_);
            if (b.sums && !VerifyObjectChecksum(At(b, at), block_)) b.state[at] = State::BadSum;
        }
    }
}
std::unique_ptr<Checker::Batch> Checker::Start(std::vector<U64> blocks, bool sums) const
{
    auto b = std::make_unique<Batch>(); b->blocks = std::move(blocks); b->sums = sums; const auto n = U32(b->blocks.size());
    b->bytes = std::make_unique_for_overwrite<std::byte[]>(std::size_t(n) * block_); b->state.assign(n, State::Good); b->order.resize(n);
    for (U32 i = 0; i < n; ++i) b->order[i] = i;
    std::sort(b->order.begin(), b->order.end(), [&](U32 x, U32 y) { return b->blocks[x] < b->blocks[y]; });
    for (U32 i = 0, from = 0; i < n; ++i)
        if (i + 1 == n || b->blocks[b->order[i + 1]] - b->blocks[b->order[i]] > GapBlocks || b->blocks[b->order[i + 1]] - b->blocks[b->order[from]] >= PieceBlocks) {
            b->pieces.emplace_back(from, i + 1); from = i + 1; }
    if (b->pieces.size() > 1) b->helper = std::async(std::launch::async, [this, raw = b.get()] { Work(*raw); });
    return b;
}

// ---- reporting ----------------------------------------------------------------------------
void Checker::Add(const char* code, bool error, std::string text, const Volume* v, U64 inode)
{
    if (quiet_) return;
    ++report_.problem_count; ++(error ? errors_ : warnings_);
    if (report_.problems.size() >= MostListed || (!error && warnings_ > MostWarnings)) return;
    DriveCheckProblem p{code, error, {}, {}, std::move(text)}; if (v) { p.volume = v->name; if (inode) p.path = Path(*v, inode); }
    report_.problems.push_back(std::move(p));
}
void Checker::Tick(const char* stage, const Volume* v, U64 done, U64 total)
{
    const auto now = std::chrono::steady_clock::now();
    if (!options_.progress || now - last_tick_ < std::chrono::milliseconds(250)) return;
    last_tick_ = now; options_.progress({stage, v ? &v->name : nullptr, (std::min)(done, total), total});
}
bool Fields(Span value, std::size_t at, auto&& each) // The list of extra fields at the end of a record.
{
    if (value.size() == at) return true;
    if (value.size() < at + 4) return false;
    const std::size_t count = Le<U16>(value.data() + at), used = Le<U16>(value.data() + at + 2); auto data = at + 4 + count * 4; const auto start = data;
    if (data > value.size()) return false;
    for (std::size_t i = 0; i < count; ++i) {
        const auto* entry = value.data() + at + 4 + i * 4; const std::size_t size = Le<U16>(entry + 2);
        if (size > value.size() - data) return false;
        each(U8(entry[0]), value.subspan(data, size)); data = (std::min)(data + (size + 7) / 8 * 8, value.size());
    }
    return used == data - start || used == data - start + count * 4; // Older versions of the app counted the table too.
}
std::optional<std::string> Checker::Path(const Volume& v, U64 inode)
{
    if (!v.catalog.root || v.encrypted || v.sealed) return {};
    std::string path;
    for (unsigned depth = 0; depth < 256; ++depth) {
        if (inode == 2) return path.empty() ? "/" : path;
        std::array<std::byte, 8> key; const U64 wanted = inode | 3ull << 60; std::memcpy(key.data(), &wanted, 8);
        Bytes k, value; std::string name; if (!Seek(v.catalog, key, k, value) || Get<U64>(k, 0) != wanted || value.size() < 92) return {};
        Fields(value, 92, [&](U8 type, Span d) { if (type == 4 && d.size() > 1) name.assign(reinterpret_cast<const char*>(d.data()), d.size() - 1); });
        if (name.empty()) return {};
        path = "/" + name + path; inode = Get<U64>(value, 0);
    }
    return {};
}
U64 Checker::FileOf(const Volume& v, U64 stream)
{
    if (report_.problems.size() < MostListed && !Path(v, stream)) for (const auto& u : v.uses) if (u.stream == stream) return u.inode;
    return stream;
}

// ---- structures ---------------------------------------------------------------------------
bool Checker::Claim(U64 first, U64 count, const char* what, const Volume* v, U64 inode)
{
    if (!InDrive(first, count)) { Bad("AddressInvalid", std::string("An address in the ") + what + " points outside the drive.", v, inode); return false; }
    if (used_.Mark(first, count)) return true;
    Bad("SpaceUsedTwice", std::string("The same place on the drive is used twice, once by the ") + what + ". One of the two has been overwritten.", v, inode);
    return false;
}
std::optional<Bytes> Checker::ReadObject(U64 block, U64 oid, U32 type, const char* what, const Volume* v, U64 most_xid)
{
    Bytes b; const char* why = nullptr;
    if (!InDrive(block, 1)) why = "its address is outside the drive";
    else if (!Read(block, 1, b)) why = "it cannot be read";
    else if (!VerifyObjectChecksum(Span(b), block_)) why = "its checksum is wrong";
    else if (Get<U64>(b, 8) != oid || (Get<U32>(b, 24) & 0xc000ffff) != type) why = "another block is in its place";
    else if (Get<U64>(b, 16) > most_xid) why = "it is newer than the drive's last saved state";
    if (!why) { ++report_.metadata_blocks; return b; }
    complete_ = false; Bad("MetadataDamaged", std::string("The ") + what + " is damaged: " + why + ".", v); return {};
}
bool Checker::Locate(Tree& t, U64 oid, U64 xid, bool leaf, Child& c)
{
    const char* why = nullptr; c.oid = oid;
    if (t.home == Home::Mapped) {
        auto* m = t.map->Find(oid, t.xid);
        if (!m || (m->flags & 1)) why = "a part of it is missing";
        else if (naming_) {}
        else if (m->seen == t.pass) why = "two places in it lead to the same part";
        else if (t.snapshot && leaf && m->seen) return false;
        else m->seen = t.pass;
        if (!why) { c.block = m->block; c.xid = m->xid; }
    } else if (t.home == Home::Physical) {
        c.block = oid; c.xid = xid;
        if (!InDrive(oid, 1)) why = "an address in it points outside the drive";
        else if (!naming_ && !t.again && !used_.Mark(oid, 1)) why = "a part of it is also used by something else";
    } else {
        const auto m = memory_.find(oid);
        if (m == memory_.end() || !memory_seen_.insert(oid).second) why = "a part of it is missing or used twice"; else { c.block = m->second.physical_block; c.xid = xid_; }
    }
    if (!why) return true;
    if (!naming_) { t.complete = false; Bad("TreeDamaged", std::string("The ") + t.what + " is damaged: " + why + ".", t.volume); }
    return false;
}
const char* Checker::Open(const Tree& t, const Child& c, Span b, State state, int level, Node& n) const
{
    if (state == State::Unreadable) return "a part of it cannot be read";
    if (state == State::BadSum) return "a checksum is wrong";
    const bool root = c.oid == t.root; const auto* p = b.data(); const auto type = Le<U32>(p + 24); const auto flags = Le<U16>(p + 32); n.base = p; n.level = Le<U16>(p + 34); n.count = Le<U32>(p + 36); n.xid = Le<U64>(p + 16);
    const U32 storage = t.home == Home::Mapped ? 0 : t.home == Home::Physical ? kObjectPhysical : kObjectEphemeral;
    if (Le<U64>(p + 8) != c.oid || (type & 0xe000ffff) != (storage | (root ? kObjectTypeBtree : kObjectTypeBtreeNode)) || Le<U32>(p + 28) != t.subtype) return "another block is in the place of a part of it";
    if (t.home == Home::Mapped ? n.xid != c.xid : n.xid > c.xid) return t.home == Home::Mapped && n.xid < c.xid ? "a part of it is an old copy; a change was never written" : "a part of it is newer than the rest";
    const bool leaf = flags & 2, fixed = t.order == Order::Objects || t.order == Order::Queue || t.order == Order::Number;
    if ((flags & 0x18) || bool(flags & 1) != root || leaf != (n.level == 0) || bool(flags & 4) != fixed || n.level > 16 || (level >= 0 && n.level != level)) return "a part of it has the wrong form";
    if (fixed) std::tie(n.fixed_key, n.fixed_value) = FixedSizes(t.order, leaf);
    const U32 toc = Le<U16>(p + 42), end = block_ - (root ? InfoBytes : 0), keys = 0x38 + toc; n.key_bytes = Le<U16>(p + 44); const U32 free = Le<U16>(p + 46);
    if (Le<U16>(p + 40) || keys > end || n.key_bytes + free > end - keys || U64(n.count) * (fixed ? 4 : 8) > toc || (!n.count && !(root && leaf))) return "the layout of a part of it is wrong";
    n.keys = p + keys; n.end = p + end; n.value_bytes = end - keys - n.key_bytes - free; return nullptr;
}
template <class F> void Checker::Visit(Tree& t, const Child& c, const Child* next, Span b, State state, int level, bool root, F& leaf, std::vector<Child>& below, U32 longest[2], Bytes& info)
{
    Node n; const auto damaged = [&](const char* why) { t.complete = false; ++t.breaks; Bad(state == State::Good ? "TreeDamaged" : state == State::BadSum ? "ChecksumWrong" : "BlockUnreadable", std::string("The ") + t.what + " is damaged: " + why + ".", t.volume); };
    if (const auto why = Open(t, c, b, state, level, n)) return damaged(why);
    ++t.nodes; if (!t.again) ++report_.metadata_blocks;
    if (root) info.assign(b.end() - InfoBytes, b.end());
    Span key, value, last; U32 key_sum = 0, value_sum = 0;
    for (U32 i = 0; i < n.count; ++i) { // The whole node first: a half-good one is not used.
        if (!n.Record(i, key, value)) return damaged("a record reaches outside its block");
        if (!KeyValid(t.order, key)) return damaged("a record has an invalid key");
        if (i ? Compare(t.order, last, key) >= 0 : !c.key.empty() && Compare(t.order, key, c.key) < 0) return damaged("its records are not in order");
        if (n.level ? value.size() != 8 : !value.data() && t.order != Order::Queue) return damaged("a record has the wrong size");
        key_sum += U32(key.size()); value_sum += U32(value.size()); longest[0] = (std::max)(longest[0], U32(key.size())); if (!n.level) longest[1] = (std::max)(longest[1], U32(value.size()));
        if (!i && !c.key.empty() && Compare(t.order, key, c.key)) Add("IndexOutOfDate", false, std::string("An entry in the index of the ") + t.what + " is out of date.", t.volume);
        last = key;
    }
    if (key_sum > n.key_bytes || value_sum > n.value_bytes) return damaged("records lie on top of each other");
    if (n.count && next && Compare(t.order, last, next->key) >= 0) return damaged("its records are not in order");
    for (U32 i = 0; i < n.count; ++i) {
        n.Record(i, key, value);
        if (!n.level) { ++t.records; leaf(key, value); continue; }
        Child child; child.key = key; if (Locate(t, Le<U64>(value.data()), n.xid, n.level == 1, child)) below.push_back(child);
    }
}
template <class F> void Checker::Walk(Tree& t, F&& leaf)
{
    std::vector<Child> row(1), below; std::vector<std::unique_ptr<Batch>> index; std::size_t held = 0; int level = -1; U32 longest[2]{}; Bytes info;
    if (!Locate(t, t.root, xid_, false, row[0])) { complete_ = false; return; }
    const auto start = [&](std::size_t at) {
        std::vector<U64> blocks; for (auto i = at; i < (std::min)(row.size(), at + WindowNodes); ++i) blocks.push_back(row[i].block);
        return Start(std::move(blocks)); };
    for (bool root = true; !row.empty(); root = false) {
        std::unique_ptr<Batch> now, ahead; below.clear();
        for (std::size_t at = 0; at < row.size(); at += WindowNodes) {
            now = ahead ? std::move(ahead) : start(at); Finish(*this, *now);
            if (at + WindowNodes < row.size()) ahead = start(at + WindowNodes);
            for (std::size_t i = 0; i < now->blocks.size(); ++i) {
                if (i % 256 == 0) { Look(); if (t.volume && t.map) Tick("files", t.volume, t.nodes, t.map->items.size()); }
                Visit(t, row[at + i], at + i + 1 < row.size() ? &row[at + i + 1] : nullptr, At(*now, i), now->state[i], level, root, leaf, below, longest, info);
            }
            if (level) { // The keys of index nodes are still needed one level down.
                if (root && now->state[0] == State::Good) level = Le<U16>(now->bytes.get() + 34);
                if ((held += now->blocks.size()) > MostIndexNodes) throw Stop{"TooLarge: The index of this drive is too large to check."};
                index.push_back(std::move(now)); }
        }
        --level; row.swap(below);
    }
    if (!t.complete) { complete_ = false; return; }
    if (t.snapshot || info.empty()) return; // Parts shared with newer states were skipped.
    const Span s(info); const U32 expected = t.home == Home::Mapped ? 0 : t.home == Home::Physical ? 0x10 : 8; const auto [k, v] = FixedSizes(t.order, true);
    if ((Get<U32>(s, 0) & 0x198) != expected || Get<U32>(s, 4) != block_ || Get<U32>(s, 8) != k || Get<U32>(s, 12) != v || Get<U32>(s, 16) < longest[0] || Get<U32>(s, 20) < longest[1])
        Bad("TreeDamaged", std::string("The description of the ") + t.what + " does not match its contents.", t.volume);
    if (Get<U64>(s, 24) != t.records || Get<U64>(s, 32) != t.nodes)
        Bad("TreeCountWrong", std::string("The ") + t.what + " holds " + std::to_string(t.records) + " records, but " + std::to_string(Get<U64>(s, 24)) + " are noted.", t.volume);
}
// Finds the last record at or before `key`, for naming files. Reports nothing.
bool Checker::Seek(Tree t, Span wanted, Bytes& found_key, Bytes& found_value)
{
    struct Quiet { bool& flag; bool before = flag; Quiet(bool& f) : flag(f) { flag = true; } ~Quiet() { flag = before; } } quiet(naming_);
    Child c; int level = -1; Bytes b; if (t.home == Home::Memory || !Locate(t, t.root, xid_, false, c)) return false;
    for (;;) {
        Node n; Span key, value, best_key, best_value;
        if (!InDrive(c.block, 1) || !Read(c.block, 1, b) || Open(t, c, b, VerifyObjectChecksum(Span(b), block_) ? State::Good : State::BadSum, level, n)) return false;
        for (U32 i = 0; i < n.count && n.Record(i, key, value) && KeyValid(t.order, key) && Compare(t.order, key, wanted) <= 0; ++i) { best_key = key; best_value = value; }
        if (best_key.empty() || (n.level && best_value.size() != 8)) return false;
        if (!n.level) { found_key.assign(best_key.begin(), best_key.end()); found_value.assign(best_value.begin(), best_value.end()); return true; }
        if (!Locate(t, Le<U64>(best_value.data()), n.xid, false, c)) return false;
        level = n.level - 1;
    }
}
void Checker::LoadMap(ObjectMap& map, U64 block, Volume* v)
{
    const char* what = v ? "volume's list of metadata blocks" : "container's list of volumes"; const auto object = ReadObject(block, block, kObjectPhysical | kObjectTypeOmap, what, v, xid_);
    if (!object || !Claim(block, 1, what, v)) return;
    Tree t{what, Home::Physical, Order::Objects, kObjectTypeOmap, Get<U64>(*object, 0x30), v};
    if (v) map.items.reserve(std::size_t((std::min)(v->allocated, blocks_ / 16)));
    Walk(t, [&](Span k, Span value) {
        const Mapping m{Le<U64>(k.data()), Le<U64>(k.data() + 8), Le<U64>(value.data() + 8), Le<U32>(value.data()), 0};
        if (m.xid > xid_ || (m.flags & ~0x1fu) || (v && !v->encrypted && m.flags & 4) || (!(m.flags & 1) && Le<U32>(value.data() + 4) != block_)) { t.complete = false; return Bad("TreeDamaged", std::string("The ") + what + " holds an invalid entry.", v); }
        if (!(m.flags & 1) && !Claim(m.block, 1, what, v)) t.complete = false;
        map.items.push_back(m); });
    map.blocks = 1 + t.nodes; map.complete = t.complete; if (!t.complete) complete_ = false;
    if (const auto root = Get<U64>(*object, 0x38)) {
        Tree s{"list of snapshots", Home::Physical, Order::Number, 0x13, root, v}; Walk(s, [&](Span k, Span) { map.snapshots.push_back(Le<U64>(k.data())); }); map.blocks += s.nodes; }
    if (Get<U32>(*object, 0x24) != map.snapshots.size()) Bad("SnapshotListWrong", "The number of snapshots does not match the list of snapshots.", v);
}

// ---- files and folders --------------------------------------------------------------------
const char* Checker::NameProblem(const Volume& v, Span name, std::optional<U32> packed)
{
    static const auto table = [] {
        std::array<U32, 256> t{}; for (U32 i = 0; i < 256; ++i) { auto c = i; for (int bit = 0; bit < 8; ++bit) c = c >> 1 ^ (c & 1 ? 0x82f63b78u : 0); t[i] = c; } return t; }();
    const bool fold = v.names.case_mode == ApfsCaseMode::Insensitive; U32 hash = ~0u;
    for (const auto b : name) {
        auto c = U32(b); if (c >= 128) {
            const auto decoded = ApfsNameCodec::Decode(name, v.names);
            if (!decoded.ok()) return decoded.error == ApfsNameError::InvalidUtf8 || decoded.error == ApfsNameError::InvalidApfsName ? "has an invalid name" : nullptr; // Else a valid name whose place cannot be worked out here.
            return packed && !ApfsNameCodec::MatchesHashedDirectoryKey(*decoded.value, *packed) ? "is filed under the wrong name, so it cannot be opened" : nullptr;
        }
        if (!c || c == '/') return "has an invalid name";
        if (fold && c >= 'A' && c <= 'Z') c += 32;
        hash = table[(hash ^ c) & 255] ^ hash >> 8; for (int i = 0; i < 3; ++i) hash = table[hash & 255] ^ hash >> 8;
    }
    return packed && (*packed >> 10) != (hash & 0x3fffff) ? "is filed under the wrong name, so it cannot be opened" : nullptr;
}
void Checker::Hold(Volume& v, U64 start, U64 count, U64 owner, std::int32_t refs) const
{
    const auto end = (std::min)(start + count, v.to); start = (std::max)(start, v.from); if (start >= end) return;
    auto& x = v.extents; const bool file = (owner & KindMask) == InFile;
    // Most files lie in one run that is stored as several neighbouring records.
    if (file && !x.empty() && x.back().owner == owner && x.back().start + x.back().count == start && U64(x.back().count) + end - start < 0xffffffffu) { x.back().count += U32(end - start); return; }
    x.push_back({start, owner, U32(end - start), refs});
    if (!file || x.size() < (std::max<std::size_t>)(options_.extent_table, 16)) return;
    // Too many to hold: keep the lower half of the drive now, the rest in another pass.
    const auto middle = x.begin() + x.size() / 2; std::nth_element(x.begin(), middle, x.end(), [](const Extent& a, const Extent& b) { return a.start < b.start; });
    if (const auto cut = middle->start; cut > v.from) { v.to = cut; std::erase_if(x, [&](const Extent& e) { return e.start >= cut; }); for (auto& e : x) e.count = U32((std::min)(e.start + e.count, cut) - e.start); }
}
bool Checker::Inode(Current& c, Span v)
{
    if (v.size() < 92 || c.inode) return false;
    c.inode = true; c.parent = Le<U64>(v.data()); c.stream = Le<U64>(v.data() + 8); c.links = Le<U32>(v.data() + 0x38); c.bsd = Le<U32>(v.data() + 0x44); c.mode = Le<U16>(v.data() + 0x50);
    bool fits = true; U32 seen = 0;
    fits &= Fields(v, 92, [&](U8 type, Span d) {
        if (type < 32) { fits &= !(seen >> type & 1); seen |= 1u << type; }
        if (type == 4) { if (d.size() < 2 || d.back() != std::byte{}) fits = false; else c.name = NameTag(d.first(d.size() - 1)); }
        if (type == 8) { if (d.size() != 40) fits = false; else { c.has_stream = true; c.size = Le<U64>(d.data()); c.allocated = Le<U64>(d.data() + 8); } }
        if (type == 13) { if (d.size() != 8) fits = false; else c.sparse = Le<U64>(d.data()); } });
    const auto type = c.mode >> 12; return fits && c.parent && c.stream && (type == 1 || type == 2 || type == 4 || type == 6 || type == 8 || type == 10 || type == 12);
}
void Checker::Record(Volume& v, Current& c, Span key, Span value, bool snapshot)
{
    const auto raw = Le<U64>(key.data()), id = raw & IdMask, number = Get<U64>(key, 8); const auto type = raw >> 60;
    if (id != c.id) { if (!snapshot) Leave(v, c); c = {}; c.id = id; }
    if (v.breaks != v.catalog.breaks) { v.breaks = v.catalog.breaks; c.partial = true; }
    bool ok = true; const auto after = [&](std::size_t at) { return key.subspan(at, key.size() - at - 1); };
    switch (type) {
    case 3: ok = Inode(c, value); break;
    case 4: {
        const auto name = after(10); const auto flags = Get<U16>(value, 0), length = Get<U16>(value, 2); const std::string_view text(reinterpret_cast<const char*>(name.data()), name.size());
        ok = value.size() >= 4 && bool(flags & 1) != bool(flags & 2) && (flags & 1 ? value.size() == 52 : value.size() == 4u + length); if (!ok) break;
        if (text == "com.apple.fs.symlink") { c.target = flags & 2 && length > 1 && value.back() == std::byte{}; ok = c.target; }
        if (text == "com.apple.decmpfs") c.compressed = true;
        if (flags & 1) { if (!snapshot) v.uses.push_back({Le<U64>(value.data() + 4), id, Le<U64>(value.data() + 12), Le<U64>(value.data() + 20), true}); }
        break; }
    case 5: {
        const auto length = Get<U16>(value, 8); ok = value.size() == 10u + length && length > 1 && value.back() == std::byte{}; if (!ok || snapshot) break;
        const Sibling s{number, id, Le<U64>(value.data()), NameTag(value.subspan(10, length - 1u)), 1}; v.siblings.push_back(s);
        if (!c.siblings++) { c.first_parent = s.parent; c.first_name = s.name; }
        break; }
    case 6: ok = value.size() == 4 && (c.refs = Le<U32>(value.data())) != 0; break;
    case 7: case 10: case 13: ok = value.size() >= 4; break;
    case 8: {
        const auto length = Get<U64>(value, 0) & ((1ull << 56) - 1), start = Get<U64>(value, 8);
        ok = value.size() == 24 && length && length % block_ == 0 && number % block_ == 0 && (!start || InDrive(start, length / block_)); if (!ok) break;
        if (number != c.covered) c.gap = true;
        c.covered = number + length; ++c.extents; if (!start) { c.holes += length; break; }
        if (!snapshot) Hold(v, start, length / block_, id, 0);
        else if (!used_.Holds(start, length / block_)) Bad("SpaceNotReserved", "A file in a snapshot uses space that is not reserved for it.", &v, 0);
        break; }
    case 9: {
        const bool hashed = v.names.UsesHashedDirectoryKeys(); const auto name = after(hashed ? 12 : 10); const auto kind = Get<U16>(value, 16) & 15; std::optional<U64> sibling;
        ok = value.size() >= 18; ok = ok && Fields(value, 18, [&](U8 t, Span d) { if (t == 1) { ok = d.size() == 8; if (ok) sibling = Le<U64>(d.data()); } }) && ok && Le<U64>(value.data()); if (!ok || snapshot) break;
        if (const auto why = NameProblem(v, name, hashed ? std::optional(Le<U32>(key.data() + 8)) : std::nullopt))
            Bad("NameInvalid", '"' + std::string(reinterpret_cast<const char*>(name.data()), name.size()) + "\" in this folder " + why + '.', &v, id);
        const auto file = Le<U64>(value.data()); const auto tag = NameTag(name); ++c.children; v.links.push_back({file, id, tag, U8(kind), sibling.has_value()});
        if (sibling) v.siblings.push_back({*sibling, file, id, tag, 0});
        break; }
    case 12: ok = value.size() == 8; if (ok && !snapshot) v.siblings.push_back({id, Le<U64>(value.data()), 0, 0, 2}); break;
    default: ok = false;
    }
    if (ok) return;
    v.complete = false; constexpr const char* names[] = {"", "", "", "main", "attribute", "hard link", "contents", "encryption", "contents", "name", "folder", "", "hard link", "contents"};
    Bad("RecordDamaged", std::string("The ") + (type < 14 ? names[type] : "") + " record of this file or folder is damaged.", &v, id);
}
void Checker::Leave(Volume& v, Current& c)
{
    if (!c.id || c.partial || v.breaks != v.catalog.breaks) return; // Some of its records were in a damaged block.
    v.highest = (std::max)(v.highest, c.id); // Names of files with several names are counted here too.
    const bool folder = c.mode >> 12 == 4, deleted = c.inode && !folder && !c.links, own = c.has_stream && c.stream == c.id;
    if (c.inode) {
        if (folder ? c.children != c.links : c.children != 0) Bad("FolderCountWrong", folder ? "Items in this folder: " + std::to_string(c.children) + " found, " + std::to_string(c.links) + " noted." : "This file has items in it as if it were a folder.", &v, c.id);
        if ((c.mode >> 12 == 10) != c.target) Bad("LinkTargetMissing", "The target of this symbolic link is missing.", &v, c.id);
        if ((c.bsd & 0x20) && !c.compressed) Bad("CompressedDataMissing", "The compressed contents of this file are missing.", &v, c.id);
        if (c.siblings && (c.parent != c.first_parent || (c.name && c.name != c.first_name))) Bad("HardLinkWrong", "The main name of this file does not match its list of names.", &v, c.id);
        if (own && !deleted && (c.covered != c.allocated || c.size > c.allocated)) Bad("FileSizeWrong", SizeText("The file", c.size, c.allocated, c.covered), &v, c.id);
        if (own && !deleted && c.holes != c.sparse) Add("SparseSizeWrong", false, "The noted size of the empty parts of this file is wrong.", &v, c.id);
        if (c.has_stream && !own) v.uses.push_back({c.stream, c.id, c.size, deleted ? None : c.allocated, false});
        if (c.has_stream && c.mode >> 12 != 8) Bad("TypeWrong", "This is not a normal file, but it has contents like one.", &v, c.id);
    } else if ((c.children && c.id != 1 && c.id != 7) || c.siblings || c.target || c.compressed) Bad("FileMissing", "Records of a file or folder exist, but the file or folder itself is missing.", &v);
    if (c.gap && !deleted) Bad("FileContentsMissing", "A part of the contents of this file is missing.", &v, c.id);
    if (c.inode || c.refs || c.extents) v.objects.push_back({c.id, c.parent, c.covered, c.name, c.links, c.refs, U8(c.mode >> 12), U8((c.inode ? HasInode : 0) | (own ? HasStream : 0) | (c.extents ? HasExtents : 0) | (deleted ? Deleted : 0))});
}
void Checker::Files(Volume& v)
{
    std::sort(v.links.begin(), v.links.end(), [](const Link& a, const Link& b) { return a.file != b.file ? a.file < b.file : a.parent < b.parent; });
    const auto lost = [&](const Link& l) { Bad("FileMissing", "A name in this folder leads to a file that does not exist.", &v, l.parent); };
    std::size_t at = 0;
    for (auto& o : v.objects) {
        while (at < v.links.size() && v.links[at].file < o.id) lost(v.links[at++]);
        const auto first = at; U32 names = 0; bool orphan = false, plain = false, wrong_type = false; const Link* l = nullptr;
        for (; at < v.links.size() && v.links[at].file == o.id; ++at) {
            const auto& link = v.links[at]; if (link.parent == 7) continue; // The list of files macOS may remove by itself.
            ++names; l = &link; orphan |= link.parent == 3; plain |= !link.sibling; wrong_type |= link.type != o.type; }
        if (!(o.flags & HasInode)) { for (auto i = first; i < at; ++i) lost(v.links[i]); continue; }
        const bool folder = o.type == 4;
        if (!names && o.id < FirstFileId) Add("TopFolderUnlisted", false, "The top folder is not listed as a folder. This is harmless; early versions of APFS Access made drives like that.", &v, o.id);
        else if (!names) Bad("FileNotInFolder", folder ? "This folder is in no other folder, so nobody can open it." : "This file is in no folder, so nobody can open it.", &v, o.id);
        else if (folder ? names != 1 : names != o.links && !(orphan && names == 1 && !o.links))
            Bad("LinkCountWrong", folder ? "This folder is in more than one place." : "Names of this file: " + std::to_string(names) + " found, " + std::to_string(o.links) + " noted.", &v, o.id);
        if (wrong_type) Bad("TypeWrong", "The folder shows this item as another kind than it is.", &v, o.id);
        if (names > 1 && plain) Bad("HardLinkWrong", "A name of this file is missing in its list of names.", &v, o.id);
        if (names == 1 && plain && !orphan && (o.parent != l->parent || (o.name && o.name != l->name))) Bad("NameMismatch", "The name or folder noted in this item is not where it is.", &v, l->parent);
        if (folder && l) o.parent = l->parent;
        if (names && !orphan && (!folder || o.id >= FirstFileId)) ++v.counts[o.type == 8 ? 0 : folder ? 1 : o.type == 10 ? 2 : 3];
    }
    while (at < v.links.size()) lost(v.links[at++]);
    v.links = {}; report_.files += v.counts[0] + v.counts[2] + v.counts[3]; report_.folders += v.counts[1];
}
void Checker::Loops(Volume& v)
{
    const auto find = [&](U64 id) { auto it = std::lower_bound(v.objects.begin(), v.objects.end(), id, [](const Object& o, U64 n) { return o.id < n; }); return it != v.objects.end() && it->id == id ? &*it : nullptr; };
    std::vector<Object*> path;
    for (auto& start : v.objects) {
        if (start.type != 4 || start.flags & Reached) continue;
        auto* o = &start; path.clear();
        while (o && !(o->flags & (Reached | OnPath)) && o->id > 3) { o->flags |= OnPath; path.push_back(o); o = find(o->parent); }
        if (o && o->flags & OnPath) Bad("FolderLoop", "Folders lie inside each other in a circle, so nobody can open them.", &v);
        for (auto* p : path) p->flags = U8((p->flags & ~OnPath) | Reached);
    }
}
void Checker::Siblings(Volume& v)
{
    auto& all = v.siblings; std::sort(all.begin(), all.end(), [](const Sibling& a, const Sibling& b) { return a.id != b.id ? a.id < b.id : a.kind < b.kind; });
    for (std::size_t i = 0, end; i < all.size(); i = end) {
        const Sibling* one[3]{}; bool same = true;
        for (end = i; end < all.size() && all[end].id == all[i].id; ++end) { same &= !one[all[end].kind] && all[end].file == all[i].file; one[all[end].kind] = &all[end]; }
        const auto *name = one[0], *link = one[1];
        if (!same || !name || !link || (!one[2] && v.features & 2) || name->parent != link->parent || name->name != link->name) Bad("HardLinkWrong", "The list of names of this file does not match the names in its folders.", &v, all[i].file);
    }
    all = {};
}
void Checker::Streams(Volume& v)
{
    std::sort(v.uses.begin(), v.uses.end(), [](const Use& a, const Use& b) { return a.stream != b.stream ? a.stream < b.stream : a.inode < b.inode; });
    std::size_t at = 0; const auto lost = [&](const Use& u) { if (u.allocated || !u.attribute) Bad("FileContentsMissing", u.attribute ? "The contents of an attribute of this file are missing." : "The contents of this file are missing.", &v, u.inode); };
    for (const auto& o : v.objects) {
        while (at < v.uses.size() && v.uses[at].stream < o.id) lost(v.uses[at++]);
        U32 files = o.flags & HasStream ? 1 : 0, attributes = 0;
        for (; at < v.uses.size() && v.uses[at].stream == o.id; ++at) {
            const auto& u = v.uses[at]; ++(u.attribute ? attributes : files);
            if (u.allocated != None && (u.allocated != o.covered || u.size > u.allocated)) Bad("FileSizeWrong", SizeText(u.attribute ? "An attribute of the file" : "The file", u.size, u.allocated, o.covered), &v, u.inode);
        }
        if (files + attributes == 0) { if (o.refs || o.flags & HasExtents) Add("ContentsWithoutFile", false, "File contents that belong to no file take up " + Size(o.covered) + ".", &v); }
        else if (attributes ? files || attributes > 1 : files != o.refs) Bad("ShareCountWrong", "Files that share these contents: " + std::to_string(files + attributes) + " found, " + std::to_string(o.refs) + " noted.", &v, FileOf(v, o.id));
    }
    while (at < v.uses.size()) lost(v.uses[at++]);
}

// ---- space used by files ------------------------------------------------------------------
void Checker::ExtentTrees(Volume& v)
{
    bool usable = v.complete && v.map.complete && v.catalog.complete && !v.encrypted && !v.sealed;
    for (bool again = false;; again = true) {
        for (const auto root : v.extent_trees) {
            auto t = ExtentTree(v, root); t.again = again;
            Walk(t, [&](Span k, Span value) {
                const auto key = Le<U64>(k.data()), start = key & IdMask, length = Get<U64>(value, 0), count = length & IdMask, kind = length >> 60, owner = Get<U64>(value, 8);
                if (key >> 60 != 2 || value.size() != 20 || (kind != 1 && kind != 2) || !InDrive(start, count) || (kind == 1 && !owner)) {
                    t.complete = false; return Bad("TreeDamaged", "The list of space used by files holds an invalid entry.", &v); }
                if (kind == 1 && !again) { v.allocated += count; Claim(start, count, "contents of a file", &v, owner); }
                Hold(v, start, count, (kind == 1 ? New : Update) | (owner & IdMask), Le<std::int32_t>(value.data() + 16)); });
            if (!again) v.allocated += t.nodes;
            if (!t.complete) usable = complete_ = false;
        }
        std::sort(v.extents.begin(), v.extents.end(), [](const Extent& a, const Extent& b) { return a.start < b.start; });
        quiet_ = false; if (usable) Sweep(v);
        if (options_.read_files) Contents(v);
        v.extents.clear(); if (v.to == None) break;
        v.from = v.to; v.to = None; quiet_ = true; auto t = v.catalog; t.again = true; t.pass = 0x80000000u | U32(v.from & 0x7fffffff);
        Walk(t, [&](Span k, Span value) { if (Le<U64>(k.data()) >> 60 == 8 && value.size() == 24) if (const auto start = Le<U64>(value.data() + 8)) Hold(v, start, (Le<U64>(value.data()) & ((1ull << 56) - 1)) / block_, Le<U64>(k.data()) & IdMask, 0); });
    }
    v.extents = {};
}
// Goes along the drive once: how many files use each stretch, and how many are noted for it.
void Checker::Sweep(Volume& v)
{
    const auto& x = v.extents; using End = std::pair<U64, std::size_t>; std::vector<End> open; const auto later = [](const End& a, const End& b) { return a.first > b.first; };
    std::int64_t files = 0, refs = 0, fresh = 0; std::size_t i = 0; std::pair<const char*, U64> last{}; U64 at = 0;
    const auto count = [&](const Extent& e, int by) { const auto kind = e.owner & KindMask; if (kind == InFile) files += by; else { refs += by * std::int64_t(e.refs); if (kind == New) fresh += by; } };
    const auto report = [&](const char* code, const char* text, bool error) {
        U64 owner = 0; for (const auto& [end, n] : open) if ((x[n].owner & KindMask) == InFile) { owner = x[n].owner; break; }
        if (last == std::pair(code, owner)) return;
        last = {code, owner}; Add(code, error, text, &v, owner ? FileOf(v, owner) : 0); };
    while (i < x.size() || !open.empty()) {
        const auto next = (std::min)(i < x.size() ? x[i].start : None, open.empty() ? None : open.front().first);
        if (!open.empty() && next > at) {
            if (fresh > 1) report("SpaceUsedTwice", "The same place on the drive is noted twice for files.", true);
            else if (!fresh) report("SpaceNotReserved", "The file uses space that is not reserved for it. It could be overwritten.", true);
            else if (!files && !refs) { if (v.snapshots.empty()) report("SpaceWithoutFile", "Space is reserved for file contents that no longer exist.", false); }
            else if (files != refs) { // The same contents twice in one file count once.
                std::set<U64> owners; for (const auto& [end, n] : open) if ((x[n].owner & KindMask) == InFile) owners.insert(x[n].owner);
                if (std::int64_t(owners.size()) != refs) report("ShareCountWrong", refs > std::int64_t(owners.size()) ? "More files are noted for a place on the drive than use it, so its space is never freed." : "Fewer files are noted for a place on the drive than use it. The contents of a file could be overwritten.", true); }
        }
        at = next;
        while (!open.empty() && open.front().first == at) { count(x[open.front().second], -1); std::pop_heap(open.begin(), open.end(), later); open.pop_back(); }
        for (; i < x.size() && x[i].start == at; ++i) { count(x[i], 1); open.emplace_back((std::min)(at + x[i].count, v.to), i); std::push_heap(open.begin(), open.end(), later); }
    }
}
void Checker::Contents(Volume& v) // Each place once, in the order of the drive.
{
    std::vector<std::pair<U64, U32>> pieces; constexpr U32 most = 1024; U64 total = 0;
    for (const auto& e : v.extents) if ((e.owner & KindMask) == New)
        for (U64 at = e.start, end = e.start + e.count; at < end;) {
            auto n = U32((std::min<U64>)(end - at, most));
            if (!pieces.empty() && pieces.back().first + pieces.back().second == at && pieces.back().second < most) { n = (std::min)(n, most - pieces.back().second); pieces.back().second += n; } else pieces.emplace_back(at, n);
            at += n; total += n; }
    std::atomic<std::size_t> next{0}; std::atomic<U64> done{0}; std::mutex lock; std::vector<U64> bad;
    const auto work = [&](bool main) {
        Bytes data;
        for (std::size_t i; (i = next++) < pieces.size();) {
            const auto [at, n] = pieces[i];
            if (!Read(at, n, data)) for (U32 b = 0; b < n; ++b) if (!Read(at + b, 1, data)) { const std::lock_guard held(lock); bad.push_back(at + b); }
            done += n; if (main) Tick("contents", &v, done * block_, total * block_); } };
    auto helper = std::async(std::launch::async, work, false); work(true); helper.get();
    report_.file_bytes += (total - bad.size()) * block_; std::sort(bad.begin(), bad.end()); std::map<U64, U64> hurt; // owner -> blocks
    for (const auto b : bad) {
        U64 owner = 0; if (hurt.size() < MostListed) for (const auto& e : v.extents) { if (e.start > b) break; if ((e.owner & KindMask) == InFile && b - e.start < e.count) { owner = e.owner; break; } }
        ++hurt[owner]; }
    for (const auto& [owner, blocks] : hurt) Bad("FileUnreadable", Size(blocks * block_) + " of " + (owner ? "this file" : "the file contents") + " cannot be read from the drive.", &v, owner ? FileOf(v, owner) : 0);
}

// ---- volumes ------------------------------------------------------------------------------
void Checker::Snapshots(Volume& v)
{
    const auto root = Get<U64>(v.super, 0x98); const auto noted = Get<U64>(v.super, 0xd8); std::map<std::string, U64> names;
    if (root) {
        Tree t{"list of snapshots", Home::Physical, Order::Records, kObjectTypeSnapMetaTree, root, &v};
        Walk(t, [&](Span k, Span value) {
            const auto key = Le<U64>(k.data()), length = U64(Get<U16>(value, 48)); bool ok = false;
            if (key >> 60 == 1 && value.size() == 50 + length && length > 1 && (key & IdMask) <= xid_) { ok = true;
                v.snapshots.push_back({key & IdMask, std::string(reinterpret_cast<const char*>(value.data() + 50), length - 1), Le<U64>(value.data() + 8), Le<U64>(value.data())}); }
            if (key >> 60 == 11 && value.size() == 8) { ok = true; names.emplace(std::string(reinterpret_cast<const char*>(k.data() + 10), k.size() - 11), Le<U64>(value.data())); }
            if (!ok) { t.complete = complete_ = false; Bad("TreeDamaged", "The list of snapshots holds an invalid entry.", &v); } });
        v.allocated += t.nodes; if (!t.complete) return;
    }
    bool same = v.snapshots.size() == noted && names.size() == noted && v.map.snapshots.size() == noted;
    for (const auto& s : v.snapshots) same = same && names.contains(s.name) && names[s.name] == s.xid && std::binary_search(v.map.snapshots.begin(), v.map.snapshots.end(), s.xid);
    if (!same) Bad("SnapshotListWrong", "The lists of snapshots do not match each other.", &v);
    for (const auto& s : v.snapshots) if (s.extents) v.extent_trees.push_back(s.extents);
}
void Checker::CheckVolume(U64 oid, const Mapping& m)
{
    volumes_.push_back(std::make_unique<Volume>()); auto& v = *volumes_.back(); v.oid = oid; v.block = m.block; v.name = "Volume " + std::to_string(volumes_.size()); ++report_.volumes;
    auto super = ReadObject(m.block, oid, kObjectTypeFs, "description of a volume", &v, m.xid);
    if (super && Get<U32>(*super, 32) != kApsbMagic) { Bad("MetadataDamaged", "The description of a volume is damaged.", &v); super.reset(); complete_ = false; }
    if (!super) return;
    v.super = std::move(*super); const Span s(v.super); const auto* text = reinterpret_cast<const char*>(s.data() + 0x2c0); const auto length = strnlen(text, 256);
    const auto incompatible = Get<U64>(s, 0x38), noted = Get<U64>(s, 0x58); v.features = Get<U64>(s, 0x28); v.next_id = Get<U64>(s, 0xb0); v.names = ApfsNamePolicy::FromIncompatibleFeatures(incompatible);
    if (length && length < 256 && !NameProblem(Volume{}, s.subspan(0x2c0, length), {})) v.name.assign(text, length); else Bad("NameInvalid", "The name of the volume is invalid.", &v);
    v.encrypted = !(Get<U64>(s, 0x108) & kFsFlagUnencrypted); v.sealed = incompatible & 0x20; v.allocated = noted; LoadMap(v.map, Get<U64>(s, 0x80), &v); v.allocated = v.map.blocks;
    for (const auto& item : v.map.items) v.allocated += !(item.flags & 1);
    const auto expected = U64(U32(Get<U64>(s, 0xb8) + Get<U64>(s, 0xc0))); v.extent_trees.push_back(Get<U64>(s, 0x90)); Snapshots(v);
    if (const auto limit = Get<U64>(s, 0x50); limit && (std::max)(noted, Get<U64>(s, 0x48)) > limit) Add("SizeLimitWrong", false, "The size limit of the volume is " + Size(limit * block_) + ", but it uses or reserves more.", &v);
    if (const auto extra = Get<U64>(s, 0x3e8)) if (Claim(extra, 1, "description of a snapshot", &v)) ++v.allocated;
    v.catalog = {"list of files and folders", Home::Mapped, v.names.UsesHashedDirectoryKeys() ? Order::HashedRecords : Order::Records, kObjectTypeFsTree, Get<U64>(s, 0x88), &v, &v.map, xid_};
    const bool readable = v.map.complete && !v.encrypted && !v.sealed;
    if (v.encrypted) Add("EncryptedNotChecked", false, "This volume is encrypted. Its files and folders were not checked, because that needs the password.", &v);
    else if (v.sealed) Add("SystemNotChecked", false, "This is a sealed system volume of a Mac. Its files and folders were not checked.", &v);
    else if (readable) {
        try { const auto n = std::size_t((std::min<U64>)(expected + 1024, 20'000'000)); v.objects.reserve(n); v.links.reserve(n); v.extents.reserve((std::min)(2 * n, options_.extent_table)); } catch (const std::bad_alloc&) {}
        Current c; Walk(v.catalog, [&](Span k, Span value) { Record(v, c, k, value, false); });
        if (v.catalog.complete && v.complete) { Leave(v, c); Files(v); Loops(v); Siblings(v); Streams(v);
            if (v.highest >= v.next_id) Bad("NextNumberWrong", "The next new file would get a number that is already in use, which damages both files.", &v); } else v.links = {}, v.siblings = {};
    }
    v.objects = {}; ExtentTrees(v); U32 pass = 1;
    for (auto snap = v.snapshots.rbegin(); snap != v.snapshots.rend(); ++snap) {
        const auto old = ReadObject(snap->super, snap->super, kObjectPhysical | kObjectTypeFs, "description of a snapshot", &v, xid_); if (!old || !Claim(snap->super, 1, "description of a snapshot", &v)) continue;
        if (!readable) continue;
        auto t = v.catalog; t.what = "list of files in a snapshot"; t.root = Get<U64>(*old, 0x88); t.xid = snap->xid; t.pass = ++pass; t.snapshot = true; t.nodes = t.records = 0; t.complete = true;
        Current c; Walk(t, [&](Span k, Span value) { Record(v, c, k, value, true); });
    }
    if (!readable || !v.catalog.complete || !v.complete || !complete_) return;
    for (const auto& item : v.map.items) if (!item.seen && !(item.flags & 1) && item.oid != Get<U64>(s, 0x400)) { Add("BlockUnused", false, "The list of metadata blocks holds a block that nothing uses.", &v); break; }
    constexpr const char* kinds[] = {"Files", "Folders", "Symbolic links", "Special files"};
    for (unsigned i = 0; i < 4; ++i) if (const auto n = Get<U64>(s, 0xb8 + 8 * i); n != v.counts[i] && !(i == 0 && n - v.counts[0] + 1 <= 2)) // Apple's own count is often off by one.
        Add("CountWrong", false, std::string(kinds[i]) + " in this volume: " + std::to_string(v.counts[i]) + " found, " + std::to_string(n) + " noted.", &v);
    if (noted != v.allocated) Add("CountWrong", false, "The volume uses " + Size(v.allocated * block_, noted * block_) + ", but " + Size(noted * block_, v.allocated * block_) + " is noted.", &v);
}

// ---- free space ---------------------------------------------------------------------------
void Checker::Unlisted(U64 first, U64 count) // Used, but marked as free: name who is in danger.
{
    const Volume* found = nullptr; U64 inode = 0; std::array<std::byte, 8> key; const U64 wanted = first | 15ull << 60; std::memcpy(key.data(), &wanted, 8);
    if (report_.problems.size() < MostListed) for (const auto& v : volumes_) for (const auto root : v->extent_trees) {
        Bytes k, value; if (found || !Seek(ExtentTree(*v, root), key, k, value) || value.size() != 20 || Get<U64>(value, 0) >> 60 != 1 || first - (Get<U64>(k, 0) & IdMask) >= (Get<U64>(value, 0) & IdMask)) continue;
        found = v.get(); inode = v->encrypted ? 0 : FileOf(*v, Get<U64>(value, 8)); }
    Bad("UsedSpaceMarkedFree", std::string(found ? "This file uses " : "The drive's own records use ") + Size(count * block_) + " that are marked as free space. New files could overwrite it.", found, inode);
}
void Checker::FreeQueue(Span sm, unsigned index, U64 base, BlockSet& in)
{
    const auto at = 0xc8 + index * 0x28u; const auto root = Get<U64>(sm, at + 8); U64 total = 0; if (!root) return;
    Tree t{"list of space that is about to be freed", Home::Memory, Order::Queue, kObjectTypeSpacemanFreeQueue, root};
    Walk(t, [&](Span k, Span value) {
        const auto first = Le<U64>(k.data() + 8), count = value.data() ? Le<U64>(value.data()) : 1; total += count;
        if (Le<U64>(k.data()) > xid_ || first < base || !count || first - base >= in.Size() || count > in.Size() - (first - base)) { t.complete = complete_ = false; return Bad("TreeDamaged", "The list of space that is about to be freed holds an invalid entry.", nullptr); }
        if (!in.Mark(first - base, count)) Bad("UsedSpaceMarkedFree", "Space that is still in use (" + Size(count * block_) + ") is about to be freed. New files could overwrite it."); });
    if (t.complete && total != Get<U64>(sm, at)) Bad("FreeSpaceCountWrong", "The noted amount of space that is about to be freed is wrong.");
}
void Checker::Space(const ContainerCheckpointView& view)
{
    const auto damaged = [&](const char* why) { Bad("SpaceMapDamaged", std::string("The map of free space is damaged: ") + why + "."); };
    const auto m = memory_.find(view.superblock.spaceman_oid); Bytes bytes;
    if (m == memory_.end() || (m->second.type & kObjectTypeMask) != kObjectTypeSpaceman) return damaged("its description is missing");
    if (!Read(m->second.physical_block, Up(m->second.size_bytes, block_), bytes) || !VerifyObjectChecksum(Span(bytes), m->second.size_bytes)) return damaged("its description cannot be read");
    memory_seen_.insert(m->first); report_.metadata_blocks += Up(m->second.size_bytes, block_); const Span sm(bytes.data(), m->second.size_bytes);
    const U64 per_chunk = block_ * 8ull, per_table = (block_ - 40) / 32, per_list = (block_ - 40) / 8, chunks = Up(blocks_, per_chunk), tables = Up(chunks, per_table), lists = tables > per_list ? Up(tables, per_list) : 0;
    const U64 pool_count = Get<U64>(sm, 0x98), pool_base = Get<U64>(sm, 0xb0), ring = Get<U32>(sm, 0xa4), ring_base = Get<U64>(sm, 0xa8), pool_maps = Get<U32>(sm, 0xa0); const std::size_t addresses = Get<U32>(sm, 0x50), indexes = Get<U32>(sm, 0x148);
    if (Get<U32>(sm, 0x20) != block_ || Get<U32>(sm, 0x24) != per_chunk || Get<U32>(sm, 0x28) != per_table || Get<U32>(sm, 0x2c) != per_list || Get<U64>(sm, 0x30) != blocks_ || Get<U64>(sm, 0x38) != chunks ||
        Get<U32>(sm, 0x40) != tables || Get<U32>(sm, 0x44) != lists || Get<U64>(sm, 0x60) || Get<U64>(sm, 0x68) || Get<U64>(sm, 0x70)) return damaged("it does not fit the size of the drive");
    if (!InDrive(pool_base, pool_count) || !InDrive(ring_base, ring) || pool_maps != Up(pool_count, per_chunk) || addresses + (lists ? lists : tables) * 8 > sm.size() || indexes + std::size_t(pool_maps) * 2 > sm.size()) return damaged("an address in it is invalid");
    Claim(pool_base, pool_count, "map of free space"); Claim(ring_base, ring, "map of free space"); BlockSet pool; pool.Reset(pool_count, U32(per_chunk)); bool sound = true;
    const auto in_pool = [&](U64 b) { const bool ok = b >= pool_base && b - pool_base < pool_count && pool.Mark(b - pool_base, 1); if (!ok && sound) { sound = false; damaged("an address in it is invalid or used twice"); } return ok; };
    const auto addresses_at = [&](Span from, std::size_t at, U64 n) { std::vector<U64> out; for (U64 i = 0; i < n; ++i) { const auto b = Get<U64>(from, at + i * 8); if (!in_pool(b)) return std::vector<U64>{}; out.push_back(b); } return out; };
    // Reads one kind of table and hands out those that are what they should be.
    const auto each = [&](const std::vector<U64>& at, U32 type, U64 total, U64 per, auto&& use) {
        const auto b = Start(at); Finish(*this, *b);
        for (std::size_t i = 0; i < at.size(); ++i) {
            const auto s = At(*b, i); const auto n = (std::min)(per, total - i * per);
            if (b->state[i] != State::Good || Get<U64>(s, 8) != at[i] || (Get<U32>(s, 24) & 0xc000ffff) != (kObjectPhysical | type) || Get<U64>(s, 16) > xid_ || Get<U32>(s, 32) != i || Get<U32>(s, 36) != n) { sound = false; damaged("a table of it cannot be used"); continue; }
            ++report_.metadata_blocks; use(s, i, n); } };
    auto cibs = addresses_at(sm, addresses, lists ? lists : tables);
    if (lists && sound) { const auto cabs = std::move(cibs); cibs.clear(); each(cabs, kObjectTypeSpacemanCab, tables, per_list, [&](Span s, std::size_t, U64 n) { const auto part = addresses_at(s, 0x28, n); cibs.insert(cibs.end(), part.begin(), part.end()); }); }
    if (!sound) { complete_ = false; return; }
    struct Chunk { U64 index, bitmap; U32 blocks, free; }; std::vector<Chunk> with_map; with_map.reserve(chunks); U64 free = 0, unowned = 0, unowned_runs = 0, run = 0, run_start = 0; bool previous_unowned = false;
    FreeQueue(sm, 1, 0, used_); FreeQueue(sm, 0, pool_base, pool);
    each(cibs, kObjectTypeSpacemanCib, chunks, per_table, [&](Span s, std::size_t table, U64 n) {
        for (U64 i = 0; i < n; ++i) {
            const auto at = 0x28 + i * 32, index = table * per_table + i; const Chunk c{index, Get<U64>(s, at + 24), U32((std::min)(per_chunk, blocks_ - index * per_chunk)), Get<U32>(s, at + 20) & 0xfffff};
            free += c.free; if (Get<U64>(s, at) > xid_ || Get<U64>(s, at + 8) != index * per_chunk || (Get<U32>(s, at + 16) & 0xfffff) != c.blocks || c.free > c.blocks) { sound = false; damaged("a table of it holds an invalid entry"); }
            else if (!c.bitmap || in_pool(c.bitmap)) with_map.push_back(c); } });
    if (free != Get<U64>(sm, 0x48)) Bad("FreeSpaceCountWrong", "The noted amount of free space is wrong: " + Size(Get<U64>(sm, 0x48) * block_, free * block_) + " instead of " + Size(free * block_, Get<U64>(sm, 0x48) * block_) + ".");
    const auto compare = [&](const Chunk& c, Span map, const BlockSet& real, U64 base, bool main) {
        U32 marked = 0;
        for (U32 w = 0; w * 64 < c.blocks; ++w) {
            const auto mask = c.blocks - w * 64 >= 64 ? None : (1ull << (c.blocks - w * 64)) - 1; const auto disk = (map.empty() ? 0 : Le<U64>(map.data() + w * 8)) & mask, have = real.Word(std::size_t(c.index), w) & mask; marked += std::popcount(disk);
            if (disk == have) { if (run) { main ? Unlisted(run_start, run) : damaged("a part of it is marked as free"); run = 0; } previous_unowned = false; continue; }
            for (U32 b = 0; b < 64 && w * 64 + b < c.blocks; ++b) {
                const bool d = disk >> b & 1, h = have >> b & 1;
                if (h && !d) { if (!run++) run_start = base + c.index * per_chunk + w * 64 + b; } else if (run) { main ? Unlisted(run_start, run) : damaged("a part of it is marked as free"); run = 0; }
                if (d && !h) { ++unowned; unowned_runs += !previous_unowned; } previous_unowned = d && !h; } }
        if (main && marked != c.blocks - c.free) Bad("FreeSpaceCountWrong", "The noted amount of free space is wrong for one part of the drive.");
    };
    const auto maps = [&](std::span<const Chunk> part, const BlockSet& real, U64 base, bool main) {
        std::vector<U64> at; for (const auto& c : part) if (c.bitmap) at.push_back(c.bitmap);
        std::unique_ptr<Batch> b; if (!at.empty()) { b = Start(at, false); Finish(*this, *b); }
        std::size_t i = 0;
        for (const auto& c : part) {
            if (c.bitmap && b->state[i] != State::Good) { ++i; sound = false; damaged("a part of it cannot be read"); continue; }
            compare(c, c.bitmap ? At(*b, i++) : Span{}, real, base, main); report_.metadata_blocks += c.bitmap != 0; } };
    for (std::size_t i = 0; i < with_map.size(); i += WindowNodes / 4) { Look(); Tick("space", nullptr, i, with_map.size()); maps(std::span(with_map).subspan(i, (std::min)(with_map.size() - i, WindowNodes / 4)), used_, 0, true); }
    if (run) Unlisted(run_start, run);
    run = 0; const auto main_unowned = unowned, main_runs = unowned_runs; unowned = 0; previous_unowned = false; std::vector<Chunk> own;
    for (U64 i = 0; i < pool_maps; ++i) { const auto n = Get<U16>(sm, indexes + i * 2); if (n >= ring) return damaged("an address in it is invalid"); own.push_back({i, ring_base + n, U32((std::min)(per_chunk, pool_count - i * per_chunk)), 0}); }
    if (sound) maps(own, pool, pool_base, false);
    if (run) damaged("a part of it is marked as free");
    U64 kept = 0; for (const auto& v : volumes_) kept += Get<U64>(v->super, 0x48);
    if (complete_ && kept != Get<U64>(sm, 0xb8)) Add("CountWrong", false, "The noted amount of space kept free for volumes is wrong.");
    // Deleted volumes and snapshots are cleared in steps; until then nothing names their blocks. The keys of an encrypted volume are stored encrypted.
    U64 keys = 0; for (const auto& v : volumes_) if (v->encrypted) keys += 16;
    Bytes reaper; const auto r = memory_.find(view.superblock.reaper_oid); const bool pending = r == memory_.end() || !Read(r->second.physical_block, 1, reaper) || Get<U64>(reaper, 0x30);
    if (!complete_ || !sound || pending) return;
    if (main_unowned > keys) Add("SpaceLost", false, "Lost space: " + Size(main_unowned * block_) + " (places: " + std::to_string(main_runs) + ") of the drive are marked as used, but belong to nothing. No file is affected.");
    if (unowned) Add("SpaceLost", false, "The map of free space keeps " + std::to_string(unowned) + " blocks that it does not use. No file is affected.");
}

// ---- the whole check ----------------------------------------------------------------------
void Checker::Run()
{
    Bytes zero; std::string why; Look();
    if (!source_.Read(0, 4096, zero) || zero.size() != 4096) { Look(); throw Stop{"DriveUnreadable: The beginning of the drive cannot be read."}; }
    const auto size = Get<U32>(zero, 36); if (Get<U32>(zero, 32) != kNxsbMagic) throw Stop{"NotApfs: This is not an APFS drive, or its beginning is destroyed."};
    if (size < 4096 || size > 65536 || size & (size - 1)) { Bad("ContainerDamaged", "The description of the drive is damaged."); return; }
    block_ = size; if (block_ != 4096 && !Read(0, 1, zero)) throw Stop{"DriveUnreadable: The beginning of the drive cannot be read."};
    const auto first = ParseNxSuperblock(zero, false); if (!first) { Bad("ContainerDamaged", "The description of the drive at its beginning is damaged."); return; }
    if (first->incompatible_features & kNxIncompatFusion) throw Stop{"FusionNotSupported: This is one half of a Fusion Drive. Fusion Drives cannot be checked."};
    if (first->block_count > source_.SizeBytes() / block_) { Bad("ContainerTooLarge", "The drive says it is larger than the space it lies in. Files at its end are missing."); return; }
    blocks_ = first->block_count; std::set<U64, std::greater<>> states; Bytes b; U64 newest_size = 0;
    for (U64 i = 0; i < first->xp_desc_block_count && InDrive(first->xp_desc_base_block + i, 1); ++i)
        if (Read(first->xp_desc_base_block + i, 1, b) && Get<U32>(b, 32) == kNxsbMagic && VerifyObjectChecksum(Span(b), block_)) {
            const auto xid = Get<U64>(b, 16); if (states.empty() || xid > *states.begin()) newest_size = Get<U64>(b, 40); states.insert(xid); }
    std::optional<ContainerCheckpointView> view; bool newest = true;
    for (const auto xid : states) {
        Look(); if ((view = LoadContainerCheckpointView(source_, 0, blocks_ * block_, why, xid))) break;
        Present(); newest = false; }
    if (!view) { Bad("ContainerDamaged", "The drive holds no complete saved state."); return; }
    if (!VerifyObjectChecksum(Span(zero), block_)) Add("StartIncomplete", false, "The beginning of the drive was saved only in part. The drive opens all the same, and no file is affected.");
    // The beginning of the drive takes over the new size as the last step; without it the state before counts.
    if (!newest && newest_size != blocks_) Add("ResizeUnfinished", false, "Changing the size of this drive was interrupted. It has its old size, and the files are safe. Change the size again to finish.");
    else if (!newest) Add("LastSaveIncomplete", false, "The newest state of the drive was not saved completely. The state before it is used.");
    const auto& nx = view->superblock; const Span s(view->superblock_bytes); xid_ = nx.xid;
    used_.Reset(blocks_, block_ * 8); report_.metadata_blocks += nx.xp_desc_len;
    for (const auto& m : view->mappings) memory_[m.object_id] = m;
    Claim(0, 1, "beginning of the drive"); Claim(nx.xp_desc_base_block, nx.xp_desc_block_count, "list of saved states"); Claim(nx.xp_data_base_block, nx.xp_data_block_count, "list of saved states");
    for (const auto at : {0x510u, 0x570u}) if (const auto keys = Get<U64>(s, at)) Claim(keys, Get<U64>(s, at + 8), "encryption keys");
    if (const auto boot = Get<U64>(s, 0x4f8)) if (const auto jump = ReadObject(boot, boot, kObjectPhysical | 0x14, "Mac start file", nullptr, xid_); jump && Claim(boot, 1, "Mac start file"))
        for (U32 i = 0; i < (std::min)(Get<U32>(*jump, 0x2c), (block_ - 0xb0) / 16); ++i) Claim(Get<U64>(*jump, 0xb0 + i * 16), Get<U64>(*jump, 0xb8 + i * 16), "Mac start file");
    LoadMap(container_, nx.omap_oid, nullptr);
    for (const auto oid : nx.fs_oids) { const auto* m = container_.Find(oid, xid_); if (m && !(m->flags & 1)) CheckVolume(oid, *m); else if (container_.complete) { complete_ = false; Bad("VolumeMissing", "A volume of this drive is missing."); } }
    Space(*view);
}
}
DriveCheckReport CheckDrive(const catalog::RandomAccessSource& container, const DriveCheckOptions& options)
{
    DriveCheckReport report; Checker checker(container, options, report);
    try { checker.Run(); report.outcome = checker.errors_ ? DriveCheckOutcome::Problems : DriveCheckOutcome::Clean; }
    catch (const Stop& stop) { report.error = stop.error; }
    catch (const std::bad_alloc&) { report.error = "OutOfMemory: There is not enough memory to check this drive."; }
    return report;
}
}
