// The planner that works on the changed objects alone must give the same volume as the one that
// reads and rewrites everything: same records, same data places, same counters, less written.
#define APPLE_CLONE_TEST_HELPERS_ONLY
#include "AppleCloneCowTests.cpp"
#include "AppleTreeDelta.h"
#include "ApfsReadOnlyMetadataAdmission.h"
#include <random>

namespace {
using Bytes = std::vector<std::byte>;
using Rows = std::vector<BtreeRecord>;
const auto Policy = ApfsNamePolicy::FromIncompatibleFeatures(kIncompatCaseInsensitive);
constexpr auto Order = AppleBtreeKeyOrder::FileSystemHashedDirectory;

struct File { std::string name; Bytes data; Bytes note; std::uint32_t generation = 1; bool stream = false; };
struct Model
{
    std::map<std::uint64_t, File> files;
    std::uint64_t next = 5000;
};

BtreeRecord Inode(std::uint64_t id, const File& file)
{
    AppleInodeRecord inode; BtreeRecord row; std::string error;
    inode.object_id = inode.private_id = id; inode.parent_id = 2; inode.mode = 0100644;
    inode.children_or_links = 1; inode.uncompressed_size = file.data.size(); inode.write_generation = file.generation;
    AppleExtendedField stream; stream.type = 8; stream.flags = 1; stream.data.resize(40);
    PutU64LE(stream.data, 0, file.data.size()); PutU64LE(stream.data, 8, file.data.size());
    if (file.stream) inode.extended_fields.push_back(std::move(stream));
    Check(EncodeAppleInodeRecord(inode, row, error), error);
    return row;
}
void AddNames(std::uint64_t id, const File& file, Rows& rows)
{
    std::string error; BtreeRecord row;
    AppleDirectoryRecord entry; entry.parent_id = 2; entry.file_id = id; entry.flags = 8; entry.name_utf8 = file.name;
    Check(EncodeAppleDirectoryRecord(entry, Policy, row, error), error); rows.push_back(row);
    if (file.note.empty()) return;
    AppleXattrRecord note; note.object_id = id; note.name_utf8 = "user.note"; note.flags = kAppleXattrDataEmbedded; note.data = file.note;
    Check(EncodeAppleXattrRecord(note, row, error), error); rows.push_back(row);
}
std::uint64_t Counter(const Fixture& f, std::size_t offset)
{
    const auto block = f.checkpoint.volumes.front().superblock_object.physical_block * kBlockSize;
    std::uint64_t value = 0;
    for (int i = 7; i >= 0; --i) value = value << 8 | std::to_integer<std::uint64_t>(f.image[block + offset + i]);
    return value;
}
void Same(Rows a, Rows b, AppleBtreeKeyOrder order, const std::string& what)
{
    std::string error;
    Check(SortAppleBtreeRecords(a, order, error) && SortAppleBtreeRecords(b, order, error), error);
    Check(a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](const auto& x, const auto& y) {
        return x.key == y.key && x.value == y.value; }), what);
}

BuilderStore SortedSpec(unsigned owners)
{
    auto spec = CloneSpec(owners);
    std::string error;
    Check(SortAppleBtreeRecords(spec.volumes.front().filesystem_records, Order, error), error);
    return spec;
}

std::map<std::uint64_t, Bytes> AllContents(const Fixture& f, const Rows& rows)
{
    std::map<std::uint64_t, Bytes> all;
    std::string error;
    for (const auto& row : rows)
    {
        if (Type(row) == 3) all[Id(row)];
        if (Type(row) != 8) continue;
        AppleFileExtentRecord e;
        Check(DecodeAppleFileExtentRecord(row, kBlockSize, e, error), error);
        auto& data = all[Id(row)];
        data.resize((std::max)(data.size(), static_cast<std::size_t>(e.logical_address + e.length_bytes)));
        std::copy_n(f.image.begin() + e.physical_block * kBlockSize, e.length_bytes, data.begin() + e.logical_address);
    }
    return all;
}

// A snapshot shows what the volume held when it was taken, whatever is saved afterwards.
struct Snapshot { std::uint64_t xid = 0; Rows rows; std::map<std::uint64_t, Bytes> contents; };

Rows ReadSnapshot(const Fixture& f, std::uint64_t xid)
{
    VectorRandomAccessSource source(f.image);
    AppleSnapshotCatalogRecords all;
    std::string error;
    if (!LoadAppleReadOnlySnapshotCatalog(source, f.checkpoint, 101, all, error)) std::ofstream("bad.img", std::ios::binary).write(reinterpret_cast<const char*>(f.image.data()), static_cast<std::streamsize>(f.image.size()));
    Check(LoadAppleReadOnlySnapshotCatalog(source, f.checkpoint, 101, all, error), "read the snapshots: " + error);
    for (std::size_t i = 0; i < all.inventory.size(); ++i) if (all.inventory[i].xid == xid) return all.snapshots[i].filesystem;
    Check(false, "snapshot missing");
    return {};
}

Snapshot TakeSnapshot(Fixture& f, const std::string& name)
{
    Snapshot taken{f.checkpoint.container.superblock.next_xid, ReadTree(f), {}};
    taken.contents = AllContents(f, taken.rows);
    AppleVolumeTransactionPlan plan; std::string error;
    {
        VectorRandomAccessSource source(f.image);
        const VolumeSnapshotRequest request{101, name, 1700000000000000000ull, {}};
        const bool planned = PlanVolumeSnapshot(source, f.checkpoint, request, plan.commit, error);
        Check(planned, "snapshot: " + error);
    }
    Check(plan.commit.publication.before_superblock_writes.size() < 40, "a snapshot copies nothing");
    Publish(f, plan);
    VectorRandomAccessSource source(f.image);
    Check(!PlanVolumeSnapshot(source, f.checkpoint, {101, name, 1, {}}, plan.commit, error) && error == "VolumeSnapshotNameExists", "same name: " + error);
    return taken;
}

void RemoveSnapshot(Fixture& f, std::uint64_t xid)
{
    AppleVolumeTransactionPlan plan; std::string error;
    {
        VectorRandomAccessSource source(f.image);
        VolumeSnapshotRequest request{101, {}, 0, {}, xid};
        const bool planned = PlanVolumeSnapshot(source, f.checkpoint, request, plan.commit, error);
        Check(planned, "remove a snapshot: " + error);
    }
    Publish(f, plan);
}

void RandomChanges(unsigned seed, unsigned steps, bool with_snapshots = false, const char* save_as = nullptr)
{
    std::vector<Snapshot> snapshots;
    // Eight copies that share their data, as duplicating in the Finder makes them.
    constexpr unsigned kCopies = 8;
    auto spec = SortedSpec(kCopies); spec.block_count = 8192;
    Fixture fixture(spec);
    const auto other_files = fixture.checkpoint.volumes.front().superblock.file_count - kCopies;
    std::mt19937 random(seed);
    const auto pick = [&](std::uint64_t below) { return random() % below; };
    Model model;
    for (unsigned i = 0; i < kCopies; ++i) model.files[17 + i] = {"clone" + std::to_string(i), Payload(fixture, 17 + i), {}, 1, true};
    std::string error;
    std::uint64_t written = 0, written_before = 0;
    for (unsigned step = 0; step < steps; ++step)
    {
        if (with_snapshots && step % 12 == 5) snapshots.push_back(TakeSnapshot(fixture, "snapshot " + std::to_string(step)));
        if (with_snapshots && step % 17 == 16)
        {
            const auto victim = snapshots.begin() + static_cast<std::ptrdiff_t>(pick(snapshots.size()));
            RemoveSnapshot(fixture, victim->xid);
            snapshots.erase(victim);
        }
        const auto old_rows = ReadTree(fixture);
        auto next = model;
        AppleVolumeTransactionRequest full, part;
        full.volume_object_id = 101;
        std::set<std::uint64_t> touched;
        std::map<std::uint64_t, std::set<std::uint64_t>> fresh; // new data blocks by file
        std::int64_t delta = 0;
        const auto resize = [&](std::uint64_t id, std::size_t blocks) {
            auto& data = next.files[id].data; const auto old = data.size() / kBlockSize;
            data.resize(blocks * kBlockSize);
            if (blocks) next.files[id].stream = true; // stays when the file is emptied
            for (auto b = old; b < blocks; ++b) fresh[id].insert(b);
            for (auto b = blocks; b < old; ++b) fresh[id].erase(b);
        };
        const auto action = pick(10);
        if (action < 5 || next.files.size() < 20)
            for (auto n = 1 + pick(step % 9 == 0 ? 120 : 12); n--; ++delta)
            {
                const auto id = next.next++;
                next.files[id].name = (pick(2) ? "file " : "A longer name for a file in the middle of the folder ") + std::to_string(id);
                if (pick(6)) resize(id, 1 + pick(3));
                touched.insert(id);
            }
        else for (auto n = 1 + pick(action == 5 ? 60 : 6); n-- && !next.files.empty();)
        {
            const auto id = std::next(next.files.begin(), pick(next.files.size()))->first;
            auto& file = next.files[id];
            touched.insert(id); ++file.generation;
            if (action == 5) { next.files.erase(id); fresh.erase(id); if (model.files.contains(id)) --delta; }
            else if (action == 6) file.name = "renamed " + std::to_string(next.next++);
            else if (action == 7) file.note.assign(1 + pick(200), std::byte(pick(256)));
            else if (action == 8) resize(id, pick(9));
            else if (!file.data.empty()) fresh[id].insert(pick(file.data.size() / kBlockSize));
        }
        if (delta) touched.insert(2);
        full.file_count_delta = delta;
        full.last_modification_time = 1700000000000000000ull + step;

        // The same request twice: over all records, and over those of the touched files.
        Rows before;
        for (auto row : old_rows)
        {
            const auto id = Id(row), type = Type(row);
            const auto owner = type == 9 ? ReadU64LE(row.value, 0).value() : id;
            if (!touched.contains(owner)) { full.filesystem_records.push_back(row); continue; }
            before.push_back(row);
            if (type == 3 && id == 2)
            {
                AppleInodeRecord root;
                Check(ApfsExtendedRecordCodec::DecodeInode(row, root, error), error);
                root.children_or_links += static_cast<std::int32_t>(delta);
                Check(EncodeAppleInodeRecord(root, row, error), error);
                part.filesystem_records.push_back(row);
            }
            const auto found = next.files.find(id);
            if (type == 6 && found != next.files.end() && !found->second.data.empty() && !fresh.contains(id))
                part.filesystem_records.push_back(row);
            if (type != 8) continue;
            AppleFileExtentRecord extent;
            Check(DecodeAppleFileExtentRecord(row, kBlockSize, extent, error), error);
            for (std::uint64_t b = 0; b < extent.length_bytes / kBlockSize; ++b)
            {
                const auto logical = extent.logical_address / kBlockSize + b;
                const auto keep = found != next.files.end() && logical < found->second.data.size() / kBlockSize &&
                    !(fresh.contains(id) && fresh[id].contains(logical));
                if (!keep)
                {
                    auto& released = full.released_data_blocks;
                    if (b && !released.empty() && released.back().physical_block + released.back().block_count == extent.physical_block + b)
                        ++released.back().block_count;
                    else released.push_back({extent.physical_block + b, 1});
                    continue;
                }
                auto kept = extent; kept.logical_address = logical * kBlockSize; kept.length_bytes = kBlockSize; kept.physical_block += b;
                auto& rows = part.filesystem_records;
                // Neighbours stay one record, as the caller hands them over.
                if (b && !rows.empty() && Type(rows.back()) == 8 && Id(rows.back()) == id)
                {
                    AppleFileExtentRecord last;
                    Check(DecodeAppleFileExtentRecord(rows.back(), kBlockSize, last, error), error);
                    if (last.logical_address + last.length_bytes == kept.logical_address && last.logical_address >= extent.logical_address)
                    { last.length_bytes += kBlockSize; Check(EncodeAppleFileExtentRecord(last, rows.back(), error), error); continue; }
                }
                Check(EncodeAppleFileExtentRecord(kept, row, error), error);
                rows.push_back(row);
            }
        }
        for (const auto id : touched)
            if (const auto found = next.files.find(id); found != next.files.end())
            {
                part.filesystem_records.push_back(Inode(id, found->second));
                AddNames(id, found->second, part.filesystem_records);
            }
        for (const auto& [id, blocks] : fresh)
            for (const auto b : blocks)
            {
                AppleVolumeDataWrite data; data.file_private_id = id; data.logical_address = b * kBlockSize;
                data.bytes.assign(kBlockSize, std::byte(pick(256)));
                std::copy(data.bytes.begin(), data.bytes.end(), next.files[id].data.begin() + static_cast<std::ptrdiff_t>(b * kBlockSize));
                full.data_writes.push_back(std::move(data));
            }
        full.filesystem_records.insert(full.filesystem_records.end(), part.filesystem_records.begin(), part.filesystem_records.end());
        auto rows = std::move(part.filesystem_records);
        part = full;
        part.filesystem_records = std::move(rows);

        const auto what = "seed " + std::to_string(seed) + " step " + std::to_string(step) + " action " + std::to_string(action) + ": ";
        VectorRandomAccessSource source(fixture.image);
        AppleVolumeTransactionPlan expected, plan, preview;
        const bool whole = with_snapshots || PlanApplePlainCompactTransaction(source, fixture.checkpoint, full, expected, error);
        Check(whole, what + "whole-tree plan: " + error);
        Rows entries, read, references;
        std::copy_if(before.begin(), before.end(), std::back_inserter(entries), [](const auto& row) { return Type(row) == 9; });
        const bool scoped = ReadPlainVolumeObjects(source, fixture.checkpoint, 101, touched, entries, read, references, error);
        Check(scoped, what + "read of the changed files: " + error);
        Same(read, before, Order, what + "exactly the records of the changed files are read");
        auto sizes_only = part;
        std::vector<std::uint64_t> sizes;
        for (auto& data : sizes_only.data_writes) { sizes.push_back(data.bytes.size()); data.bytes.clear(); }
        const std::span<const std::uint64_t> lengths(sizes);
        const auto changed = PlanPlainVolumeSave(source, fixture.checkpoint, part, before, plan, error);
        Check(changed == PlainVolumeSaveResult::Planned, what + "plan of the change: " + error);
        Check(PlanPlainVolumeSave(source, fixture.checkpoint, sizes_only, before, preview, error, &lengths) == PlainVolumeSaveResult::Planned &&
            preview.allocation.allocated_main_blocks == plan.allocation.allocated_main_blocks &&
            preview.commit.publication.superblock_write.bytes.empty(), what + "preview without data: " + error);
        Check(with_snapshots || plan.payload_blocks == expected.payload_blocks, what + "data goes to the same place");

        const auto old_volume_blocks = fixture.checkpoint.volumes.front().superblock.space.allocated_block_count;
        const auto allocated = Counter(fixture, 0xE0), freed = Counter(fixture, 0xE8);
        written += plan.commit.publication.before_superblock_writes.size();
        written_before += expected.commit.publication.before_superblock_writes.size();
        Publish(fixture, plan);
        if (with_snapshots)
        {
            expected.filesystem_records = ReadTree(fixture);
            const auto contents = AllContents(fixture, expected.filesystem_records);
            for (const auto& [id, file] : next.files) Check(contents.contains(id) && contents.at(id) == file.data, what + "contents of every file");
            for (const auto& [id, file] : model.files) Check(next.files.contains(id) || !contents.contains(id), what + "deleted files are gone");
            for (const auto& old : snapshots)
            {
                const auto rows = ReadSnapshot(fixture, old.xid);
                Same(rows, old.rows, Order, what + "records of snapshot " + std::to_string(old.xid));
                Check(AllContents(fixture, rows) == old.contents, what + "contents of snapshot " + std::to_string(old.xid));
            }
        }
        else Same(ReadTree(fixture), expected.filesystem_records, Order, what + "same file system records");
        std::map<std::uint64_t, unsigned> references_of;
        for (const auto& row : expected.filesystem_records) if (Type(row) == 6) ++references_of[Id(row)];
        for (const auto& [id, file] : next.files)
            Check(references_of[id] == (file.stream ? 1u : 0u), what + "a data stream and its reference record go together, also without data");
        for (const auto& [id, file] : model.files)
            if (!next.files.contains(id)) Check(references_of[id] == 0, what + "no reference record is left of a deleted file");
        if (!with_snapshots) CheckGraph(fixture);
        const auto& super = fixture.checkpoint.volumes.front().superblock;
        Check(super.space.allocated_block_count - old_volume_blocks ==
            (Counter(fixture, 0xE0) - allocated) - (Counter(fixture, 0xE8) - freed), what + "block counters agree");
        Check(super.file_count == next.files.size() + other_files, what + "file count");
        model = std::move(next);
        if (!model.files.empty())
        {
            const auto& [id, file] = *std::next(model.files.begin(), pick(model.files.size()));
            Check(Payload(fixture, id) == file.data, what + "contents of a file");
        }
    }
    // With the last snapshot gone the volume is an ordinary one again, and nothing is left over.
    if (with_snapshots && seed % 2)
    {
        const auto rows = ReadTree(fixture);
        const auto contents = AllContents(fixture, rows);
        for (; !snapshots.empty(); snapshots.pop_back()) RemoveSnapshot(fixture, snapshots.back().xid);
        Same(ReadTree(fixture), rows, Order, "records without snapshots");
        Check(AllContents(fixture, rows) == contents, "contents without snapshots");
        CheckGraph(fixture);
    }
    if (save_as) std::ofstream(save_as, std::ios::binary).write(reinterpret_cast<const char*>(fixture.image.data()), static_cast<std::streamsize>(fixture.image.size()));
    if (with_snapshots) { std::cout << "seed=" << seed << " snapshots=" << snapshots.size() << " files=" << model.files.size() << '\n'; return; }
    std::cout << "seed=" << seed << " files=" << model.files.size() << " blocks written=" << written << " instead of " << written_before << '\n';
    Check(written < written_before, "a save writes only what changed");
}

// What one changed file costs must not depend on how many files there are.
std::size_t BlocksForOneChange(unsigned files)
{
    auto spec = SortedSpec(1); spec.block_count = files > 1000 ? 32768 : 8192;
    Fixture fixture(spec);
    std::string error; BtreeRecord row;
    AppleVolumeTransactionRequest add; add.volume_object_id = 101; add.file_count_delta = files;
    Rows before;
    for (const auto& record : ReadTree(fixture)) if (Type(record) == 3 && Id(record) == 2) before.push_back(record);
    Check(before.size() == 1, "root folder");
    AppleInodeRecord root;
    Check(ApfsExtendedRecordCodec::DecodeInode(before.front(), root, error), error);
    root.children_or_links += static_cast<std::int32_t>(files);
    Check(EncodeAppleInodeRecord(root, row, error), error); add.filesystem_records.push_back(row);
    File file;
    for (unsigned i = 0; i < files; ++i)
    {
        file.name = "file " + std::to_string(i);
        add.filesystem_records.push_back(Inode(5000 + i, file)); AddNames(5000 + i, file, add.filesystem_records);
    }
    {
        VectorRandomAccessSource source(fixture.image); AppleVolumeTransactionPlan plan;
        const auto added = PlanPlainVolumeSave(source, fixture.checkpoint, add, before, plan, error);
        Check(added == PlainVolumeSaveResult::Planned, "many files: " + error);
        Publish(fixture, plan);
    }
    CheckGraph(fixture);
    VectorRandomAccessSource source(fixture.image); AppleVolumeTransactionPlan plan; Rows references;
    AppleVolumeTransactionRequest change; change.volume_object_id = 101;
    const auto id = 5000ull + files / 2;
    const bool read = ReadPlainVolumeObjects(source, fixture.checkpoint, 101, {id}, {}, before, references, error);
    Check(read && before.size() == 1 && references.empty(), "one file: " + error);
    file.generation = 2; change.filesystem_records.push_back(Inode(id, file));
    const auto changed = PlanPlainVolumeSave(source, fixture.checkpoint, change, before, plan, error);
    Check(changed == PlainVolumeSaveResult::Planned, "one change: " + error);
    // Changes that undo each other: the save happens, and one node is enough.
    AppleVolumeTransactionPlan nothing; change.filesystem_records = before;
    Check(PlanPlainVolumeSave(source, fixture.checkpoint, change, before, nothing, error) == PlainVolumeSaveResult::Planned &&
        nothing.commit.publication.before_superblock_writes.size() <= plan.commit.publication.before_superblock_writes.size(), "no change: " + error);
    { auto same = fixture; Publish(same, nothing); CheckGraph(same); }
    if (files > 50000) Check(fixture.checkpoint.volumes.front().superblock.file_count > 50000 &&
        ReadTree(fixture).size() > 2ull * files, "a tree of more than 4,096 nodes can be read");
    const auto blocks = plan.commit.publication.before_superblock_writes.size();
    std::cout << "files=" << files << " blocks for one change=" << blocks << '\n';
    return blocks;
}

void SaveRefusals()
{
    // Writing to a file that shares its blocks leaves the other file alone.
    Fixture shared(SortedSpec(2));
    VectorRandomAccessSource source(shared.image);
    AppleVolumeTransactionRequest request; request.volume_object_id = 101;
    Rows before;
    for (const auto& row : ReadTree(shared)) if (Id(row) == 17)
    {
        before.push_back(row);
        if (Type(row) == 8) request.released_data_blocks.push_back({kShared, 4}); else request.filesystem_records.push_back(row);
    }
    request.data_writes.push_back({17, 0, 0, Bytes(4 * kBlockSize, std::byte{1})});
    AppleVolumeTransactionPlan plan; std::string error;
    const auto result = PlanPlainVolumeSave(source, shared.checkpoint, request, before, plan, error);
    Check(result == PlainVolumeSaveResult::Planned, "shared blocks: " + std::to_string(static_cast<int>(result)) + error);
    const auto other = Payload(shared, 18);
    Publish(shared, plan);
    CheckGraph(shared);
    Check(Payload(shared, 18) == other && Payload(shared, 17) == Bytes(4 * kBlockSize, std::byte{1}), "contents after writing to a shared file");
    // A release the records do not show, and a volume that is not there.
    Fixture plain(SortedSpec(1));
    VectorRandomAccessSource plain_source(plain.image);
    auto wrong = request; wrong.released_data_blocks = {{kShared, 3}};
    Check(PlanPlainVolumeSave(plain_source, plain.checkpoint, wrong, before, plan, error) == PlainVolumeSaveResult::Refused &&
        error == "AppleVolumeReleaseSetMismatch" && Empty(plan), "release set: " + error);
    wrong = request; wrong.volume_object_id = 999;
    Check(PlanPlainVolumeSave(plain_source, plain.checkpoint, wrong, before, plan, error) == PlainVolumeSaveResult::Refused &&
        error == "AppleVolumeTransactionVolumeMissing", "volume: " + error);
    // A quota that the change would exceed.
    auto spec = SortedSpec(1);
    spec.volumes.front().quota_block_count = plain.checkpoint.volumes.front().superblock.space.allocated_block_count;
    Fixture limited(spec);
    VectorRandomAccessSource limited_source(limited.image);
    auto grown = request; grown.data_writes.push_back({17, 4 * kBlockSize, 0, Bytes(8 * kBlockSize, std::byte{2})});
    Check(PlanPlainVolumeSave(limited_source, limited.checkpoint, grown, before, plan, error) == PlainVolumeSaveResult::Refused &&
        error == "AppleVolumeQuotaExceeded" && Empty(plan), "quota: " + error);
}
}

int main(int argc, char** argv)
{
    try
    {
        SaveRefusals();
        const auto few = BlocksForOneChange(100), many = BlocksForOneChange(60000);
        Check(many <= few + 4, "one change costs the same on a full volume");
        const auto first = argc > 1 ? std::stoul(argv[1]) : 1ul, count = argc > 2 ? std::stoul(argv[2]) : 3ul;
        for (auto seed = first; seed < first + count; ++seed)
        {
            RandomChanges(static_cast<unsigned>(seed), 120);
            RandomChanges(static_cast<unsigned>(seed), 80, true, argc > 3 ? argv[3] : nullptr);
        }
        std::cout << "PASS PlainVolumeSaveTests checks=" << checks << '\n';
        return 0;
    }
    catch (const std::exception& error) { std::cerr << "FAIL PlainVolumeSaveTests: " << error.what() << '\n'; return 1; }
}
