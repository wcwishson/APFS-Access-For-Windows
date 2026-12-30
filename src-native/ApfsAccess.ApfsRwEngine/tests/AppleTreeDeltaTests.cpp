// The node-level tree update against a plain sorted map: after every batch of changes the tree on
// the "disk" must hold exactly the map's records, pass the strict reader, and touch few nodes.
#include "../src/AppleTreeDelta.h"

#include <cstdio>
#include <cstdlib>
#include <random>

using namespace apfsaccess;
using namespace apfsaccess::rw;

namespace
{
std::size_t checks = 0;
void Check(bool ok, const char* what, const std::string& detail = {})
{
    ++checks;
    if (ok) return;
    std::printf("FAIL after %zu checks: %s %s\n", checks, what, detail.c_str());
    std::exit(1);
}

using Bytes = std::vector<std::byte>;
void Put(Bytes& bytes, std::uint64_t value, int width)
{
    for (int i = 0; i < width; ++i) bytes.push_back(static_cast<std::byte>(value >> (8 * i)));
}

struct Disk final : catalog::RandomAccessSource
{
    std::map<std::uint64_t, Bytes> blocks;
    mutable std::size_t reads = 0;
    std::uint64_t SizeBytes() const override { return 1ull << 40; }
    bool Read(std::uint64_t at, std::size_t size, Bytes& out) const override
    {
        ++reads;
        const auto found = blocks.find(at / 4096);
        if (found == blocks.end() || at % 4096 || size != 4096) return false;
        out = found->second;
        return true;
    }
};

struct Tree
{
    AppleBtreeKeyOrder order;
    Disk disk;
    std::map<std::uint64_t, AppleTreeMapping> object_map; // of a virtual tree
    catalog::AppleObjectLocation root;
    std::map<Bytes, Bytes> model;
    std::uint64_t next_block = 100, next_oid = 5000, xid = 1;

    explicit Tree(AppleBtreeKeyOrder kind) : order(kind)
    {
        AppleBtreeOptions options;
        options.block_size = 4096; options.xid = 1; options.key_order = order;
        root.type = Physical() ? catalog::kObjectPhysical : 0;
        root.type |= catalog::kObjectTypeBtree;
        options.storage_type = root.type & catalog::kObjectStorageTypeMask;
        options.subtype = root.subtype = Physical() ? catalog::kObjectTypeBlockRefTree : catalog::kObjectTypeFsTree;
        options.tree_flags = Physical() ? kAppleBtreePhysical | kAppleBtreeKvNonAligned : kAppleBtreeKvNonAligned;
        if (order == AppleBtreeKeyOrder::ObjectMap)
        {
            options.subtype = root.subtype = catalog::kObjectTypeOmap;
            options.tree_flags = kAppleBtreePhysical;
            options.fixed_key_size = options.fixed_value_size = 16;
        }
        options.root_physical_block = next_block++;
        options.root_object_id = Physical() ? options.root_physical_block : 1028;
        AppleSerializedBtree tree;
        std::string error;
        Check(SerializeAppleBtree({}, options, tree, error), "empty tree", error);
        Store(tree, {{1028, 0, options.root_physical_block}});
    }
    bool Physical() const { return order != AppleBtreeKeyOrder::FileSystemCaseSensitive; }

    void Store(const AppleSerializedBtree& tree, const std::vector<AppleTreeUpdate::Remap>& remaps)
    {
        for (const auto& object : tree.objects)
            Check(disk.blocks.emplace(object.location.physical_block, object.bytes).second, "block written once");
        root.object_id = tree.root_object_id; root.physical_block = tree.root_physical_block;
        if (Physical()) return;
        for (const auto& remap : remaps)
        {
            const auto old = object_map.find(remap.oid);
            Check((old == object_map.end() ? 0 : old->second.xid) == remap.old_xid, "remap names the entry it replaces");
            if (remap.block) object_map[remap.oid] = {remap.block, xid}; else object_map.erase(remap.oid);
        }
    }
    AppleTreeReader Reader() const
    {
        AppleTreeReader::Resolve resolve;
        if (!Physical()) resolve = [this](std::uint64_t oid, std::string&) -> std::optional<AppleTreeMapping> {
            const auto found = object_map.find(oid);
            return found == object_map.end() ? std::nullopt : std::optional(found->second);
        };
        return AppleTreeReader(disk, root, 4096, xid, order, resolve);
    }
    // Returns how many nodes the batch wrote.
    std::size_t Change(const std::map<Bytes, std::optional<Bytes>>& batch)
    {
        std::vector<catalog::BtreeRecord> before, after;
        for (const auto& [key, value] : batch)
        {
            if (const auto old = model.find(key); old != model.end()) before.push_back({key, old->second});
            if (value) after.push_back({key, *value});
        }
        std::vector<AppleTreeChange> changes;
        std::string error;
        Check(DiffAppleTreeRecords(before, after, order, changes, error), "difference", error);
        auto reader = Reader();
        Check(reader.Open(error), "tree opens", error);
        AppleTreeUpdate update;
        Check(update.Plan(reader, changes, error), "plan", error);
        Check(changes.empty() == (update.NodesToWrite() == 0), "nothing to write without a change");
        if (changes.empty()) return 0;
        ++xid;
        std::vector<std::uint64_t> blocks;
        for (std::size_t i = 0; i < update.NodesToWrite(); ++i) blocks.push_back(next_block++);
        AppleSerializedBtree tree;
        const auto remaps = update.Remaps(next_oid, blocks);
        Check(update.Build(xid, blocks, next_oid, tree, error), "build", error);
        next_oid += Physical() ? 0 : update.NewNodes();
        for (const auto block : update.ReleasedBlocks()) Check(disk.blocks.erase(block) == 1, "released block was in use, once");
        Store(tree, remaps);
        for (const auto& [key, value] : batch)
            if (value) model[key] = *value; else model.erase(key);
        return blocks.size();
    }
    void Verify(std::mt19937_64& random) const
    {
        catalog::BtreeReadPolicy policy;
        std::vector<std::uint64_t> visited;
        policy.enforce_object_identity = policy.require_complete_traversal = policy.reject_unsupported_flags = true;
        policy.root_object_id = root.object_id; policy.storage_type = root.type; policy.subtype = root.subtype;
        policy.visited_physical_blocks = &visited;
        if (!Physical()) policy.virtual_child_resolver = [this](std::uint64_t oid, std::string&) {
            std::optional<catalog::BtreeVirtualChildMapping> found;
            if (const auto at = object_map.find(oid); at != object_map.end())
            {
                found.emplace();
                found->physical_block = at->second.physical_block; found->xid = at->second.xid; found->size = 4096;
            }
            return found;
        };
        catalog::BtreeRoutingPolicy routing;
        routing.compare_keys = [this](const Bytes& left, const Bytes& right, std::string& error) -> std::optional<int> {
            if (left == right) return 0;
            const Bytes value(order == AppleBtreeKeyOrder::ObjectMap ? 16 : 0);
            std::vector<catalog::BtreeRecord> pair{{left, value}, {right, value}};
            if (order == AppleBtreeKeyOrder::PhysicalExtent)
                return catalog::ReadU64LE(left, 0) < catalog::ReadU64LE(right, 0) ? -1 : 1;
            if (!SortAppleBtreeRecords(pair, order, error)) return std::nullopt;
            return pair[0].key == left ? -1 : 1;
        };
        std::vector<catalog::BtreeRecord> records;
        std::string error;
        Check(catalog::ReadBtreeLeafRecords(disk, 4096, root.physical_block, Physical(), 0, xid, policy, routing, records, error),
            "strict reader accepts the tree", error);
        Check(visited.size() == disk.blocks.size(), "no node is lost or left over");
        Check(records.size() == model.size(), "record count");
        for (const auto& record : records)
        {
            const auto at = model.find(record.key);
            Check(at != model.end() && at->second == record.value, "record content");
        }
        auto reader = Reader();
        Check(reader.Open(error), "tree opens again", error);
        Check(reader.KeyCount() == model.size() && reader.NodeCount() == visited.size(), "root counts");
        if (model.empty()) return;
        for (int i = 0; i < 5; ++i)
        {
            auto at = model.begin();
            std::advance(at, random() % model.size());
            std::optional<catalog::BtreeRecord> found;
            Check(reader.ReadKey(at->first, found, error) && found && found->value == at->second, "a key is found", error);
        }
        auto missing = model.begin()->first;
        const auto was = disk.reads;
        std::optional<catalog::BtreeRecord> found;
        Check(reader.ReadKey(missing, found, error) && found && disk.reads - was <= 4, "a lookup reads one path only");
    }
};

Bytes Key(AppleBtreeKeyOrder order, std::uint64_t id, std::mt19937_64& random)
{
    Bytes key;
    if (order == AppleBtreeKeyOrder::PhysicalExtent) Put(key, (2ull << 60) | (id + 1), 8);
    else if (order == AppleBtreeKeyOrder::ObjectMap) { Put(key, id + 1, 8); Put(key, 1 + id % 3, 8); }
    else if (id % 3) Put(key, ((id % 3 == 1 ? 3ull : 6ull) << 60) | (id / 3 + 16), 8);
    else
    {
        const std::string name = "file-" + std::to_string(id * 2654435761u % 1000003) + std::string(id % 40, 'x') + '\0';
        Put(key, (9ull << 60) | (id % 5 + 2), 8);
        Put(key, name.size(), 2);
        for (const char c : name) key.push_back(static_cast<std::byte>(c));
    }
    (void)random;
    return key;
}
Bytes Value(AppleBtreeKeyOrder order, std::uint64_t id, std::mt19937_64& random)
{
    Bytes value;
    if (order == AppleBtreeKeyOrder::PhysicalExtent)
    { Put(value, (1ull << 60) | (1 + random() % 9), 8); Put(value, id + 7, 8); Put(value, 1, 4); }
    else if (order == AppleBtreeKeyOrder::ObjectMap) { Put(value, 0, 4); Put(value, 4096, 4); Put(value, 1 + random() % 99999, 8); }
    else for (auto left = 4 + random() % 200; left; --left) value.push_back(static_cast<std::byte>(random()));
    return value;
}

void Run(AppleBtreeKeyOrder order, const char* name, std::uint64_t seed)
{
    std::mt19937_64 random(seed);
    Tree tree(order);
    std::uint64_t next = 0;
    // Growth in rising order, as copying files does.
    for (int round = 0; round < 60; ++round)
    {
        std::map<Bytes, std::optional<Bytes>> batch;
        for (int i = 0; i < 200; ++i, ++next) batch[Key(order, next, random)] = Value(order, next, random);
        tree.Change(batch);
        if (round % 10 == 9) tree.Verify(random);
    }
    const auto full = tree.disk.blocks.size();
    // One changed record costs one path.
    const auto one = Key(order, next / 2, random);
    Check(tree.Change({{one, Value(order, next / 2, random)}}) <= 4, "one change writes one path");
    Check(tree.Change({{one, tree.model.at(one)}}) == 0, "the same value again writes nothing");
    for (int round = 0; round < 250; ++round)
    {
        std::map<Bytes, std::optional<Bytes>> batch;
        const auto size = random() % (round % 7 ? 30 : 600);
        for (std::uint64_t i = 0; i < size; ++i)
        {
            const auto id = random() % (next + 200);
            const auto key = Key(order, id, random);
            if (random() % 2 && tree.model.contains(key)) batch[key] = std::nullopt;
            else batch[key] = Value(order, id, random);
        }
        tree.Change(batch);
        if (round % 5 == 0) tree.Verify(random);
    }
    // Shrinking to nothing gives the space back on the way.
    while (!tree.model.empty())
    {
        std::map<Bytes, std::optional<Bytes>> batch;
        for (const auto& [key, value] : tree.model) if (random() % 3 == 0 || tree.model.size() < 20) batch[key] = std::nullopt;
        tree.Change(batch);
        tree.Verify(random);
    }
    Check(tree.disk.blocks.size() == 1, "an emptied tree is one node");
    tree.Change({{one, Value(order, next / 2, random)}});
    tree.Verify(random);
    std::printf("PASS %s (seed %llu, %zu nodes when full)\n", name, static_cast<unsigned long long>(seed), full);
}
}

int main()
{
    std::string error;
    for (const auto seed : {1ull, 2ull, 3ull})
    {
        Run(AppleBtreeKeyOrder::FileSystemCaseSensitive, "file system tree", seed);
        Run(AppleBtreeKeyOrder::PhysicalExtent, "extent reference tree", seed);
        Run(AppleBtreeKeyOrder::ObjectMap, "object map tree", seed);
    }
    Tree tree(AppleBtreeKeyOrder::ObjectMap);
    auto reader = tree.Reader();
    AppleTreeUpdate update;
    std::mt19937_64 random(4);
    Check(reader.Open(error) && !update.Plan(reader, {{Key(AppleBtreeKeyOrder::ObjectMap, 5, random), std::nullopt}}, error) &&
        error == "AppleTreeRemovedKeyMissing", "removing an absent key is refused");
    tree.disk.blocks.begin()->second[200] ^= std::byte{1};
    Check(!tree.Reader().Open(error) && error == "AppleTreeNodeIdentityInvalid", "a damaged node is refused");
    std::printf("AppleTreeDeltaTests: %zu checks, 0 failures\n", checks);
}
