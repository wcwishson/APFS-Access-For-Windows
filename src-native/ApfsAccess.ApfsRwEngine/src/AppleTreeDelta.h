#pragma once
// Node-level reading and copy-on-write updating of an existing Apple B-tree. The cost follows the
// records that are read or changed, not the size of the tree.
#include "ApfsTransactionWriter.h"

#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <unordered_map>

namespace apfsaccess::rw
{

struct AppleTreeMapping { std::uint64_t physical_block = 0, xid = 0; };

struct AppleTreeNode
{
    std::uint16_t level = 0;
    std::vector<catalog::BtreeRecord> records; // an inner node's values are its children's object ids
};

class AppleTreeReader
{
public:
    // Finds a virtual node through the object map. Empty for a tree of physical nodes.
    using Resolve = std::function<std::optional<AppleTreeMapping>(std::uint64_t oid, std::string& error)>;
    // Which records to read. `meets` tells whether a child whose keys start at `first` and end before
    // `next` (null: at the end of the tree) can hold any of them, so each node is visited at most once.
    struct Selection
    {
        std::function<bool(const catalog::BtreeRecord& record)> contains;
        std::function<bool(const std::vector<std::byte>& first, const std::vector<std::byte>* next)> meets;
    };

    AppleTreeReader(const catalog::RandomAccessSource& source, const catalog::AppleObjectLocation& root,
        std::uint32_t block_size, std::uint64_t max_xid, AppleBtreeKeyOrder order, Resolve resolve);

    // Reads and checks the root; every other call needs it to have succeeded.
    [[nodiscard]] bool Open(std::string& error);
    // Appends the selected records, in key order.
    [[nodiscard]] bool Read(const Selection& selection, std::vector<catalog::BtreeRecord>& out, std::string& error) const;
    [[nodiscard]] bool ReadKey(const std::vector<std::byte>& key, std::optional<catalog::BtreeRecord>& out,
        std::string& error) const;

    [[nodiscard]] bool Physical() const noexcept { return !resolve_; }
    [[nodiscard]] std::uint64_t KeyCount() const noexcept { return key_count_; }
    [[nodiscard]] std::uint64_t NodeCount() const noexcept { return node_count_; }

private:
    friend class AppleTreeUpdate;
    [[nodiscard]] bool Load(std::uint64_t oid, bool root, std::optional<std::uint16_t> level,
        AppleTreeNode& out, AppleTreeMapping& where, std::string& error) const;

    const catalog::RandomAccessSource& source_;
    catalog::AppleObjectLocation root_;
    std::uint64_t max_xid_;
    Resolve resolve_;
    AppleBtreeOptions shape_; // the tree's fixed layout; identities and xid stay empty
    AppleTreeNode root_node_;
    AppleTreeMapping root_where_;
    std::uint64_t key_count_ = 0, node_count_ = 0;
    mutable std::unordered_map<std::uint64_t, AppleTreeNode> nodes_; // those read so far, by object id
};

// A record to write, or (without a value) a record to remove.
struct AppleTreeChange
{
    std::vector<std::byte> key;
    std::optional<std::vector<std::byte>> value;
};

// The records that differ between two versions of the same key ranges, in key order.
[[nodiscard]] bool DiffAppleTreeRecords(std::vector<catalog::BtreeRecord> before,
    std::vector<catalog::BtreeRecord> after, AppleBtreeKeyOrder order,
    std::vector<AppleTreeChange>& out, std::string& error);

class AppleTreeUpdate
{
public:
    // One object map entry the update makes necessary; `old_xid` 0 if no entry goes, `block` 0 for a removed
    // node, `deleted` if that one stays visible to a snapshot and needs a note that it ends here.
    struct Remap { std::uint64_t oid = 0, old_xid = 0, block = 0; bool deleted = false; };

    // Works out which nodes change. `changes` must be sorted and hold each key once; removing
    // an absent key is an error. Nothing is written and `reader` must outlive this object.
    // Virtual nodes written up to `newest_snapshot` belong to a snapshot: they keep block and entry.
    [[nodiscard]] bool Plan(const AppleTreeReader& reader, std::vector<AppleTreeChange> changes, std::string& error,
        std::uint64_t newest_snapshot = 0);

    [[nodiscard]] std::size_t NodesToWrite() const noexcept { return live_.size(); }
    [[nodiscard]] std::size_t NewNodes() const noexcept { return new_nodes_; } // of a tree of virtual nodes
    [[nodiscard]] std::vector<std::uint64_t> ReleasedBlocks() const;

    // The object map entries that change; an empty `blocks` leaves placeholders in them.
    [[nodiscard]] std::vector<Remap> Remaps(std::uint64_t first_new_oid, std::span<const std::uint64_t> blocks = {}) const;
    // Builds the planned nodes. The last block becomes the root's, as in SerializeAppleBtree.
    [[nodiscard]] bool Build(std::uint64_t xid, std::span<const std::uint64_t> blocks, std::uint64_t first_new_oid,
        AppleSerializedBtree& out, std::string& error) const;

private:
    struct Child
    {
        std::vector<std::byte> key;
        std::uint64_t oid = 0;  // of a node that stays as it is
        std::size_t draft = 0;  // otherwise: 1 + its place in drafts_
    };
    struct Draft
    {
        std::uint16_t level = 0;
        std::uint64_t oid = 0;  // 0: gets a new one
        std::uint64_t old_xid = 0;
        std::vector<catalog::BtreeRecord> records; // of a leaf
        std::vector<Child> children;               // of an inner node
        bool gone = false;
    };
    using Changes = std::span<AppleTreeChange>;

    [[nodiscard]] bool Update(const Child& self, std::uint16_t level, Changes changes, std::vector<Child>& out,
        std::string& error);
    [[nodiscard]] bool Apply(Draft& draft, Changes changes, bool& changed, bool& at_end, std::string& error);
    [[nodiscard]] bool Open(const Child& child, std::uint16_t level, std::size_t& draft, std::string& error);
    [[nodiscard]] bool Absorb(Draft& parent, std::string& error);
    [[nodiscard]] bool Split(Draft&& whole, bool at_end, std::vector<Child>& out, std::string& error);
    [[nodiscard]] std::size_t Size(const Draft& draft, bool root) const;
    [[nodiscard]] static std::vector<std::byte> FirstKey(const Draft& draft);

    const AppleTreeReader* reader_ = nullptr;
    std::vector<Draft> drafts_;
    std::vector<std::size_t> live_; // the root last
    std::vector<AppleTreeMapping> replaced_; // the old nodes that are not used any more
    std::uint64_t newest_snapshot_ = 0;
    std::vector<Remap> removed_;
    std::size_t new_nodes_ = 0;
    std::int64_t key_delta_ = 0;
    std::uint32_t longest_key_ = 0, longest_value_ = 0;
};

} // namespace apfsaccess::rw
