#pragma once
// Layout of one B-tree node, shared by the whole-tree writer and the node-level update.
#include "ApfsTransactionWriter.h"

namespace apfsaccess::rw::btree_node
{
struct PendingTreeNode
{
    std::uint64_t object_id = 0;
    std::uint64_t physical_block = 0;
    std::uint16_t level = 0;
    std::vector<catalog::BtreeRecord> records;
};

[[nodiscard]] int CompareKeys(const std::vector<std::byte>& left, const std::vector<std::byte>& right,
    AppleBtreeKeyOrder order);
// Bytes the record takes in the node's key and value areas.
[[nodiscard]] std::size_t StoredBytes(std::size_t key_bytes, std::size_t value_bytes, const AppleBtreeOptions& options);
// Header, table of contents and (in a root) the tree info of a node with this many records.
[[nodiscard]] std::size_t OverheadBytes(std::size_t records, bool root, bool leaf, const AppleBtreeOptions& options);
[[nodiscard]] bool BuildNode(const PendingTreeNode& node, bool root, const AppleBtreeOptions& options,
    std::uint32_t longest_key, std::uint32_t longest_value, std::uint64_t leaf_key_count,
    std::uint64_t node_count, AppleSerializedObject& out_object, std::string& out_error);
}
