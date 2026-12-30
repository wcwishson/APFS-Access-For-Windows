#pragma once
#include "ApfsFormat.h"
#include <algorithm>
#include <cstring>
#include <functional>
#include <span>
#include <stdexcept>

// Reads a whole B-tree a level at a time and hands out its nodes in the order they lie on the
// drive, not in key order. Memory holds a window of nodes and one number for each node of the
// next level, whatever the size of the tree. Throws when anything is not as it should be.
namespace apfsaccess::rw::tree_walk
{
using Span = std::span<const std::byte>;
template <class T> T Le(const std::byte* p) { T v; std::memcpy(&v, p, sizeof v); return v; }
constexpr std::size_t WindowNodes = 2048, PieceNodes = 256, GapNodes = 16;

struct Node
{
    std::uint64_t block = 0, oid = 0; std::uint16_t level = 0; std::uint32_t count = 0;
    // The value is empty when the record has none.
    void Record(std::uint32_t i, Span& key, Span& value) const
    {
        const auto* entry = bytes.data() + toc + i * (fixed ? 4 : 8); const std::size_t k = Le<std::uint16_t>(entry), v = Le<std::uint16_t>(entry + (fixed ? 2 : 4));
        const std::size_t kn = fixed ? key_size : Le<std::uint16_t>(entry + 2), vn = fixed ? (level ? 8 : value_size) : Le<std::uint16_t>(entry + 6);
        if (keys + k + kn > end) throw std::runtime_error("TreeWalkRecordInvalid");
        key = bytes.subspan(keys + k, kn); value = {};
        if (v == 0xffff) return;
        if (v > end - keys || vn > v) throw std::runtime_error("TreeWalkRecordInvalid");
        value = bytes.subspan(end - v, vn);
    }
    Span bytes; std::size_t toc = 0, keys = 0, end = 0, key_size = 0, value_size = 0; bool fixed = false;
};
struct Tree
{
    std::uint64_t root = 0; // The root's block.
    std::uint32_t subtype = 0, key_size = 0, value_size = 0; // Sizes: of a tree with records of one size.
    std::uint64_t max_xid = 0;
    std::function<std::uint64_t(std::uint64_t oid)> resolve; // Finds a child's block; empty: children are named by block.
};
// Checks one node; `level` is what its parent says, or -1 for the root.
inline Node Open(Span bytes, std::uint32_t bs, const Tree& tree, std::uint64_t block, std::uint64_t oid, int level)
{
    const auto need = [](bool ok) { if (!ok) throw std::runtime_error("TreeWalkNodeInvalid"); };
    Node node; node.block = block; node.bytes = bytes; const auto* p = bytes.data(); const bool root = level < 0; const auto flags = Le<std::uint16_t>(p + 0x20);
    node.oid = Le<std::uint64_t>(p + 8); node.level = Le<std::uint16_t>(p + 0x22); node.count = Le<std::uint32_t>(p + 0x24);
    node.fixed = (flags & 4) != 0; node.key_size = tree.key_size; node.value_size = tree.value_size;
    const std::size_t toc = Le<std::uint16_t>(p + 0x28), toc_bytes = Le<std::uint16_t>(p + 0x2a);
    need(catalog::VerifyObjectChecksum(node.bytes, bs) && (Le<std::uint32_t>(p + 24) & 0xffff) == (root ? 2u : 3u) && Le<std::uint32_t>(p + 28) == tree.subtype &&
        Le<std::uint64_t>(p + 16) <= tree.max_xid && !!(flags & 1) == root && !!(flags & 2) == (node.level == 0) && (root || node.level == level) && node.level < 16 &&
        (root && !oid ? true : node.oid == (tree.resolve ? oid : block)) && node.fixed == (tree.key_size != 0));
    node.toc = 0x38 + toc; node.keys = node.toc + toc_bytes; node.end = bs - (root ? 40 : 0);
    need(node.keys <= node.end && node.count * std::size_t(node.fixed ? 4 : 8) <= toc_bytes); return node;
}
template <class Visit> void Walk(const catalog::RandomAccessSource& source, std::uint32_t bs, const Tree& tree, Visit&& visit)
{
    const auto need = [](bool ok) { if (!ok) throw std::runtime_error("TreeWalkNodeInvalid"); };
    struct Place { std::uint64_t block, oid; }; std::vector<Place> level{{tree.root, 0}}, below; int expected = -1; const auto blocks = source.SizeBytes() / bs;
    for (; !level.empty(); level = std::move(below)) {
        below.clear(); std::sort(level.begin(), level.end(), [](const auto& a, const auto& b) { return a.block < b.block; });
        std::vector<std::byte> data; int seen = expected;
        for (std::size_t from = 0; from < level.size();) {
            auto to = from + 1; const auto first = level[from].block; need(level.back().block < blocks);
            while (to < level.size() && level[to].block - level[to - 1].block <= GapNodes && level[to].block - first < PieceNodes) ++to;
            const auto count = level[to - 1].block - first + 1;
            if (!source.Read(first * bs, static_cast<std::size_t>(count * bs), data) || data.size() != count * bs) throw std::runtime_error("TreeWalkReadFailed");
            for (; from < to; ++from) {
                const auto& place = level[from]; const auto node = Open(Span(data).subspan((place.block - first) * bs, bs), bs, tree, place.block, place.oid, expected); seen = node.level;
                visit(static_cast<const Node&>(node));
                if (node.level) for (std::uint32_t i = 0; i < node.count; ++i) {
                    Span key, value; node.Record(i, key, value); need(value.size() >= 8); const auto child = Le<std::uint64_t>(value.data());
                    below.push_back(tree.resolve ? Place{tree.resolve(child), child} : Place{child, child});
                }
            }
        }
        expected = seen - 1;
    }
}
}
