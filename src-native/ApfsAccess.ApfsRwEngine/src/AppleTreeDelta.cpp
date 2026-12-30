#include "AppleTreeDelta.h"
#include "AppleBtreeNode.h"

#include <algorithm>
#include <limits>

namespace apfsaccess::rw
{
namespace
{
using btree_node::CompareKeys;

constexpr std::size_t kHeaderBytes = 0x38, kInfoBytes = 40;
constexpr std::uint16_t kRootFlag = 1, kLeafFlag = 2, kFixedFlag = 4;

bool Fail(std::string& error, const char* reason)
{
    error = reason;
    return false;
}

std::uint64_t ChildId(const catalog::BtreeRecord& record)
{
    return catalog::ReadU64LE(record.value, 0).value_or(0);
}
}

AppleTreeReader::AppleTreeReader(const catalog::RandomAccessSource& source, const catalog::AppleObjectLocation& root,
    std::uint32_t block_size, std::uint64_t max_xid, AppleBtreeKeyOrder order, Resolve resolve)
    : source_(source), root_(root), max_xid_(max_xid), resolve_(std::move(resolve))
{
    shape_.block_size = block_size;
    shape_.key_order = order;
    shape_.storage_type = root.type & catalog::kObjectStorageTypeMask;
    shape_.subtype = root.subtype;
}

bool AppleTreeReader::Open(std::string& error)
{
    if (shape_.block_size < 4096 || shape_.block_size > 65536 || !root_.physical_block || !root_.object_id ||
        Physical() != (shape_.storage_type == catalog::kObjectPhysical) ||
        (!Physical() && shape_.storage_type != 0))
        return Fail(error, "AppleTreeRootInvalid");
    std::vector<std::byte> bytes;
    const auto at = root_.physical_block * shape_.block_size;
    if (at / shape_.block_size != root_.physical_block || !source_.Read(at, shape_.block_size, bytes) ||
        bytes.size() != shape_.block_size)
        return Fail(error, "AppleTreeNodeUnreadable");
    // The layout comes first: it is needed to take any node apart, the root included.
    const auto info = bytes.size() - kInfoBytes;
    const auto word = [&](std::size_t offset) { return catalog::ReadU32LE(bytes, info + offset).value_or(0); };
    shape_.tree_flags = word(0);
    shape_.fixed_key_size = word(8);
    shape_.fixed_value_size = word(12);
    shape_.minimum_longest_key = word(16);
    shape_.minimum_longest_value = word(20);
    key_count_ = catalog::ReadU64LE(bytes, info + 24).value_or(0);
    node_count_ = catalog::ReadU64LE(bytes, info + 32).value_or(0);
    constexpr auto known = kAppleBtreeUint64Keys | kAppleBtreeSequentialInsert | kAppleBtreeAllowGhosts |
        kAppleBtreePhysical | kAppleBtreeKvNonAligned;
    if (word(4) != shape_.block_size || !node_count_ || (shape_.tree_flags & ~std::uint32_t(known)) ||
        ((shape_.tree_flags & kAppleBtreePhysical) != 0) != Physical())
        return Fail(error, "AppleTreeInfoUnsupported");
    return Load(root_.object_id, true, std::nullopt, root_node_, root_where_, error);
}

bool AppleTreeReader::Load(std::uint64_t oid, bool root, std::optional<std::uint16_t> level,
    AppleTreeNode& out, AppleTreeMapping& where, std::string& error) const
{
    out = {};
    where = {oid, 0};
    if (root) where.physical_block = root_.physical_block;
    if (resolve_)
    {
        const auto mapping = resolve_(oid, error);
        if (!mapping) return error.empty() ? Fail(error, "AppleTreeNodeUnmapped") : false;
        if (root && mapping->physical_block != root_.physical_block) return Fail(error, "AppleTreeRootMappingChanged");
        where = *mapping;
    }
    const auto size = std::size_t(shape_.block_size);
    std::vector<std::byte> bytes;
    if (!where.physical_block || where.physical_block >= source_.SizeBytes() / size ||
        !source_.Read(where.physical_block * size, size, bytes) || bytes.size() != size)
        return Fail(error, "AppleTreeNodeUnreadable");
    const auto u16 = [&](std::size_t at) { return std::size_t(catalog::ReadU16LE(bytes, at).value_or(0xffff)); };
    const auto xid = catalog::ReadU64LE(bytes, 0x10).value_or(0);
    if (!catalog::VerifyObjectChecksum(bytes, size) || catalog::ReadU64LE(bytes, 8) != oid ||
        !xid || xid > max_xid_ || (where.xid && xid > where.xid) ||
        catalog::ReadU32LE(bytes, 0x18) != (shape_.storage_type |
            (root ? catalog::kObjectTypeBtree : catalog::kObjectTypeBtreeNode)) ||
        catalog::ReadU32LE(bytes, 0x1c) != shape_.subtype)
        return Fail(error, "AppleTreeNodeIdentityInvalid");

    out.level = static_cast<std::uint16_t>(u16(0x22));
    const bool leaf = out.level == 0;
    const bool fixed = shape_.fixed_key_size && (!leaf || shape_.fixed_value_size);
    const auto count = std::size_t(catalog::ReadU32LE(bytes, 0x24).value_or(~0u));
    const auto entry = std::size_t(fixed ? 4 : 8);
    const auto table = kHeaderBytes + u16(0x28), keys = table + u16(0x2a), free = keys + u16(0x2c);
    const auto values = free + u16(0x2e), end = size - (root ? kInfoBytes : 0);
    if ((level && out.level != *level) || u16(0x20) != std::size_t((root ? kRootFlag : 0) | (leaf ? kLeafFlag : 0) |
            (fixed ? kFixedFlag : 0)) ||
        (!count && (!root || !leaf)) || values > end || count > (keys - table) / entry)
        return Fail(error, "AppleTreeNodeLayoutInvalid");
    out.records.resize(count);
    for (std::size_t i = 0; i < count; ++i)
    {
        const auto toc = table + i * entry;
        const auto key = keys + u16(toc), key_size = fixed ? shape_.fixed_key_size : u16(toc + 2);
        const auto back = u16(toc + (fixed ? 2 : 4));
        const auto value_size = !fixed ? u16(toc + 6) : leaf ? shape_.fixed_value_size : 8;
        // An entry without a value (a "ghost") has 0xffff here and is refused with the rest.
        if (!key_size || key > free || key_size > free - key || back > end - values || value_size > back ||
            (!leaf && value_size != 8) || (shape_.fixed_key_size && key_size != shape_.fixed_key_size) ||
            (leaf && shape_.fixed_value_size && value_size != shape_.fixed_value_size))
            return Fail(error, "AppleTreeNodeEntryInvalid");
        auto& record = out.records[i];
        record.key.assign(bytes.begin() + key, bytes.begin() + key + key_size);
        record.value.assign(bytes.begin() + (end - back), bytes.begin() + (end - back + value_size));
        if (!leaf && !ChildId(record)) return Fail(error, "AppleTreeNodeEntryInvalid");
    }
    // Checks every key's form and that the keys are unique; the order must already be right.
    auto sorted = out.records;
    if (!leaf) for (auto& record : sorted)
        record.value.assign(shape_.key_order == AppleBtreeKeyOrder::ObjectMap ? 16 : shape_.fixed_value_size, std::byte{});
    if (leaf || shape_.key_order != AppleBtreeKeyOrder::PhysicalExtent)
        if (!SortAppleBtreeRecords(sorted, shape_.key_order, error)) return false;
    for (std::size_t i = 1; i < count; ++i)
        if (CompareKeys(out.records[i - 1].key, out.records[i].key, shape_.key_order) >= 0)
            return Fail(error, "AppleTreeNodeKeyOrderInvalid");
    return true;
}

bool AppleTreeReader::Read(const Selection& selection, std::vector<catalog::BtreeRecord>& out, std::string& error) const
{
    const auto visit = [&](const auto& self, const AppleTreeNode& node, const std::vector<std::byte>* end) -> bool {
        for (std::size_t i = 0; i < node.records.size(); ++i)
        {
            const auto& record = node.records[i];
            if (node.level == 0)
            {
                if (selection.contains(record)) out.push_back(record);
                continue;
            }
            const auto* next = i + 1 < node.records.size() ? &node.records[i + 1].key : end;
            if (!selection.meets(record.key, next)) continue;
            const auto [at, unread] = nodes_.try_emplace(ChildId(record));
            auto& child = at->second;
            AppleTreeMapping where;
            if (unread && !Load(ChildId(record), false, std::uint16_t(node.level - 1), child, where, error))
            {
                nodes_.erase(at);
                return false;
            }
            if (child.level + 1 != node.level) return Fail(error, "AppleTreeNodeLayoutInvalid");
            if (child.records.front().key != record.key) return Fail(error, "AppleTreeSeparatorInvalid");
            if (!self(self, child, next)) return false;
        }
        return true;
    };
    return visit(visit, root_node_, nullptr);
}

bool AppleTreeReader::ReadKey(const std::vector<std::byte>& key, std::optional<catalog::BtreeRecord>& out,
    std::string& error) const
{
    const auto order = shape_.key_order;
    std::vector<catalog::BtreeRecord> found;
    out.reset();
    if (!Read({[&](const auto& record) { return CompareKeys(record.key, key, order) == 0; },
            [&](const auto& first, const auto* next) {
                return CompareKeys(first, key, order) <= 0 && (!next || CompareKeys(*next, key, order) > 0);
            }}, found, error)) return false;
    if (!found.empty()) out = std::move(found.front());
    return true;
}

bool DiffAppleTreeRecords(std::vector<catalog::BtreeRecord> before, std::vector<catalog::BtreeRecord> after,
    AppleBtreeKeyOrder order, std::vector<AppleTreeChange>& out, std::string& error)
{
    out.clear();
    if (!SortAppleBtreeRecords(before, order, error) || !SortAppleBtreeRecords(after, order, error)) return false;
    auto old = before.begin();
    auto now = after.begin();
    while (old != before.end() || now != after.end())
    {
        const auto side = old == before.end() ? 1 : now == after.end() ? -1 : CompareKeys(old->key, now->key, order);
        if (side < 0) out.push_back({std::move(old->key), std::nullopt});
        else if (side > 0 || old->value != now->value || old->key != now->key)
            out.push_back({std::move(now->key), std::move(now->value)});
        if (side <= 0) ++old;
        if (side >= 0) ++now;
    }
    return true;
}

std::vector<std::byte> AppleTreeUpdate::FirstKey(const Draft& draft)
{
    return draft.level ? draft.children.front().key : draft.records.front().key;
}

std::size_t AppleTreeUpdate::Size(const Draft& draft, bool root) const
{
    const auto& shape = reader_->shape_;
    std::size_t bytes = 0;
    for (const auto& record : draft.records) bytes += btree_node::StoredBytes(record.key.size(), record.value.size(), shape);
    for (const auto& child : draft.children) bytes += btree_node::StoredBytes(child.key.size(), 8, shape);
    return bytes + btree_node::OverheadBytes(draft.records.size() + draft.children.size(), root, draft.level == 0, shape);
}

// Takes an existing node into the update: from here on it is rewritten or dropped.
bool AppleTreeUpdate::Open(const Child& child, std::uint16_t level, std::size_t& draft, std::string& error)
{
    AppleTreeNode node;
    AppleTreeMapping where;
    if (!reader_->Load(child.oid, false, level, node, where, error)) return false;
    if (node.records.front().key != child.key) return Fail(error, "AppleTreeSeparatorInvalid");
    Draft taken{level, child.oid, where.xid};
    if (level == 0) taken.records = std::move(node.records);
    else for (auto& record : node.records) taken.children.push_back({std::move(record.key), ChildId(record)});
    replaced_.push_back(where);
    drafts_.push_back(std::move(taken));
    draft = drafts_.size();
    return true;
}

// Applies the changes that fall into this node. `changed` tells whether its own bytes differ.
bool AppleTreeUpdate::Apply(Draft& draft, Changes changes, bool& changed, bool& at_end, std::string& error)
{
    const auto order = reader_->shape_.key_order;
    changed = at_end = false;
    if (draft.level == 0)
    {
        std::vector<catalog::BtreeRecord> merged;
        merged.reserve(draft.records.size() + changes.size());
        auto old = draft.records.begin();
        for (auto& change : changes)
        {
            while (old != draft.records.end() && CompareKeys(old->key, change.key, order) < 0) merged.push_back(std::move(*old++));
            const bool exists = old != draft.records.end() && CompareKeys(old->key, change.key, order) == 0;
            if (!change.value && !exists) return Fail(error, "AppleTreeRemovedKeyMissing");
            if (!change.value || !exists || old->value != *change.value || old->key != change.key) changed = true;
            at_end = old == draft.records.end();
            if (exists) ++old;
            key_delta_ += (change.value ? 1 : 0) - (exists ? 1 : 0);
            if (!change.value) continue;
            longest_key_ = (std::max)(longest_key_, static_cast<std::uint32_t>(change.key.size()));
            longest_value_ = (std::max)(longest_value_, static_cast<std::uint32_t>(change.value->size()));
            merged.push_back({change.key, *change.value});
        }
        merged.insert(merged.end(), std::make_move_iterator(old), std::make_move_iterator(draft.records.end()));
        draft.records = std::move(merged);
        return true;
    }
    std::vector<Child> children;
    auto next = changes.begin();
    for (std::size_t i = 0; i < draft.children.size(); ++i)
    {
        const auto& child = draft.children[i];
        const auto first = next;
        // Keys before the first separator belong to the first child.
        next = i + 1 == draft.children.size() ? changes.end() : std::partition_point(first, changes.end(),
            [&](const auto& change) { return CompareKeys(change.key, draft.children[i + 1].key, order) < 0; });
        if (first == next) { children.push_back(child); continue; }
        const auto before = children.size();
        if (!Update(child, std::uint16_t(draft.level - 1), {first, next}, children, error)) return false;
        // A virtual child keeps its number, so its parent changes only with the child's first key or count.
        const bool same = children.size() == before + 1 && children[before].key == child.key &&
            (!children[before].draft || (!reader_->Physical() && drafts_[children[before].draft - 1].oid == child.oid));
        if (!same) changed = true;
        at_end = i + 1 == draft.children.size() && children.size() > before + 1;
    }
    draft.children = std::move(children);
    const auto count = draft.children.size();
    if (!Absorb(draft, error)) return false;
    changed = changed || draft.children.size() != count;
    return true;
}

bool AppleTreeUpdate::Update(const Child& self, std::uint16_t level, Changes changes, std::vector<Child>& out, std::string& error)
{
    std::size_t taken = 0;
    if (!Open(self, level, taken, error)) return false;
    // Children add drafts of their own, which moves the list.
    auto draft = std::move(drafts_[taken - 1]);
    drafts_[taken - 1].gone = true;
    bool changed = false, at_end = false;
    const auto replaced_at = replaced_.size() - 1;
    if (!Apply(draft, changes, changed, at_end, error)) return false;
    if (!changed)
    {
        // Only nodes further down changed, or none: this one stays where it is.
        replaced_.erase(replaced_.begin() + static_cast<std::ptrdiff_t>(replaced_at));
        // Keep the links to rewritten children: their entry in this node is still right.
        out.push_back(self);
        return true;
    }
    if (draft.records.empty() && draft.children.empty())
    {
        if (!reader_->Physical()) removed_.push_back({draft.oid, draft.old_xid, 0});
        return true;
    }
    return Split(std::move(draft), at_end, out, error);
}

// Merges children that became small with a neighbour, when both fit into one node.
bool AppleTreeUpdate::Absorb(Draft& parent, std::string& error)
{
    const auto level = std::uint16_t(parent.level - 1);
    const auto limit = std::size_t(reader_->shape_.block_size);
    for (std::size_t i = 0; i < parent.children.size() && parent.children.size() > 1;)
    {
        const auto small = parent.children[i].draft;
        if (!small || Size(drafts_[small - 1], false) >= limit / 3) { ++i; continue; }
        const auto left = i ? i - 1 : i, right = left + 1;
        for (const auto side : {left, right})
        {
            auto& child = parent.children[side];
            if (!child.draft && !Open(child, level, child.draft, error)) return false;
        }
        auto& into = drafts_[parent.children[left].draft - 1];
        auto& from = drafts_[parent.children[right].draft - 1];
        const auto overhead = btree_node::OverheadBytes(0, false, level == 0, reader_->shape_);
        const auto entries = into.records.size() + into.children.size() + from.records.size() + from.children.size();
        const auto joint = Size(into, false) + Size(from, false) -
            btree_node::OverheadBytes(into.records.size() + into.children.size(), false, level == 0, reader_->shape_) -
            btree_node::OverheadBytes(from.records.size() + from.children.size(), false, level == 0, reader_->shape_) +
            (std::max)(overhead, btree_node::OverheadBytes(entries, false, level == 0, reader_->shape_));
        if (joint > limit) { i = right + 1; continue; }
        into.records.insert(into.records.end(), std::make_move_iterator(from.records.begin()), std::make_move_iterator(from.records.end()));
        into.children.insert(into.children.end(), std::make_move_iterator(from.children.begin()), std::make_move_iterator(from.children.end()));
        if (from.oid && !reader_->Physical()) removed_.push_back({from.oid, from.old_xid, 0});
        from = {};
        from.gone = true;
        parent.children.erase(parent.children.begin() + static_cast<std::ptrdiff_t>(right));
        i = left;
    }
    return true;
}

// Stores a node's content as one node, or as several when it no longer fits.
bool AppleTreeUpdate::Split(Draft&& whole, bool at_end, std::vector<Child>& out, std::string& error)
{
    const auto& shape = reader_->shape_;
    const auto limit = std::size_t(shape.block_size);
    const auto total = Size(whole, false);
    // Growth at the end (new files get rising numbers) leaves full nodes behind; elsewhere
    // the parts are of equal size, with room for more.
    const auto parts = (total + limit - 1) / limit;
    const auto target = total <= limit || at_end ? limit : (std::max)(total / (parts + (total * 10 > parts * limit * 9)), limit / 3);
    const auto entries = whole.records.size() + whole.children.size();
    std::size_t at = 0;
    bool first = true;
    while (at < entries)
    {
        Draft part{whole.level, first ? whole.oid : 0, first ? whole.old_xid : 0};
        std::size_t stored = 0, taken = 0;
        while (at < entries)
        {
            const auto bytes = whole.level ? btree_node::StoredBytes(whole.children[at].key.size(), 8, shape) :
                btree_node::StoredBytes(whole.records[at].key.size(), whole.records[at].value.size(), shape);
            const auto size = stored + bytes + btree_node::OverheadBytes(taken + 1, false, whole.level == 0, shape);
            if (size > limit || (taken && size > target)) break;
            if (whole.level) part.children.push_back(std::move(whole.children[at]));
            else part.records.push_back(std::move(whole.records[at]));
            stored += bytes; ++taken; ++at;
        }
        if (!taken) return Fail(error, "AppleTreeRecordTooLarge");
        auto key = FirstKey(part);
        drafts_.push_back(std::move(part));
        out.push_back({std::move(key), 0, drafts_.size()});
        first = false;
    }
    return true;
}

bool AppleTreeUpdate::Plan(const AppleTreeReader& reader, std::vector<AppleTreeChange> changes, std::string& error,
    std::uint64_t newest_snapshot)
{
    *this = {};
    reader_ = &reader;
    newest_snapshot_ = newest_snapshot;
    const auto order = reader.shape_.key_order;
    for (std::size_t i = 1; i < changes.size(); ++i)
        if (CompareKeys(changes[i - 1].key, changes[i].key, order) >= 0) return Fail(error, "AppleTreeChangesUnsorted");
    if (changes.empty()) return true;
    longest_key_ = reader.shape_.minimum_longest_key;
    longest_value_ = reader.shape_.minimum_longest_value;

    Draft root{reader.root_node_.level, reader.root_.object_id, reader.root_where_.xid};
    for (const auto& record : reader.root_node_.records)
        if (root.level) root.children.push_back({record.key, ChildId(record)}); else root.records.push_back(record);
    bool changed = false, at_end = false;
    if (!Apply(root, changes, changed, at_end, error)) return false;
    replaced_.push_back(reader.root_where_);
    // Too much for one root: its content moves down a level.
    while (Size(root, true) > reader.shape_.block_size)
    {
        if (root.level == std::numeric_limits<std::uint16_t>::max()) return Fail(error, "AppleTreeHeightOverflow");
        Draft top{std::uint16_t(root.level + 1), root.oid, root.old_xid};
        root.oid = root.old_xid = 0;
        if (!Split(std::move(root), at_end, top.children, error)) return false;
        root = std::move(top);
    }
    // A root with a single child takes over that child's content while it fits.
    while (root.level && root.children.size() == 1)
    {
        auto only = root.children.front();
        if (!only.draft)
        {
            const auto known = drafts_.size(), given = replaced_.size();
            if (!Open(only, std::uint16_t(root.level - 1), only.draft, error)) return false;
            if (Size(drafts_.back(), true) > reader.shape_.block_size)
            {
                drafts_.resize(known);
                replaced_.resize(given);
                break;
            }
        }
        auto& child = drafts_[only.draft - 1];
        if (Size(child, true) > reader.shape_.block_size) break;
        if (child.oid && !reader.Physical()) removed_.push_back({child.oid, child.old_xid, 0});
        root.level = child.level;
        root.records = std::move(child.records);
        root.children = std::move(child.children);
        child = {};
        child.gone = true;
    }
    if (root.children.empty()) root.level = 0;

    for (std::size_t i = 0; i < drafts_.size(); ++i)
    {
        if (drafts_[i].gone) continue;
        live_.push_back(i);
        if (!drafts_[i].oid) ++new_nodes_;
    }
    drafts_.push_back(std::move(root));
    live_.push_back(drafts_.size() - 1);
    return true;
}

std::vector<AppleTreeUpdate::Remap> AppleTreeUpdate::Remaps(std::uint64_t first_new_oid,
    std::span<const std::uint64_t> blocks) const
{
    std::vector<Remap> remaps;
    if (!reader_ || reader_->Physical()) return remaps;
    for (std::size_t i = 0; i < live_.size(); ++i)
    {
        const auto& draft = drafts_[live_[i]];
        remaps.push_back({draft.oid ? draft.oid : first_new_oid++, draft.old_xid > newest_snapshot_ ? draft.old_xid : 0,
            blocks.empty() ? 1 : blocks[i]});
    }
    for (const auto& node : removed_)
        if (node.old_xid > newest_snapshot_) remaps.push_back(node);
        else remaps.push_back({node.oid, 0, 0, true});
    return remaps;
}

std::vector<std::uint64_t> AppleTreeUpdate::ReleasedBlocks() const
{
    std::vector<std::uint64_t> blocks;
    for (const auto& node : replaced_)
        if (reader_->Physical() || node.xid > newest_snapshot_) blocks.push_back(node.physical_block);
    return blocks;
}

bool AppleTreeUpdate::Build(std::uint64_t xid, std::span<const std::uint64_t> blocks, std::uint64_t first_new_oid,
    AppleSerializedBtree& out, std::string& error) const
{
    out = {};
    if (!reader_ || live_.empty() || blocks.size() != live_.size() || !xid) return Fail(error, "AppleTreeUpdateInvalid");
    const bool physical = reader_->Physical();
    std::vector<std::uint64_t> oids(drafts_.size());
    for (std::size_t i = 0; i < live_.size(); ++i)
    {
        oids[live_[i]] = physical ? blocks[i] : drafts_[live_[i]].oid ? drafts_[live_[i]].oid : first_new_oid++;
        if (!blocks[i] || !oids[live_[i]]) return Fail(error, "AppleTreeUpdateIdentityInvalid");
    }

    auto shape = reader_->shape_;
    shape.xid = xid;
    const auto nodes = reader_->node_count_ + live_.size() - replaced_.size();
    const auto keys = static_cast<std::uint64_t>(static_cast<std::int64_t>(reader_->key_count_) + key_delta_);
    for (std::size_t i = 0; i < live_.size(); ++i)
    {
        const auto& draft = drafts_[live_[i]];
        btree_node::PendingTreeNode node{oids[live_[i]], blocks[i], draft.level, draft.records};
        for (const auto& child : draft.children)
        {
            catalog::BtreeRecord record{child.key, std::vector<std::byte>(8)};
            const auto oid = child.draft ? oids[child.draft - 1] : child.oid;
            for (int byte = 0; byte < 8; ++byte) record.value[byte] = static_cast<std::byte>(oid >> (8 * byte));
            node.records.push_back(std::move(record));
        }
        AppleSerializedObject object;
        if (!btree_node::BuildNode(node, i + 1 == live_.size(), shape, longest_key_, longest_value_, keys, nodes, object, error))
            return false;
        out.objects.push_back(std::move(object));
    }
    out.root_object_id = oids[live_.back()];
    out.root_physical_block = blocks.back();
    out.height = static_cast<std::uint16_t>(drafts_[live_.back()].level + 1);
    return true;
}

} // namespace apfsaccess::rw
