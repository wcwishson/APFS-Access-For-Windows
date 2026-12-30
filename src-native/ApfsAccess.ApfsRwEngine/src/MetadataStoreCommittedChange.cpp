// After a save the committed state in memory follows the drive. Reading the whole volume again would
// make every save slower the more files it holds, so only the changed objects are read back.
#include "MetadataStore.h"

#include "AppleVolumeTransaction.h"
#include "NativeApfsReader.h"

#include <algorithm>
#include <set>
#include <tuple>

namespace apfsaccess::rw
{
namespace
{
}

void MetadataStore::RemoveCommittedDirectoryLink(std::uint64_t parent, const std::wstring& name)
{
    const auto found = committed_directory_link_index_.find(BuildWorkingDirectoryLinkIndexKey(parent, name));
    if (found == committed_directory_link_index_.end()) return;
    const auto at = found->second;
    const auto last = committed_directory_links_.size() - 1;
    const auto child = committed_directory_links_[at].child_object_id;
    auto& siblings = committed_directory_link_indices_by_parent_[parent];
    siblings.erase(at);
    if (siblings.empty()) committed_directory_link_indices_by_parent_.erase(parent);
    committed_directory_link_index_.erase(found);
    if (at != last)
    {
        auto& moved = committed_directory_links_[at];
        moved = std::move(committed_directory_links_[last]);
        auto& indices = committed_directory_link_indices_by_parent_[moved.parent_object_id];
        indices.erase(last);
        indices.insert(at);
        committed_directory_link_index_[BuildWorkingDirectoryLinkIndexKey(moved.parent_object_id, moved.entry_name)] = at;
    }
    committed_directory_links_.pop_back();
    RemoveCommittedDirectoryChild(parent, child);
}

void MetadataStore::AddCommittedDirectoryLink(DirectoryLink link)
{
    const auto at = committed_directory_links_.size();
    AddCommittedDirectoryChild(link.parent_object_id, link.child_object_id);
    committed_directory_link_indices_by_parent_[link.parent_object_id].insert(at);
    committed_directory_link_index_[BuildWorkingDirectoryLinkIndexKey(link.parent_object_id, link.entry_name)] = at;
    committed_directory_links_.push_back(std::move(link));
}

// Large attributes are kept like files, under numbers of their own.
template <class Attributes, class Visit>
void ForEachLargeAttribute(const Attributes& by_object, std::uint64_t id, const Visit& visit)
{
    const auto attributes = by_object.find(id);
    if (attributes == by_object.end()) return;
    for (const auto& [name, attribute] : attributes->second)
        if (attribute.flags & kAppleXattrDataStream) visit(name, catalog::ReadU64LE(attribute.data, 0).value_or(0));
}

bool MetadataStore::AdoptCommittedChange(const catalog::RandomAccessSource& source,
    const std::unordered_set<std::uint64_t>& touched, const std::unordered_set<std::uint64_t>& changed)
{
    const auto root = root_directory_object_id_;
    if (immutable_snapshot_view_ || !ReadContainerHeader(source) || !authoritative_apple_checkpoint_view_) return false;
    root_directory_object_id_ = root;
    const auto& checkpoint = *authoritative_apple_checkpoint_view_;
    const auto volume = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == context_.volume_object_id; });
    if (volume == checkpoint.volumes.end()) return false;
    const auto& nxsb = checkpoint.container.superblock;
    const auto policy = ApfsNamePolicy::FromIncompatibleFeatures(volume->superblock.incompatible_features);

    // A changed folder need not be touched: a new file in it changes it as well.
    const auto old_links = LinksOf(changed, committed_inodes_, committed_directory_links_, committed_directory_link_index_);
    auto new_links = LinksOf(changed, working_inodes_, working_directory_links_, working_directory_link_index_);
    // The changed objects, and the folders above them: a path starts at the root.
    std::set<std::uint64_t> objects{RootDirectoryObjectId()};
    std::vector<std::uint64_t> pending(changed.begin(), changed.end());
    std::vector<catalog::BtreeRecord> entries, records, references;
    std::size_t expected_links = 0;
    std::string error;
    while (!pending.empty())
    {
        const auto id = pending.back();
        pending.pop_back();
        const auto inode = working_inodes_.find(id);
        if (inode == working_inodes_.end()) { if (changed.contains(id)) continue; return false; }
        if (id != RootDirectoryObjectId() && !objects.insert(id).second) continue;
        if (inode->second.private_id) objects.insert(inode->second.private_id);
        if (!changed.contains(id))
            new_links.merge(LinksOf({id}, working_inodes_, working_directory_links_, working_directory_link_index_));
        const auto links = new_links.find(id);
        if (links == new_links.end()) continue;
        for (const auto& link : links->second)
        {
            AppleDirectoryRecord entry;
            entry.parent_id = link.parent_object_id;
            entry.file_id = id;
            entry.name_utf8 = link.entry_name_utf8;
            entries.emplace_back();
            if (entry.name_utf8.empty() || !EncodeAppleDirectoryRecord(entry, policy, entries.back(), error)) return false;
            ++expected_links;
            if (!objects.contains(link.parent_object_id)) pending.push_back(link.parent_object_id);
        }
    }
    NativeApfsVolumeProjection now;
    if (!ReadPlainVolumeObjects(source, checkpoint, context_.volume_object_id, objects, entries, records, references, error) ||
        !NativeApfsReader::ProjectFileSystemTree(records, nxsb.block_size, nxsb.block_count, volume->superblock.xid, policy, now, false) ||
        !NativeApfsReader::LocateLargeAttributes(records, nxsb.block_size, nxsb.block_count, now) ||
        now.directory_links.size() != expected_links) return false;

    std::unordered_map<std::uint64_t, const InodeRecord*> inodes;
    for (const auto& inode : now.inodes) inodes.emplace(inode.object_id, &inode);
    for (const auto id : changed)
    {
        const auto inode = inodes.find(id);
        const auto wanted = working_inodes_.find(id);
        if ((inode != inodes.end()) != (wanted != working_inodes_.end()) ||
            (inode != inodes.end() && inode->second->full_path != wanted->second.full_path)) return false;
        // One that other files share needs their records, and one that holds a compressed file's header decides its size.
        bool complete = true;
        ForEachLargeAttribute(now.extended_attributes_by_inode, id, [&](const auto& name, auto stream) {
            complete &= now.attribute_stream_extents.contains(stream) && name != "com.apple.decmpfs"; });
        if (!complete) return false;
    }

    // From here on nothing can be refused.
    const auto path_key = [&](const DirectoryLink& link) {
        auto path = committed_inodes_.at(link.parent_object_id).full_path;
        if (!IsRootPath(path)) path.push_back(L'\\');
        return CanonicalPathKeyFromNormalizedPath(path + link.entry_name);
    };
    const auto xid = volume->superblock.xid;
    ForgetPendingChanges();
    superblock_object_block_map_ = checkpoint_ephemeral_object_block_map_;
    // Everything below a folder with a new path has a new path too; staging has worked those out.
    std::vector<std::size_t> moved_links;
    for (const auto id : touched)
    {
        const auto before = committed_inodes_.find(id);
        const auto after = working_inodes_.find(id);
        if (before == committed_inodes_.end() || !before->second.is_directory ||
            (after != working_inodes_.end() && after->second.full_path == before->second.full_path)) continue;
        if (const auto inside = committed_directory_link_indices_by_parent_.find(id); inside != committed_directory_link_indices_by_parent_.end())
            moved_links.insert(moved_links.end(), inside->second.begin(), inside->second.end());
    }
    const auto forget_path = [&](const DirectoryLink& link) {
        if (const auto path = committed_path_index_.find(path_key(link));
            path != committed_path_index_.end() && path->second == link.child_object_id) committed_path_index_.erase(path);
    };
    std::vector<DirectoryLink> moved;
    for (const auto at : moved_links)
    {
        forget_path(committed_directory_links_[at]);
        if (!changed.contains(committed_directory_links_[at].child_object_id)) moved.push_back(committed_directory_links_[at]);
    }
    for (const auto id : changed)
        if (const auto links = old_links.find(id); links != old_links.end())
            for (const auto& link : links->second) forget_path(link);
    for (const auto id : changed)
        if (const auto links = old_links.find(id); links != old_links.end())
            for (const auto& link : links->second) RemoveCommittedDirectoryLink(link.parent_object_id, link.entry_name);
    for (const auto id : changed)
    {
        ForEachLargeAttribute(committed_extended_attributes_, id, [&](const auto&, auto stream) {
            committed_attribute_stream_extents_.erase(stream); });
        committed_inodes_.erase(id);
        committed_extended_attributes_.erase(id);
        committed_object_map_.erase(id);
        committed_read_extents_.erase(id);
        InvalidateCommittedReadExtentSnapshotCacheForObject(id);
        working_inodes_.erase(id);
    }
    for (auto& inode : now.inodes)
    {
        const auto id = inode.object_id;
        if (!changed.contains(id)) continue;
        if (!inode.is_directory && inode.data_physical_address != 0 &&
            (inode.logical_size != 0 || inode.allocation_size.value_or(0) != 0))
            committed_object_map_[id] = {id, inode.data_physical_address, inode.logical_size, nxsb.xid};
        if (auto attributes = now.extended_attributes_by_inode.find(id); attributes != now.extended_attributes_by_inode.end())
        {
            ForEachLargeAttribute(now.extended_attributes_by_inode, id, [&](const auto&, auto stream) {
                committed_attribute_stream_extents_[stream] = now.attribute_stream_extents.at(stream); });
            committed_extended_attributes_[id] = std::move(attributes->second);
        }
        if (auto extents = now.read_extents_by_inode.find(id); extents != now.read_extents_by_inode.end())
            (void)SetCommittedReadExtents(id, std::move(extents->second));
        working_inodes_.Edit(id) = inode;
        committed_inodes_.emplace(id, std::move(inode));
    }
    for (const auto id : touched)
        if (const auto inode = committed_inodes_.find(id); inode != committed_inodes_.end() && !changed.contains(id))
            inode->second.full_path = working_inodes_.at(id).full_path;
    for (const auto& link : moved) committed_path_index_[path_key(link)] = link.child_object_id;
    for (const auto& link : now.directory_links)
        if (changed.contains(link.child_object_id))
        {
            committed_path_index_[path_key(link)] = link.child_object_id;
            if (const auto at = working_directory_link_index_.find(BuildWorkingDirectoryLinkIndexKey(link.parent_object_id, link.entry_name));
                at != working_directory_link_index_.end()) working_directory_links_[at->second] = link;
            AddCommittedDirectoryLink(link);
        }
    // A generation is the volume's last save, for changed and unchanged files alike.
    for (auto& [_, inode] : committed_inodes_) inode.xid = xid;
    working_inodes_.SetGeneration(xid);
    working_inodes_.Settle();
    for (auto* all : {&committed_directory_links_, &working_directory_links_}) for (auto& link : *all) link.xid = xid;
    for (auto& [_, mapping] : committed_object_map_) mapping.xid = nxsb.xid;
    InvalidateCommittedInodeOrderCache();
    InvalidateCommittedObjectMapOrderCache();
    highest_committed_apple_file_system_object_id_ =
        (std::max)(highest_committed_apple_file_system_object_id_, now.highest_file_system_object_id);
    last_committed_xid_ = nxsb.xid;
    if (volume->root_tree.physical_block) checkpoint_anchor_block_ = volume->root_tree.physical_block;
    object_map_loaded_ = true;
    if (!LoadSpacemanState(&changed)) return false;
    for (const auto id : changed)
    {
        const auto extents = committed_read_extents_.find(id);
        if (extents == committed_read_extents_.end()) working_read_extents_.erase(id);
        else working_read_extents_[id] = extents->second;
    }
    working_spaceman_free_extents_ = committed_spaceman_free_extents_;
    RefreshObjectIdAllocator(&changed);
    return container_loaded_ && spaceman_loaded_;
}

MetadataStore::ObjectLinks MetadataStore::LinksOf(const std::unordered_set<std::uint64_t>& objects,
    const WorkingInodes::Map& inodes, const std::vector<DirectoryLink>& links, const DirectoryLinkIndex& index) const
{
    ObjectLinks found;
    std::unordered_set<std::uint64_t> several;
    for (const auto id : objects)
    {
        const auto inode = inodes.find(id);
        if (inode == inodes.end() || IsRootPath(inode->second.full_path)) continue;
        const auto at = inode->second.is_directory || inode->second.link_count <= 1
            ? index.find(BuildWorkingDirectoryLinkIndexKey(inode->second.parent_object_id, inode->second.name)) : index.end();
        if (at != index.end() && links[at->second].child_object_id == id) found[id].push_back(links[at->second]);
        else several.insert(id);
    }
    if (several.empty()) return found;
    for (const auto& link : links) if (several.contains(link.child_object_id)) found[link.child_object_id].push_back(link);
    for (const auto id : several)
        if (const auto list = found.find(id); list != found.end())
            std::sort(list->second.begin(), list->second.end(), [](const auto& a, const auto& b) {
                return std::tie(a.parent_object_id, a.entry_name_utf8, a.entry_name) < std::tie(b.parent_object_id, b.entry_name_utf8, b.entry_name); });
    return found;
}

bool MetadataStore::ValidateTouchedInodes(const std::unordered_set<std::uint64_t>& touched,
    const ObjectLinks& old_links, const ObjectLinks& new_links) const
{
    const auto count = [](const ObjectLinks& links) {
        std::size_t total = 0;
        for (const auto& [_, list] : links) total += list.size();
        return total;
    };
    // Every directory entry belongs to a checked or an unchanged object, and has a path of its own.
    if (committed_directory_links_.size() + count(new_links) != working_directory_links_.size() + count(old_links) ||
        working_path_index_.size() != working_directory_links_.size() + 1) return false;
    const auto leads_to = [&](const std::wstring& path, std::uint64_t id) {
        const auto found = working_path_index_.find(CanonicalPathKeyFromNormalizedPath(path));
        return found != working_path_index_.end() && found->second == id;
    };
    for (const auto id : touched)
    {
        const auto found = working_inodes_.find(id);
        const auto children = working_child_object_ids_by_parent_.find(id);
        const bool has_children = children != working_child_object_ids_by_parent_.end() && !children->second.empty();
        if (found == working_inodes_.end())
        {
            if (has_children || id == RootDirectoryObjectId()) return false;
            continue;
        }
        const auto& inode = found->second;
        if (!id || inode.full_path.empty() || NormalizePath(inode.full_path) != inode.full_path || !leads_to(inode.full_path, id) ||
            !CheckInodeShape(id, inode, true) || (has_children && !inode.is_directory)) return false;
        if (IsRootPath(inode.full_path))
        {
            if (!inode.is_directory || inode.parent_object_id != id || !inode.name.empty()) return false;
            continue;
        }
        const auto links = new_links.find(id);
        if (inode.name.empty() || LeafName(inode.full_path) != inode.name || inode.parent_object_id == id ||
            links == new_links.end() || links->second.size() != (inode.is_directory ? 1 : inode.link_count)) return false;
        std::size_t primary = 0;
        for (const auto& link : links->second)
        {
            const auto parent = working_inodes_.find(link.parent_object_id);
            if (link.entry_name.empty() || parent == working_inodes_.end() || !parent->second.is_directory) return false;
            const auto path = (IsRootPath(parent->second.full_path) ? parent->second.full_path : parent->second.full_path + L'\\') + link.entry_name;
            if (!leads_to(path, id)) return false;
            primary += link.parent_object_id == inode.parent_object_id &&
                CanonicalPathKeyFromNormalizedPath(path) == CanonicalPathKeyFromNormalizedPath(inode.full_path);
        }
        if (primary != 1) return false;
        // A folder that moved takes everything in it along.
        const auto before = committed_inodes_.find(id);
        if (has_children && before != committed_inodes_.end() && before->second.full_path != inode.full_path &&
            !std::all_of(children->second.begin(), children->second.end(), [&](const auto child) { return touched.contains(child); })) return false;
    }
    return true;
}

std::uint64_t MetadataStore::UntrackedChange() const
{
    const auto* touched = working_inodes_.Touched();
    if (!touched) return 0;
    for (const auto& [id, inode] : working_inodes_)
        if (const auto before = committed_inodes_.find(id); !touched->contains(id) &&
            (before == committed_inodes_.end() || before->second != inode)) return id;
    for (const auto& [id, _] : committed_inodes_) if (!touched->contains(id) && !working_inodes_.contains(id)) return id;
    for (const auto& link : working_directory_links_)
    {
        if (touched->contains(link.child_object_id)) continue;
        const auto at = committed_directory_link_index_.find(BuildWorkingDirectoryLinkIndexKey(link.parent_object_id, link.entry_name));
        if (at == committed_directory_link_index_.end() || committed_directory_links_[at->second] != link) return link.child_object_id;
    }
    return 0;
}

std::string MetadataStore::DifferenceFromReload() const
{
    MetadataStore whole(context_, device_);
    if (!whole.LoadCanonicalState()) return "reload failed";
    const auto extents_differ = [](const auto& left, const auto& right) {
        // An empty entry and none mean the same.
        const auto covers = [](const auto& a, const auto& b) {
            return std::all_of(a.begin(), a.end(), [&](const auto& entry) {
                const auto found = b.find(entry.first);
                return found == b.end() ? entry.second.empty() : found->second == entry.second;
            });
        };
        return !covers(left, right) || !covers(right, left);
    };
    const auto links = [](std::vector<DirectoryLink> list) {
        std::sort(list.begin(), list.end(), [](const auto& a, const auto& b) {
            return std::tie(a.parent_object_id, a.entry_name, a.child_object_id) < std::tie(b.parent_object_id, b.entry_name, b.child_object_id); });
        return list;
    };
    const auto wanted_links = links(whole.committed_directory_links_);
    for (const auto& [store, inodes, paths] : {std::tuple{"committed", &committed_inodes_, &committed_path_index_},
             std::tuple{"working", &static_cast<const WorkingInodes::Map&>(working_inodes_), &working_path_index_}})
    {
        for (const auto& [id, inode] : whole.committed_inodes_)
            if (const auto found = inodes->find(id); found == inodes->end() || found->second != inode)
                return std::string(store) + (found == inodes->end() ? " inode missing " : " inode differs ") + std::to_string(id);
        if (inodes->size() != whole.committed_inodes_.size()) return std::string(store) + " inode left over";
        if (*paths != whole.committed_path_index_) return std::string(store) + " paths";
    }
    if (links(committed_directory_links_) != wanted_links) return "committed links";
    if (links(working_directory_links_) != wanted_links) return "working links";
    if (committed_directory_link_index_.size() != committed_directory_links_.size() ||
        working_directory_link_index_.size() != working_directory_links_.size()) return "link index";
    if (committed_link_count_by_parent_child_ != whole.committed_link_count_by_parent_child_ ||
        working_link_count_by_parent_child_ != whole.working_link_count_by_parent_child_ ||
        working_child_count_by_parent_ != whole.working_child_count_by_parent_) return "children";
    if (committed_extended_attributes_ != whole.committed_extended_attributes_) return "attributes";
    if (committed_attribute_stream_extents_.size() != whole.committed_attribute_stream_extents_.size()) return "large attributes";
    for (const auto& [id, extents] : whole.committed_attribute_stream_extents_)
        if (const auto found = committed_attribute_stream_extents_.find(id);
            found == committed_attribute_stream_extents_.end() || *found->second != *extents) return "large attributes";
    if (committed_object_map_ != whole.committed_object_map_) return "object map";
    if (extents_differ(committed_read_extents_, whole.committed_read_extents_)) return "committed extents";
    if (extents_differ(working_read_extents_, whole.working_read_extents_)) return "working extents";
    const auto extents = [](std::vector<SpacemanAllocation> list) {
        std::vector<std::pair<std::uint64_t, std::uint64_t>> all;
        for (const auto& extent : list) all.emplace_back(extent.physical_address, extent.bytes);
        std::sort(all.begin(), all.end());
        return all;
    };
    if (spaceman_free_bytes_ != whole.spaceman_free_bytes_ || extents(committed_spaceman_free_extents_) != extents(whole.committed_spaceman_free_extents_) ||
        extents(working_spaceman_free_extents_) != extents(whole.working_spaceman_free_extents_)) return "free space";
    if (PendingMutationCount() || pending_payload_dirty_bytes_ || !pending_written_ranges_.empty()) return "changes left over";
    if (last_committed_xid_ != whole.last_committed_xid_ || checkpoint_anchor_block_ != whole.checkpoint_anchor_block_ ||
        root_directory_object_id_ != whole.root_directory_object_id_) return "checkpoint";
    return {};
}
} // namespace apfsaccess::rw
