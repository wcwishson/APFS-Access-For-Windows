#include "MetadataStore.h"

#include <algorithm>
#include <stdexcept>

namespace apfsaccess::rw
{
namespace
{
template <typename Map, typename Key>
const std::vector<std::size_t>& Find(const Map& map, const Key& key)
{
    static const std::vector<std::size_t> none;
    const auto found = map.find(key);
    return found == map.end() ? none : found->second;
}

template <typename Map, typename Key>
void RemoveLast(Map& map, const Key& key)
{
    const auto found = map.find(key);
    found->second.pop_back();
    if (found->second.empty()) map.erase(found);
}
} // namespace

const std::vector<std::size_t>& MetadataStore::PendingMutationList::WithPath(const std::wstring& key) const
{
    return Find(by_path_, key);
}

const std::vector<std::size_t>& MetadataStore::PendingMutationList::WithObject(std::uint64_t object_id) const
{
    return Find(by_object_, object_id);
}

bool MetadataStore::PendingMutationList::AllOrdinary() const noexcept
{
    for (std::size_t operation = 0; operation < counts_.size(); ++operation)
        if (counts_[operation] != 0 && !IsOrdinaryCapacityOperation(static_cast<MutationOperation>(operation))) return false;
    return true;
}

void MetadataStore::PendingMutationList::Link(std::size_t index)
{
    const auto& request = requests_[index];
    const auto& keys = keys_[index];
    by_path_[keys.path].push_back(index);
    if (!keys.secondary.empty() && keys.secondary != keys.path) by_path_[keys.secondary].push_back(index);
    if (request.object_id != 0) by_object_[request.object_id].push_back(index);
    ++counts_.at(static_cast<std::size_t>(request.operation));
}

// Entries leave the index from the last one backwards, so each is the last of every list it is in.
void MetadataStore::PendingMutationList::UnlinkFrom(std::size_t first)
{
    for (auto index = requests_.size(); index-- > first;)
    {
        const auto& request = requests_[index];
        const auto& keys = keys_[index];
        RemoveLast(by_path_, keys.path);
        if (!keys.secondary.empty() && keys.secondary != keys.path) RemoveLast(by_path_, keys.secondary);
        if (request.object_id != 0) RemoveLast(by_object_, request.object_id);
        --counts_.at(static_cast<std::size_t>(request.operation));
    }
}

void MetadataStore::PendingMutationList::Add(MutationRequest request, Keys keys)
{
    if (static_cast<std::size_t>(request.operation) >= counts_.size())
        throw std::out_of_range("PendingMutationOperation");
    requests_.push_back(std::move(request));
    keys_.push_back(std::move(keys));
    Link(requests_.size() - 1);
}

void MetadataStore::PendingMutationList::Replace(std::size_t index, MutationRequest request, Keys keys)
{
    UnlinkFrom(index);
    requests_[index] = std::move(request);
    keys_[index] = std::move(keys);
    for (; index < requests_.size(); ++index) Link(index);
}

void MetadataStore::PendingMutationList::Remove(std::size_t index)
{
    UnlinkFrom(index);
    requests_.erase(requests_.begin() + static_cast<std::ptrdiff_t>(index));
    keys_.erase(keys_.begin() + static_cast<std::ptrdiff_t>(index));
    for (; index < requests_.size(); ++index) Link(index);
}

void MetadataStore::PendingMutationList::BindLast(std::uint64_t object_id, std::uint64_t generation)
{
    UnlinkFrom(requests_.size() - 1);
    requests_.back().object_id = object_id;
    requests_.back().generation = generation;
    Link(requests_.size() - 1);
}

void MetadataStore::PendingMutationList::Truncate(std::size_t count)
{
    if (count >= requests_.size()) return;
    UnlinkFrom(count);
    requests_.resize(count);
    keys_.resize(count);
}

void MetadataStore::PendingMutationList::NoteContent(const InodeRecord& inode)
{
    const auto bytes = (std::max)(inode.logical_size, inode.allocation_size.value_or(0));
    auto& noted = content_by_object_[inode.object_id];
    if (bytes <= noted) return;
    const auto added = bytes - noted;
    content_bytes_ = added > UINT64_MAX - content_bytes_ ? UINT64_MAX : content_bytes_ + added;
    noted = bytes;
}

MetadataStore::PendingMutationList::Keys MetadataStore::PendingMutationKeys(const MutationRequest& request) const
{
    const auto key = [&](const std::wstring& path) {
        return CanonicalPathKeyFromNormalizedPath(NormalizePath(path));
    };
    return {key(request.path), request.secondary_path.empty() ? std::wstring{} : key(request.secondary_path)};
}

void MetadataStore::AddPendingMutation(const MutationRequest& request)
{
    pending_mutations_.Add(request, PendingMutationKeys(request));
}

void MetadataStore::ReplacePendingMutation(std::size_t index, const MutationRequest& request)
{
    pending_mutations_.Replace(index, request, PendingMutationKeys(request));
}
} // namespace apfsaccess::rw
