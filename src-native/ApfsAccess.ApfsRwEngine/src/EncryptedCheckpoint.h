#pragma once
#include "ApfsEncryptedReadSession.h"
#include "AppleCheckpointPublisher.h"
#include "AppleSpacemanAllocator.h"
#include "ApfsTransactionWriter.h"
#include <algorithm>
#include <map>
#include <stdexcept>

namespace apfsaccess::catalog
{
// The image as it will be once a planned checkpoint is written, to read it back beforehand.
class PlannedImage final : public ImmutableEncryptedReadSource
{
public:
    PlannedImage(const RandomAccessSource& base, const rw::AppleCheckpointPublicationPlan& plan)
        : base_(base), xid_(plan.transaction_xid)
    {
        for (const auto& write : plan.before_superblock_writes) Add(write);
        Add(plan.superblock_write);
    }
    std::uint64_t SizeBytes() const override { return base_.SizeBytes(); }
    std::shared_ptr<ApfsReadBudget> ReadBudget() const override { return base_.ReadBudget(); }
    std::string SourceIdentity() const override { return "planned:" + std::to_string(xid_); }
    std::uint64_t Revision() const override { return xid_; }
    bool Read(std::uint64_t at, std::size_t size, std::vector<std::byte>& out) const override
    {
        if (!base_.Read(at, size, out) || out.size() != size) { out.clear(); return false; }
        for (auto block = blocks_.lower_bound(at / Bytes); block != blocks_.end() && block->first * Bytes < at + size; ++block) {
            const auto start = block->first * Bytes, first = (std::max)(at, start), last = (std::min)(at + size, start + Bytes);
            std::copy_n(block->second->begin() + static_cast<std::ptrdiff_t>(first - start), last - first,
                out.begin() + static_cast<std::ptrdiff_t>(first - at));
        }
        return true;
    }
private:
    static constexpr std::uint64_t Bytes = 4096;
    void Add(const rw::AppleCheckpointPlannedWrite& write)
    {
        if (write.bytes.size() != Bytes || !blocks_.emplace(write.physical_block, &write.bytes).second)
            throw std::runtime_error("PlannedImageBlockInvalid");
    }
    const RandomAccessSource& base_;
    const std::uint64_t xid_;
    std::map<std::uint64_t, const std::vector<std::byte>*> blocks_;
};

// The checkpoint that follows `checkpoint`: the new space map and the given blocks, everything
// else as before. `request` holds what differs beyond that.
inline bool PlanNextCheckpoint(const RandomAccessSource& source, const AppleCheckpointView& checkpoint,
    const rw::AppleSpacemanAllocationPlan& allocation, rw::AppleCheckpointPublicationRequest request,
    rw::AppleCheckpointPublicationPlan& plan, std::string& error, const rw::AppleCheckpointKeylockerReplacement& keylocker = {})
{
    constexpr std::uint32_t bs = 4096;
    const auto fail = [&](const char* reason) { error = reason; return false; };
    const auto& nx = checkpoint.container.superblock;
    request.expected_checkpoint_xid = nx.xid; request.transaction_xid = nx.next_xid;
    request.next_object_id = (std::max)(nx.next_oid, request.next_object_id);
    std::map<std::uint64_t, rw::AppleCheckpointEphemeralObject> objects;
    rw::AppleCheckpointEphemeralObject space;
    space.object = allocation.updated_spaceman.object; space.object.physical_block = 0;
    space.object.size_bytes = static_cast<std::uint32_t>(allocation.updated_spaceman.bytes.size());
    space.bytes = allocation.updated_spaceman.bytes;
    objects.emplace(space.object.object_id, std::move(space));
    for (const auto& write : allocation.writes) {
        if (write.kind == rw::AppleSpacemanWriteKind::FreeQueueTree) {
            if (!write.object_location || write.physical_block) return fail("EncryptedCheckpointAllocatorObjectInvalid");
            rw::AppleCheckpointEphemeralObject object;
            object.object = *write.object_location; object.object.physical_block = 0; object.bytes = write.bytes;
            if (!objects.emplace(object.object.object_id, std::move(object)).second)
                return fail("EncryptedCheckpointAllocatorObjectDuplicate");
            request.next_object_id = (std::max)(request.next_object_id, write.object_location->object_id + 1);
        } else {
            if (!write.physical_block || write.object_location || write.bytes.size() != bs)
                return fail("EncryptedCheckpointAllocatorWriteInvalid");
            request.allocator_owned_writes.push_back({write.physical_block, write.bytes});
        }
    }
    for (const auto& mapping : checkpoint.container.mappings) {
        if (objects.contains(mapping.object_id)) continue;
        // A node of an old free queue goes only when the queue was built anew.
        const auto& queues = checkpoint.spaceman.free_queues;
        if (std::any_of(queues.begin(), queues.end(), [&](const auto& queue) {
                return objects.contains(queue.tree_oid) && std::find(queue.tree_blocks.begin(), queue.tree_blocks.end(),
                    mapping.physical_block) != queue.tree_blocks.end(); })) {
            request.retired_ephemeral_object_ids.push_back(mapping.object_id); continue;
        }
        if (mapping.size_bytes != bs) return fail("EncryptedCheckpointObjectSizeUnsupported");
        rw::AppleCheckpointEphemeralObject object;
        object.file_system_oid = mapping.file_system_oid;
        object.object = {mapping.object_id, nx.next_xid, 0, mapping.type, mapping.subtype, mapping.size_bytes};
        if (!source.Read(mapping.physical_block * bs, bs, object.bytes) || object.bytes.size() != bs)
            return fail("EncryptedCheckpointObjectUnreadable");
        for (unsigned i = 0; i < 8; ++i) object.bytes[16 + i] = static_cast<std::byte>(nx.next_xid >> (8 * i));
        if (!rw::FinalizeAppleObjectChecksum(object.bytes, error)) return false;
        objects.emplace(mapping.object_id, std::move(object));
    }
    for (auto& [oid, object] : objects) { (void)oid; request.ephemeral_objects.push_back(std::move(object)); }
    return rw::PlanAppleCheckpointPublication(source, checkpoint.container, request, plan, error, keylocker);
}

// In use according to the space map, and not on a list of blocks to be freed.
inline bool BlocksInUse(const AppleSpacemanView& space, std::uint64_t first, std::uint64_t count)
{
    for (const auto& queue : space.free_queues) for (const auto& entry : queue.entries)
        if (first < entry.physical_block + entry.block_count && entry.physical_block < first + count) return false;
    while (count) {
        const auto chunk = std::find_if(space.chunks.begin(), space.chunks.end(), [&](const auto& value) {
            return first >= value.start_block && first - value.start_block < value.block_count; });
        if (chunk == space.chunks.end() || chunk->allocation_bitmap.empty()) return false;
        for (auto bit = first - chunk->start_block; count && bit < chunk->block_count; ++bit, ++first, --count)
            if (!(std::to_integer<unsigned>(chunk->allocation_bitmap[bit / 8]) & (1u << (bit % 8)))) return false;
    }
    return true;
}
}
