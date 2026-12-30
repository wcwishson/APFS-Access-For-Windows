#pragma once
#include "AppleVolumeTransaction.h"
#include <functional>
#include <span>
#include <unordered_map>

// One new checkpoint that changes a container's list of volumes or one volume's superblock.
// Every other volume keeps its blocks, so the cost does not depend on what the volumes hold.
namespace apfsaccess::rw::volume_management
{
// The container as it will be: the planned writes over what is there now.
class Staged final : public catalog::RandomAccessSource
{
public:
    Staged(const catalog::RandomAccessSource& source, const AppleCheckpointPublicationPlan& plan) : source_(source), size_(plan.block_size)
    {
        for (const auto& w : plan.before_superblock_writes) writes_.emplace(w.physical_block, &w.bytes);
        writes_[plan.superblock_write.physical_block] = &plan.superblock_write.bytes;
    }
    void Add(std::uint64_t block, const std::vector<std::byte>& bytes) { writes_[block] = &bytes; }
    std::uint64_t SizeBytes() const override { return source_.SizeBytes(); }
    bool Read(std::uint64_t offset, std::size_t n, std::vector<std::byte>& b) const override
    {
        if (!source_.Read(offset, n, b) || b.size() != n) return false;
        for (auto block = offset / size_; block * size_ < offset + n; ++block)
            if (const auto w = writes_.find(block); w != writes_.end()) {
                const auto start = block * size_, lo = (std::max)(offset, start), hi = (std::min<std::uint64_t>)(offset + n, start + size_);
                std::copy_n(w->second->begin() + (lo - start), hi - lo, b.begin() + (lo - offset));
            }
        return true;
    }
private:
    const catalog::RandomAccessSource& source_; std::uint64_t size_;
    std::unordered_map<std::uint64_t, const std::vector<std::byte>*> writes_;
};
struct ContainerEdit
{
    std::uint64_t volume_oid = 0;
    // The volume's new blocks, its superblock first. None: the volume leaves the container.
    std::size_t blocks = 0;
    std::function<void(std::uint64_t xid, std::span<const std::uint64_t> blocks, std::vector<AppleCheckpointPhysicalWrite>&)> build;
    std::vector<AppleSpacemanReleaseRequest> released;
    std::vector<std::vector<std::byte>> freed_chunk_bitmaps; // See AppleSpacemanAllocationRequest.
    std::vector<AppleSpacemanReleaseRequest> taken, avoided; // Likewise.
    std::vector<std::uint64_t> required_checkpoint_xids;
    std::uint64_t new_object_ids = 0;
    std::optional<std::uint32_t> slot; // In the superblock's list of volumes: filled or cleared.
    // Looks at the result before anything is written; throws when it is not as meant.
    std::function<void(const catalog::RandomAccessSource& staged, const catalog::AppleCheckpointView& after)> prove;
};
// The whole container without its files. Volumes this program cannot write are listed as well.
bool LoadContainer(const catalog::RandomAccessSource&, catalog::AppleCheckpointView&, std::string& error);
// Plans the checkpoint and proves the result: it opens, and every other volume is where it was.
bool PlanContainerEdit(const catalog::RandomAccessSource&, const catalog::AppleCheckpointView&, const ContainerEdit&,
    AppleVolumeTransactionPlan&, catalog::AppleCheckpointView& after, std::string& error);
// Replaces one volume's superblock (its name or limits). `superblock` is the full new content;
// its generation and checksum are set here.
bool PlanVolumeSuperblock(const catalog::RandomAccessSource&, const catalog::AppleCheckpointView&,
    std::uint64_t volume_oid, std::vector<std::byte> superblock, const std::vector<std::uint64_t>& required_checkpoint_xids,
    AppleVolumeTransactionPlan&, std::string&);
}
