#include "ApfsSoftwareKeybagMaintenance.h"
#include "EncryptedCheckpoint.h"

namespace apfsaccess::catalog
{
namespace
{
constexpr std::uint32_t bs = 4096;
struct Records
{
    std::vector<BtreeRecord> values;
    ~Records()
    {
        for (auto& row : values) for (auto* bytes : {&row.key, &row.value})
            std::fill_n(static_cast<volatile std::byte*>(bytes->data()), bytes->size(), std::byte{});
    }
};
}

bool SoftwareKeybagRewrap::PlanPublication(const crypto::SecureBytes& new_password,
    rw::AppleCheckpointPublicationPlan& plan, std::string& error)
{
    error.clear();
    const auto fail = [&](const char* why) { error = why; return false; };
    if (!new_password.IsLocked() || source_->SourceIdentity() != identity_ || source_->Revision() != revision_)
        return fail("PasswordChangeSourceChanged");
    try
    {
        EncryptedReadError read_error;
        const auto context = session_->CreateMetadataReadContext(read_error);
        if (!context) return fail("PasswordChangeSessionEnded");
        const auto current = LoadAppleCheckpointView(*source_, 0, source_->SizeBytes(), error, *context, selection_.checkpoint_xid);
        if (!current) return false;
        const auto& nx = current->container.superblock;
        if (nx.block_size != bs || nx.fs_oids.size() != 1 || nx.fs_oids.front() != selection_.volume_oid ||
            nx.next_xid <= nx.xid || nx.xp_desc_noncontiguous || nx.xp_data_noncontiguous || current->volumes.size() != 1)
            return fail("PasswordChangeContainerUnsupported");
        Records before;
        if (!ReadAppleVolumeFileSystemRecords(*source_, current->container, current->volumes.front(), before.values, error, *context))
            return false;

        // The two blocks with the keys go to new places. Files and everything else stay as they are.
        rw::AppleSpacemanAllocationRequest allocate;
        allocate.expected_checkpoint_xid = allocate.oldest_required_checkpoint_xid = nx.xid;
        allocate.transaction_xid = nx.next_xid;
        allocate.first_ephemeral_object_id = nx.next_oid; allocate.main_block_count = 2;
        for (const auto& bitmap : current->spaceman.internal_pool.active_bitmaps)
            allocate.protected_internal_pool_bitmap_indices.push_back(bitmap.rotation_index);
        allocate.released_blocks = {{container_block_, 1}, {volume_block_, 1}};
        rw::AppleSpacemanAllocationPlan allocation;
        if (!rw::PlanAppleSpacemanAllocation(current->spaceman, allocate, allocation, error)) return false;
        const auto container = allocation.allocated_main_blocks.at(0), volume = allocation.allocated_main_blocks.at(1);
        rw::AppleCheckpointPublicationRequest request;
        request.allocator_owned_writes = {{container, {}}, {volume, {}}};
        if (!RelocateBags(container, volume, nx.next_xid, request.allocator_owned_writes[0].bytes,
                request.allocator_owned_writes[1].bytes, error) ||
            !PlanNextCheckpoint(*source_, *current, allocation, std::move(request), plan, error, {container, 1})) return false;

        // The new password has to open the result, and it has to hold the same files.
        const auto planned = std::make_shared<PlannedImage>(*source_, plan);
        UnlockError unlock;
        auto bags = InspectPasswordKeybagMetadata(*planned, selection_.volume_oid, selection_.length, unlock);
        if (!bags || bags->selection.checkpoint_xid != nx.next_xid || bags->users != std::vector{selection_.user_uuid})
            return fail("PasswordChangeResultInvalid");
        bags->selection.user_uuid = selection_.user_uuid;
        PasswordUnlockBudget own_attempt;
        const auto opened = ApfsEncryptedReadSession::Unlock(planned, planned->SourceIdentity(), planned->Revision(),
            bags->selection, new_password.Bytes(), own_attempt, read_error, unlock);
        const auto after_context = opened ? opened->CreateMetadataReadContext(read_error) : nullptr;
        if (!after_context) return fail("PasswordChangeResultDoesNotOpen");
        const auto after = LoadAppleCheckpointView(*planned, 0, planned->SizeBytes(), error, *after_context, nx.next_xid);
        Records files;
        if (!after || after->volumes.size() != 1 ||
            !ReadAppleVolumeFileSystemRecords(*planned, after->container, after->volumes.front(), files.values, error, *after_context) ||
            !std::equal(before.values.begin(), before.values.end(), files.values.begin(), files.values.end(),
                [](const auto& a, const auto& b) { return a.key == b.key && a.value == b.value; }) ||
            !BlocksInUse(after->spaceman, container, 1) || !BlocksInUse(after->spaceman, volume, 1))
            return fail("PasswordChangeResultInvalid");
        return true;
    }
    catch (const std::exception&) { return fail("PasswordChangePlanningFailed"); }
}
} // namespace apfsaccess::catalog
