#pragma once

constexpr std::uint64_t kFreshFileCohortLimit = 1ull << 20;

// Perf diagnostic slots (container status "freshCohort" array).
enum FreshCohortReason : std::size_t {
    kFcCreateAccepted, kFcCreateDisabled, kFcCreateGate, kFcQueueMismatch, kFcSiblingFailed,
    kFcPathExists, kFcStoreBusy, kFcTxNotIdle, kFcJournalPins, kFcUnacceptedStore,
    kFcResizeGate, kFcResizeRefused, kFcResizeAccepted, kFcAcceptFailed, kFcCloseDeferred,
    kFcCloseSync, kFcNoCreationTimes, kFcHandleIneligible, kFcAllocationLimit };
inline void NoteFreshCohort(MountContext* c, FreshCohortReason reason)
{
    c->fresh_cohort_reasons[reason].fetch_add(1, std::memory_order_relaxed);
}

bool FreshFileCohortStoreIsClean(const apfsaccess::rw::MetadataStore& store)
{
    return store.AuthoritativeAppleCheckpointView() && store.IsNativeWriteReady() && !store.IsRecoveryRequired() &&
        store.PendingMutationCount() == 0 && store.PendingAllocationCount() == 0 &&
        store.PendingDeallocationCount() == 0 && store.PendingObjectMapUpdateCount() == 0 &&
        store.PendingPayloadByteEstimate() == 0 &&
        !store.HasUncommittedAllocatorState();
}

bool FreshFileCohortStoreCanAdmitBeside(const apfsaccess::rw::MetadataStore& store)
{
    return store.AuthoritativeAppleCheckpointView() && store.IsNativeWriteReady() && !store.IsRecoveryRequired() &&
        store.CheckpointXid().has_value();
}

// True when closing a fresh-file handle has nothing left to accept: no queued
// manifest requests, no unjournaled work, the cohort's history is still the
// exact pending shape, and the journal holds unapplied accepted work pinned to
// the current checkpoint. Then the grouped worker may publish it later.
bool FreshFileCohortCloseCanDefer(MountContext* c,
    const apfsaccess::rw::MetadataStore::FreshFileCohort& cohort, std::uint64_t& accepted_target)
{
    accepted_target = 0;
    if (!IsNativeWriteEnabled(c) || !c->metadata_store || !c->tx_manager ||
        c->unjournaled_native_mutation.load(std::memory_order_acquire) ||
        ManifestQueuedRequestCount(c) != 0) return false;
    std::lock_guard<std::mutex> metadata(c->metadata_mutex);
    if (!c->metadata_store->PendingFreshFileCohortMatches(cohort)) return false;
    std::lock_guard<std::mutex> tx(c->tx_mutex);
    if (c->tx_manager->CurrentState() != apfsaccess::rw::TransactionManager::State::Idle ||
        !c->tx_manager->RecoveryStateValid() || !c->tx_manager->HasUnappliedAcceptedWork()) return false;
    std::vector<std::uint64_t> pins;
    std::string error;
    if (!c->tx_manager->LoadRequiredCheckpointXidsSinceCleanup(pins, &error) || pins.empty() ||
        std::any_of(pins.begin(), pins.end(), [&](std::uint64_t pin) { return pin != cohort.source_checkpoint; }))
        return false;
    accepted_target = c->tx_manager->Watermarks().accepted_sequence;
    return accepted_target != 0;
}

bool FreshFileCohortHandleEligible(MountContext* c, OpenContext* o, bool cleanup_allocation)
{
    std::lock_guard<std::mutex> lock(c->mutex);
    return o && o->node && !o->named_stream && !o->native_xattr &&
        (!o->cleanup_seen || cleanup_allocation) && o->node->node_kind == NodeKind::RegularFile &&
        !o->node->is_directory && !o->node->shared_payload && !o->node->namespace_detached &&
        !o->node->delete_pending && !o->delete_on_cleanup && !o->delete_on_close_requested &&
        !o->pending_overwrite_supersede && (cleanup_allocation || !IsHydrationStaleLocked(c, o->node));
}

ManifestWriteBatchResult AcceptQueuedFreshFileCohortWithWalBestEffort(
    MountContext* c, OpenContext* o,
    const std::vector<apfsaccess::rw::MetadataStore::MutationRequest>& expected,
    ManifestFreshFileAdmission admission, apfsaccess::rw::MetadataStore::PayloadIdentity& identity)
{
    using Result = ManifestWriteBatchResult;
    using Tx = apfsaccess::rw::TransactionManager;
    const auto refuse = [&](FreshCohortReason reason) { NoteFreshCohort(c, admission.creating ? reason : kFcResizeRefused); return Result::NotEligible; };
    {
        std::lock_guard<std::mutex> queue(c->manifest_queue_mutex);
        if (c->manifest_queued_requests != expected) return refuse(kFcQueueMismatch);
    }
    // Sibling drains may need this host's outer gates. Run before taking them.
    const auto sibling = PrepareManifestAcceptance(c);
    if (!NT_SUCCESS(sibling))
    {
        c->manifest_preaccept_failure_status.store(sibling, std::memory_order_release);
        NoteFreshCohort(c, kFcSiblingFailed);
        (void)DrainManifestRequests(c);
        return Result::Failed;
    }
    {
        std::lock_guard<std::mutex> metadata(c->metadata_mutex);
        auto& store = *c->metadata_store;
        bool beside_pending = false;
        if (admission.creating)
        {
            if (store.LookupWorkingInodeByPath(admission.cohort.path) ||
                store.LookupCommittedInodeByPath(admission.cohort.path)) return refuse(kFcPathExists);
            if (!FreshFileCohortStoreIsClean(store))
            {
                if (!FreshFileCohortStoreCanAdmitBeside(store))
                    return refuse(kFcStoreBusy);
                beside_pending = true;
            }
            // The coordinator may refresh this clean borrowed store after a
            // sibling publication. Bind the initial source in its WAL hook.
        }
        else if (!store.PendingFreshFileCohortMatches(admission.cohort)) return refuse(kFcResizeRefused);
        std::lock_guard<std::mutex> tx(c->tx_mutex);
        if (c->tx_manager->CurrentState() != Tx::State::Idle || !c->tx_manager->RecoveryStateValid())
            return refuse(kFcTxNotIdle);
        const auto marks = c->tx_manager->Watermarks();
        if (admission.creating)
        {
            const bool journal_clean = !c->tx_manager->HasUnappliedAcceptedWork() &&
                marks.accepted_sequence == marks.apfs_durable_sequence &&
                marks.apfs_durable_sequence == marks.cleanup_sequence;
            if (!journal_clean)
            {
                // Pending work may only be accepted, unpublished work whose
                // every pin is the current checkpoint: the new cohort then
                // shares its source and replays after it in WAL order.
                std::vector<std::uint64_t> pins;
                std::string error;
                if (!c->tx_manager->HasUnappliedAcceptedWork() ||
                    !c->tx_manager->LoadRequiredCheckpointXidsSinceCleanup(pins, &error) || pins.empty() ||
                    std::any_of(pins.begin(), pins.end(), [&](std::uint64_t pin) { return pin != *store.CheckpointXid(); }))
                    return refuse(kFcJournalPins);
                beside_pending = true;
            }
            if (beside_pending && journal_clean) return refuse(kFcUnacceptedStore);  // unaccepted store work: keep old path
        }
        else
        {
            std::vector<std::uint64_t> pins;
            std::string error;
            if (!c->tx_manager->HasUnappliedAcceptedWork() ||
                !c->tx_manager->LoadRequiredCheckpointXidsSinceCleanup(pins, &error) ||
                std::find(pins.begin(), pins.end(), admission.cohort.source_checkpoint) == pins.end())
                return refuse(kFcResizeRefused);
        }
    }
    const auto result = AcceptManifestBatchWithWalBestEffort(c, DrainManifestRequests(c), 0,
        admission.creating ? L"ManifestFreshCreate" : L"ManifestFreshResize", nullptr, &identity, &admission);
    NoteFreshCohort(c, result == Result::Accepted ? (admission.creating ? kFcCreateAccepted : kFcResizeAccepted) : kFcAcceptFailed);
    if (result == Result::Accepted && admission.creating)
    {
        admission.cohort.identity = identity;
        o->fresh_file_cohort = std::move(admission.cohort);
    }
    // Failed acceptance is never retried through synchronous fallback.
    return result;
}

ManifestWriteBatchResult AcceptQueuedFreshCreateWithWalBestEffort(
    MountContext* c, OpenContext* o, const std::wstring& path, const std::vector<std::byte>& security,
    bool attributes_changed, UINT32 attributes, const std::vector<std::byte>& times,
    std::uint64_t allocation, apfsaccess::rw::MetadataStore::PayloadIdentity& identity)
{
    using Store = apfsaccess::rw::MetadataStore;
    using Op = Store::MutationOperation;
    if (allocation > kFreshFileCohortLimit) { NoteFreshCohort(c, kFcAllocationLimit); return ManifestWriteBatchResult::NotEligible; }
    if (!IsNativeWriteEnabled(c) ||
        !c->metadata_store || !c->tx_manager || !c->payload_spool || times.empty() ||
        security.size() > apfsaccess::rw::WriteAheadLog::MaxInlinePayloadBytes)
    { NoteFreshCohort(c, kFcCreateGate); return ManifestWriteBatchResult::NotEligible; }
    if (!FreshFileCohortHandleEligible(c, o, false)) { NoteFreshCohort(c, kFcHandleIneligible); return ManifestWriteBatchResult::NotEligible; }
    ManifestFreshFileAdmission admission;
    admission.creating = true;
    admission.cohort.path = path;
    std::vector<Store::MutationRequest> expected{NativeCallbackRequest(Op::CreateFile, path)};
    if (!security.empty()) expected.push_back(NativeCallbackRequest(Op::SetExtendedAttribute, path,
        security.size(), 0, kWindowsSecurityNameWide, security));
    if (attributes_changed)
    {
        const auto payload = EncodeWindowsAttributes(attributes);
        expected.push_back(NativeCallbackRequest(Op::SetExtendedAttribute, path,
            payload.size(), 0, kWindowsAttributesNameWide, payload));
    }
    admission.cohort.initial_attributes.assign(expected.begin() + 1, expected.end());
    expected.push_back(NativeCallbackRequest(Op::SetInodeMetadata, path, times.size(), 0, L"", times));
    if (allocation) expected.push_back(NativeCallbackRequest(Op::SetAllocationSize, path, allocation));
    return AcceptQueuedFreshFileCohortWithWalBestEffort(c, o, expected, std::move(admission), identity);
}

ManifestWriteBatchResult AcceptQueuedFreshResizeWithWalBestEffort(
    MountContext* c, OpenContext* o, const std::wstring& path, std::uint64_t size,
    bool allocation, bool cleanup_allocation, bool capture_times, FILETIME timestamp,
    apfsaccess::rw::MetadataStore::PayloadIdentity& identity)
{
    using Op = apfsaccess::rw::MetadataStore::MutationOperation;
    if (!IsNativeWriteEnabled(c) ||
        !c->metadata_store || !c->tx_manager || !c->payload_spool || !o || !o->fresh_file_cohort ||
        cleanup_allocation || size > kFreshFileCohortLimit || o->fresh_file_cohort->path != path ||
        !FreshFileCohortHandleEligible(c, o, cleanup_allocation)) { if (o && o->fresh_file_cohort) NoteFreshCohort(c, kFcResizeGate); return ManifestWriteBatchResult::NotEligible; }
    {
        std::lock_guard<std::mutex> lock(c->mutex);
        if (o->node->object_id != o->fresh_file_cohort->identity.object_id)
            return ManifestWriteBatchResult::NotEligible;
    }
    auto expected = NativeContentCallbackRequests(path, false, 0, capture_times, timestamp);
    expected.push_back(NativeCallbackRequest(allocation ? Op::SetAllocationSize : Op::SetFileSize, path, size));
    return AcceptQueuedFreshFileCohortWithWalBestEffort(c, o, expected,
        ManifestFreshFileAdmission{*o->fresh_file_cohort, false}, identity);
}

// Accepts the manifest queue only when it is exactly `expected` (one callback's
// staged requests); anything else keeps the synchronous path.
ManifestWriteBatchResult AcceptQueuedManifestExactWithWalBestEffort(
    MountContext* c, const std::vector<apfsaccess::rw::MetadataStore::MutationRequest>& expected, const wchar_t* origin,
    apfsaccess::rw::MetadataStore::PayloadIdentity* accepted_identity = nullptr)
{
    if (!IsNativeWriteEnabled(c) || !c->metadata_store || !c->tx_manager || !c->payload_spool || expected.empty())
        return ManifestWriteBatchResult::NotEligible;
    {
        std::lock_guard<std::mutex> queue(c->manifest_queue_mutex);
        if (c->manifest_queued_requests != expected) return ManifestWriteBatchResult::NotEligible;
    }
    const auto sibling = PrepareManifestAcceptance(c);
    if (!NT_SUCCESS(sibling))
    {
        c->manifest_preaccept_failure_status.store(sibling, std::memory_order_release);
        (void)DrainManifestRequests(c);
        return ManifestWriteBatchResult::Failed;
    }
    auto batch = DrainManifestRequests(c);
    if (batch != expected)
    {
        RestoreManifestRequests(c, std::move(batch));
        return ManifestWriteBatchResult::NotEligible;
    }
    return AcceptManifestBatchWithWalBestEffort(c, std::move(batch), 0, origin, nullptr, accepted_identity);
}

// Accepts the queue only when it is exactly this directory's create callback:
// CreateDirectory first, then inline attribute/time records for the same path.
// A path the store already knows (a replacement) keeps the synchronous path.
ManifestWriteBatchResult AcceptQueuedDirectoryCreateWithWalBestEffort(
    MountContext* c, const std::wstring& path, apfsaccess::rw::MetadataStore::PayloadIdentity& identity)
{
    using Op = apfsaccess::rw::MetadataStore::MutationOperation;
    if (!IsNativeWriteEnabled(c) || !c->metadata_store || !c->tx_manager ||
        c->unjournaled_native_mutation.load(std::memory_order_acquire))
        return ManifestWriteBatchResult::NotEligible;
    std::vector<apfsaccess::rw::MetadataStore::MutationRequest> expected;
    {
        std::lock_guard<std::mutex> queue(c->manifest_queue_mutex);
        expected = c->manifest_queued_requests;
    }
    if (expected.empty() || expected.front().operation != Op::CreateDirectory) return ManifestWriteBatchResult::NotEligible;
    for (std::size_t i = 0; i < expected.size(); ++i)
    {
        const auto& request = expected[i];
        // Extended attributes name the xattr in secondary_path; only the
        // Windows security/attribute records a create callback stages qualify.
        const bool xattr = i != 0 && request.operation == Op::SetExtendedAttribute &&
            (request.secondary_path == kWindowsSecurityNameWide || request.secondary_path == kWindowsAttributesNameWide);
        const bool allowed = xattr || ((i == 0 || request.operation == Op::SetInodeMetadata) &&
            request.secondary_path.empty());
        if (!allowed || request.path != path ||
            request.replace_if_exists || request.object_id != 0 || request.generation != 0 ||
            request.inline_payload.size() > apfsaccess::rw::WriteAheadLog::MaxInlinePayloadBytes)
            return ManifestWriteBatchResult::NotEligible;
    }
    {
        std::lock_guard<std::mutex> metadata(c->metadata_mutex);
        const auto& store = *c->metadata_store;
        if (!FreshFileCohortStoreCanAdmitBeside(store) ||
            store.LookupWorkingInodeByPath(path) || store.LookupCommittedInodeByPath(path))
            return ManifestWriteBatchResult::NotEligible;
    }
    return AcceptQueuedManifestExactWithWalBestEffort(c, expected, L"ManifestCreateDirectoryDeferred", &identity);
}

ManifestWriteBatchResult AcceptQueuedManifestResizeWithWalBestEffort(
    MountContext* c, const std::vector<apfsaccess::rw::MetadataStore::MutationRequest>& expected)
{
    return AcceptQueuedManifestExactWithWalBestEffort(c, expected, L"ManifestResizeDeferred");
}

// Rename deferral outcomes, counted in MountContext::rename_deferral_reasons.
enum ManifestRenameReason : std::size_t
{
    kRnAccepted, kRnDisabled, kRnSourceKind, kRnChained, kRnReplace, kRnNotCommitted,
    kRnWorkingObject, kRnWorkingXid /* pending content */, kRnWorkingSize, kRnQueueMismatch, kRnAcceptFailed,
    kRnAcceptedCloseDeferred /* a mutated handle closed with only WAL-accepted work pending */, kRnCount
};

// The source's working inode is its committed inode: no pending mutation
// touches it, so committed reads at the old path stay exact until publication.
// Returns kRnAccepted when eligible, else the refusal reason.
std::size_t ManifestRenameSourceUnchanged(MountContext* c, const std::wstring& path)
{
    if (!c || !c->metadata_store) return kRnDisabled;
    std::lock_guard<std::mutex> metadata_lock(c->metadata_mutex);
    const auto committed = c->metadata_store->LookupCommittedInodeByPath(path);
    const auto working = c->metadata_store->LookupWorkingInodeByPath(path);
    if (!committed || !working || committed->is_directory || working->is_directory) return kRnNotCommitted;
    if (working->object_id != committed->object_id) return kRnWorkingObject;
    // Only timestamp updates may be pending for it: anything else could make
    // committed reads at the old name stale before publication.
    if (c->metadata_store->PendingMutationsTouchContent(path, committed->object_id)) return kRnWorkingXid;
    if (working->logical_size != committed->logical_size) return kRnWorkingSize;
    return kRnAccepted;
}

// Manifest sessions stage into the store only on WAL acceptance (or inside a
// synchronous commit that publishes before returning), so with no queued
// request and no unjournaled mutation every pending change is durable and
// replayable. Returns the accepted sequence the worker must publish.
bool ManifestPendingWorkIsWalAccepted(MountContext* c, std::uint64_t& accepted_target)
{
    accepted_target = 0;
    // Refusals are counted in rename_deferral_reasons[12..17] for diagnostics.
    const auto refuse = [c](std::size_t slot) { if (c) c->rename_deferral_reasons[slot].fetch_add(1, std::memory_order_relaxed); return false; };
    if (!IsNativeWriteEnabled(c) || !c->metadata_store || !c->tx_manager) return refuse(12);
    if (c->unjournaled_native_mutation.load(std::memory_order_acquire)) return refuse(13);
    if (ManifestQueuedRequestCount(c) != 0) return refuse(14);
    std::lock_guard<std::mutex> tx(c->tx_mutex);
    if (c->tx_manager->CurrentState() != apfsaccess::rw::TransactionManager::State::Idle) return refuse(15);
    if (!c->tx_manager->RecoveryStateValid()) return refuse(16);
    if (!c->tx_manager->HasUnappliedAcceptedWork()) return refuse(17);
    accepted_target = c->tx_manager->Watermarks().accepted_sequence;
    return accepted_target != 0;
}

// A file that was just written gets its final name: a finished download, a saved document. It is
// not on the drive yet, so its contents are found by number in the journal's storage; every byte
// must be there and nobody may still write to it.
bool ManifestRenameSourceIsFullyJournaled(MountContext* c, const std::shared_ptr<Node>& node, const std::wstring& path,
    const OpenContext* renamer)
{
    std::uint64_t accepted = 0;
    if (!node || !ManifestPendingWorkIsWalAccepted(c, accepted)) return false;
    apfsaccess::rw::MetadataStore::FreshFileCohort proof;
    {
        std::lock_guard<std::mutex> lock(c->mutex);
        // Whoever renames has the file open too, and counts as a writer although it cannot change contents.
        const bool own_handle = renamer && renamer->node == node && renamer->write_open && !renamer->cleanup_seen &&
            !renamer->allow_write_data && !renamer->allow_append_data;
        if (!node->fresh_file_zero_base || node->shared_payload ||
            !IsSameNormalizedPath(c, node->fresh_file_zero_base->path, path) ||
            node->object_id != node->fresh_file_zero_base->identity.object_id || node->namespace_detached ||
            node->write_handle_count != (own_handle ? 1u : 0u)) return false;
        proof = *node->fresh_file_zero_base;
    }
    std::lock_guard<std::mutex> metadata(c->metadata_mutex);
    return c->metadata_store->PendingFreshFileIsFullyWritten(proof);
}

// The file that gives way has one name and is not open. Either it is on the drive exactly as it was
// last saved, or every change to it waits in the journal and will be saved in order.
bool ManifestRenameTargetCanGiveWay(MountContext* c, const std::shared_ptr<Node>& node, const std::wstring& path)
{
    bool renamed = false;
    {
        std::lock_guard<std::mutex> lock(c->mutex);
        if (!node || node->is_directory || node->windows_directory_symlink || node->node_kind != NodeKind::RegularFile ||
            node->shared_payload || node->namespace_detached || node->open_handle_count != 0 || node->live_context_count != 0 ||
            node->closing_context_count != 0) return false;
        renamed = !node->committed_read_path.empty();
    }
    std::uint64_t accepted = 0;
    if ((renamed || ManifestRenameSourceUnchanged(c, path) != kRnAccepted) && !ManifestPendingWorkIsWalAccepted(c, accepted)) return false;
    std::lock_guard<std::mutex> metadata(c->metadata_mutex);
    const auto inode = c->metadata_store->LookupWorkingInodeByPath(path);
    return inode && inode->object_id == node->object_id && inode->link_count == 1;
}

