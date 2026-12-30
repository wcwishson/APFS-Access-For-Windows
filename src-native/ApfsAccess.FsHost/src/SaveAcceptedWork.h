#pragma once

// Notes a new length for a file without anybody seeing it.
ManifestWriteBatchResult AcceptFileSize(MountContext* c, const std::wstring& path, std::uint64_t size, apfsaccess::rw::MetadataStore::PayloadIdentity& identity)
{
    constexpr auto operation = apfsaccess::rw::MetadataStore::MutationOperation::SetFileSize;
    if (!RecordNativeMutationBestEffort(c, operation, path, L"", 0, size, false, 0, &identity)) return ManifestWriteBatchResult::Failed;
    const auto result = AcceptQueuedManifestResizeWithWalBestEffort(c, {NativeCallbackRequest(operation, path, size)});
    if (result != ManifestWriteBatchResult::Accepted) (void)DrainManifestRequests(c);
    return result;
}

// A copy announces the whole length first. A save in the middle would write zeros up to there, which the copy then
// writes over. So the save takes the file as long as it got, and the announced length is noted again after it.
struct HeldEnd
{
    std::shared_ptr<Node> node;
    apfsaccess::rw::MetadataStore::UnwrittenEnd end;
    std::uint64_t generation = 0;
};

bool HoldUnwrittenEnds(MountContext* c, std::vector<HeldEnd>& held)
{
    std::vector<apfsaccess::rw::MetadataStore::UnwrittenEnd> ends;
    {
        std::lock_guard<std::mutex> metadata(c->metadata_mutex);
        ends = c->metadata_store->UnwrittenEnds((std::max<std::uint64_t>)(1, c->save_part_bytes.load() / 4));
    }
    for (auto& end : ends)
    {
        HeldEnd one{nullptr, std::move(end)};
        {
            std::lock_guard<std::mutex> lock(c->mutex);
            one.node = TryGetVisibleNodeLockedNormalized(c, one.end.path);
            if (!one.node || one.node->object_id != one.end.object_id || one.node->shared_payload ||
                one.node->file_size != one.end.size) continue;
            // Until the length is back, no save may change what Windows knows.
            one.generation = std::exchange(one.node->deferred_write_metadata_generation, UINT64_MAX);
        }
        apfsaccess::rw::MetadataStore::PayloadIdentity identity;
        const auto result = AcceptFileSize(c, one.end.path, one.end.written, identity);
        if (result != ManifestWriteBatchResult::Accepted)
        {
            std::lock_guard<std::mutex> lock(c->mutex);
            one.node->deferred_write_metadata_generation = one.generation;
            if (result == ManifestWriteBatchResult::Failed) return false;
            continue; // this one is saved with its announced length
        }
        held.push_back(std::move(one));
    }
    return true;
}

bool RestoreHeldEnds(MountContext* c, std::vector<HeldEnd>& held)
{
    bool restored = true;
    for (auto& one : held)
    {
        apfsaccess::rw::MetadataStore::PayloadIdentity identity{0, one.generation};
        restored = AcceptFileSize(c, one.end.path, one.end.size, identity) == ManifestWriteBatchResult::Accepted && restored;
        std::lock_guard<std::mutex> lock(c->mutex);
        one.node->deferred_write_metadata_generation = identity.generation;
    }
    return restored;
}

NTSTATUS SaveAcceptedWork(MountContext* c)
{
    auto queued = DrainManifestRequests(c);
    c->saving_accepted_work = true;
    const ScopeExit saving_ends{[c] { c->saving_accepted_work = false; }};
    std::vector<HeldEnd> held;
    const bool holds = HoldUnwrittenEnds(c, held);
    const auto name_change = [&](bool begins) {
        std::lock_guard<std::mutex> lock(c->mutex);
        c->names_in_change.clear();
        if (!begins) return;
        for (const auto& request : queued)
        {
            c->names_in_change.push_back(request.path);
            if (request.operation == apfsaccess::rw::MetadataStore::MutationOperation::Rename)
                c->names_in_change.push_back(request.secondary_path);
        }
    };
    name_change(true);
    const auto status = holds ? DrainNativeMutationsByPolicy(c, L"DirtyLimit") : STATUS_DEVICE_BUSY;
    bool finished = NT_SUCCESS(status) && FinalizeMutationJournalBestEffort(c, L"DirtyLimit");
    name_change(false);
    if (!RestoreHeldEnds(c, held))
    {
        // The drive has another length now than Windows knows.
        (void)BlockNativeMutationAfterStagingFailure(c, L"SetFileSize", true);
        finished = false;
    }
    RestoreManifestRequests(c, std::move(queued));
    if (finished) (void)JournalLeavesRoomFor(c, {}); // notes that everything so far is saved
    return finished ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
}
