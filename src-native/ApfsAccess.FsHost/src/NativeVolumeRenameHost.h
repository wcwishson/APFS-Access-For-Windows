#pragma once
// Included after the canonical startup-recovery helpers. Recovery identities in
// args and the existing journal/marker paths remain fixed for the session.
NTSTATUS BlockUntilRecovery(MountContext& c, const wchar_t* reason)
{
    // Latch before allocating diagnostic strings or writing the marker. An
    // actual low-memory failure must still close both mutation routes.
    {
        std::lock_guard<std::recursive_mutex> runtime(c.runtime_state_mutex);
        c.native_write_enabled = false;
        c.overlay_write_enabled = false;
        c.write_degraded = true;
        c.recovery_active = true;
        c.pending_native_writes = true;
    }
    try
    {
        SetRuntimeRecoveryReason(c, reason);
        (void)UpdateRecoveryMarkerBestEffort(&c, true);
    }
    catch (...) { /* The accepted WAL remains startup recovery authority. */ }
    return STATUS_MEDIA_WRITE_PROTECTED;
}

bool RefreshNativeVolumeLabel(MountContext& c, bool commit_complete = true)
{
    const auto* cp = c.metadata_store ? c.metadata_store->AuthoritativeAppleCheckpointView() : nullptr;
    if (!cp) return false;
    const auto it = std::find_if(cp->volumes.begin(), cp->volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == c.container_volume_oid; });
    std::wstring label;
    if (it == cp->volumes.end() || !it->superblock.name_valid ||
        !TryUtf8ToWideStrict(it->superblock.name_utf8, label)) return false;
    {
        std::lock_guard label_lock(c.volume_label_mutex);
        c.label = label;
    }
    {
        std::lock_guard<std::recursive_mutex> runtime(c.runtime_state_mutex);
        c.runtime_volume_label = std::move(label);
        if (commit_complete)
        {
            c.runtime_last_commit_xid = c.metadata_store->CheckpointXid();
            c.pending_native_writes = false;
        }
    }
    RequestCallbackStatusPublish(&c);
    return true;
}

std::optional<bool> ReplayIsolatedVolumeRename(MountContext& c,
    const std::vector<apfsaccess::rw::TransactionManager::AcceptedTransaction>& transactions)
{
    using Op = apfsaccess::rw::WriteAheadLog::OperationKind;
    bool found = false;
    for (const auto& tx : transactions) for (const auto& r : tx.mutations) found |= r.operation == Op::RenameVolume || r.operation == Op::SetVolumeQuotaReserve;
    if (!found) return std::nullopt;
    try
    {
        std::lock_guard commit(c.commit_mutex);
        std::unique_lock reads(c.committed_read_gate);
        std::lock_guard metadata(c.metadata_mutex);
        std::lock_guard journal(c.tx_mutex);
        std::string error;
        auto replay = apfsaccess::rw::ReplayVolumeRename(*c.container_coordinator,
            *c.tx_manager, c.container_volume_oid, error);
        if (!replay) replay = apfsaccess::rw::ReplayVolumeQuotaReserve(*c.container_coordinator,
            *c.tx_manager, c.container_volume_oid, error);
        if (!replay.value_or(false) || !RefreshNativeVolumeLabel(c) || !UpdateRecoveryMarkerBestEffort(&c, false))
        {
            std::wcerr << L"[FsHost] Finishing a volume record change failed: " << Utf8ToWide(error) << std::endl;
            (void)BlockUntilRecovery(c, L"VolumeRenameReplayFailed"); return false;
        }
        {
            std::lock_guard<std::recursive_mutex> runtime(c.runtime_state_mutex);
            c.recovery_active = false; c.write_degraded = false;
            c.runtime_recovery_reason.clear(); c.runtime_last_recovery_action = L"VolumeRenameReplayApplied";
        }
        return true;
    }
    catch (...) { (void)BlockUntilRecovery(c, L"VolumeRenameReplayException"); return false; }
}
