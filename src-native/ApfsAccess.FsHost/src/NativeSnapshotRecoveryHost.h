#pragma once
// 1.0.7 could create and delete snapshots in disk images. If it was cut off in between, its journal
// still names that change. This version cannot finish it, so the volume stays read-only.
bool RefuseUnfinishedSnapshotChange(MountContext& ctx,
    const std::vector<apfsaccess::rw::TransactionManager::AcceptedTransaction>& waiting)
{
    for (const auto& tx : waiting) for (const auto& record : tx.mutations)
    {
        if (record.operation != apfsaccess::rw::WriteAheadLog::OperationKind::CreateSnapshot &&
            record.operation != apfsaccess::rw::WriteAheadLog::OperationKind::DeleteSnapshot) continue;
        std::lock_guard<std::recursive_mutex> runtime(ctx.runtime_state_mutex);
        ctx.native_write_enabled = false;
        ctx.overlay_write_enabled = false;
        ctx.pending_native_writes = true;
        ctx.recovery_active = true;
        ctx.write_degraded = true;
        ctx.runtime_recovery_reason = L"UnfinishedSnapshotChange";
        ctx.runtime_last_recovery_action = L"SnapshotRecoveryBlocked";
        return true;
    }
    return false;
}
