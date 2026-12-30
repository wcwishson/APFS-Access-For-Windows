// Included after the host argument and MetadataStore context helpers.
#pragma once

// Opens the wanted snapshot next to whatever else uses the drive: the host only reads, and nothing a
// snapshot shows changes while the snapshot exists. Nothing can remove it while a host shows it.
bool PrepareExplicitSnapshotMount(MountContext& ctx, std::string& error)
{
    error.clear();
    if (!ValidateSnapshotArguments(ctx.args) || ctx.metadata_store || ctx.tx_manager ||
        ctx.payload_spool || !ctx.tx_journal_file.empty() || !ctx.recovery_marker_file.empty() ||
        ctx.native_write_enabled || ctx.overlay_write_enabled)
    { error = "SnapshotRequiresFreshExplicitReadOnlySession"; return false; }
    using apfsaccess::rw::DriveUse;
    ctx.snapshot_use = std::make_unique<DriveUse>(ctx.args.device, DriveUse::Kind::ShowsSnapshot);
    if (ctx.snapshot_use->OtherIsThere()) { error = "DriveIsBeingChanged"; return false; }
    auto context = BuildMetadataStoreVolumeContext(ctx.args);
    context.container_uuid_hex = WideToUtf8(ctx.args.container_id);
    auto metadata = std::make_unique<apfsaccess::rw::MetadataStore>(std::move(context));
    if (!metadata->OpenSnapshot(ctx.args.snapshot_xid, WideToUtf8(ctx.args.snapshot_name), error)) return false;
    ctx.args.snapshot_xid = metadata->CheckpointXid().value_or(0);
    ctx.args.snapshot_name = Utf8ToWide(metadata->SnapshotName());
    ctx.args.volume = Utf8ToWide(metadata->SnapshotVolumeName());
    ctx.args.incompatible_features = metadata->Context().incompatible_features;
    ctx.owned_metadata_store = std::move(metadata);
    ctx.metadata_store = ctx.owned_metadata_store.get();
    ctx.runtime_last_commit_xid = ctx.args.snapshot_xid;
    RefreshReportedVolumeInfoFromMetadata(ctx);
    return true;
}
