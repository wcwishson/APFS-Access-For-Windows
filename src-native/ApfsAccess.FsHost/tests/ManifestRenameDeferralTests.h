#pragma once

// 2.0: a plain committed-file move is WAL-accepted (no APFS checkpoint), reads
// keep working through the old committed name, and both a volume Flush and WAL
// replay after a crash publish it exactly once.
bool TestManifestRenameDeferredRecovery(const std::string& requested_mode)
{
    using Store = apfsaccess::rw::MetadataStore;
    using Tx = apfsaccess::rw::TransactionManager;
    // "times-*": the source already has an accepted, unpublished timestamp
    // update (as after Explorer reads it); that must not block the deferral.
    const bool pending_times = requested_mode.rfind("times-", 0) == 0;
    // "close-*": the moved handle closes before publication; that close must
    // leave the WAL-accepted move to the grouped checkpoint.
    const bool close_first = requested_mode.rfind("close-", 0) == 0;
    // "shell-*": ReplaceIfExists with no target, as Explorer and SHFileOperation send it.
    const bool shell_replace = requested_mode.rfind("shell-", 0) == 0;
    const std::string mode = pending_times || close_first || shell_replace ? requested_mode.substr(6) : requested_mode;
    bool ok = true;
    const auto root = std::filesystem::temp_directory_path() /
        (L"apfs-rename-deferred-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    std::filesystem::create_directories(root);
    std::error_code ec;
    ScopeExit cleanup{[&]() { std::filesystem::remove_all(root, ec); }};
    const auto image_path = root / "volume.img";
    apfsaccess::testfixture::BuilderStore builder;
    builder.authoritative_checkpoint = true;
    const auto image = apfsaccess::testfixture::BuildStoreImage(builder);
    {
        std::ofstream output(image_path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(image.data()), static_cast<std::streamsize>(image.size()));
        if (!Require(output.good(), "deferred rename image writes")) return false;
    }
    Store::VolumeContext volume;
    volume.device_path = image_path.wstring(); volume.volume_object_id = 101;
    const std::wstring source = L"\\move.bin", target = L"\\dst\\move.bin", outside = L"\\outside.bin";
    const std::vector<std::wstring> paths{source, outside};
    const auto payload_for = [](std::size_t index) { return BuildPatternPayloadForTest(8192, static_cast<std::uint8_t>(0x41 + index)); };
    {
        Store seed(volume);
        if (!Require(seed.PrepareNativeWritePath(), "deferred rename seed writer prepares")) return false;
        seed.SetFilePayloadProvider([&](const std::wstring& path, std::uint64_t length) -> std::optional<std::vector<std::byte>>
        {
            for (std::size_t i = 0; i < paths.size(); ++i)
                if (path == paths[i] && length == 8192) return payload_for(i);
            return std::nullopt;
        });
        Store::MutationRequest directory; directory.operation = Store::MutationOperation::CreateDirectory; directory.path = L"\\dst";
        if (!Require(seed.StageMutation(directory) == Store::MutationStatus::Applied, "deferred rename directory stages")) return false;
        for (const auto& path : paths)
        {
            Store::MutationRequest create; create.operation = Store::MutationOperation::CreateFile; create.path = path;
            Store::MutationRequest write; write.operation = Store::MutationOperation::Write; write.path = path; write.length = 8192;
            if (!Require(seed.StageMutation(create) == Store::MutationStatus::Applied &&
                    seed.StageMutation(write) == Store::MutationStatus::Applied, "deferred rename fixture stages")) return false;
        }
        if (!Require(seed.CommitPendingMutations() == Store::CommitStatus::Committed,
                "deferred rename fixture publishes")) return false;
    }

    auto context_owner = std::make_unique<MountContext>();
    auto& context = *context_owner;
    context.args.device = image_path.wstring(); context.args.volume = L"Data";
    context.args.readwrite = true; context.args.write_backend = L"Native";
    context.native_write_enabled = true; context.session_root = root;
    context.cache_root = root / "hydrate";
    std::filesystem::create_directories(context.cache_root);
    context.recovery_marker_file = root / "recovery.marker";
    std::string open_error;
    auto coordinator = apfsaccess::catalog::ContainerMountCoordinator::Open(WideToUtf8(image_path.wstring()), 0,
        open_error, apfsaccess::catalog::CatalogLoadPolicy::StrictApple, true);
    if (!Require(coordinator != nullptr, "deferred rename opens strict container ownership")) return false;
    context.args.volume_object_id = 101;
    context.args.container_id = Utf8ToWide(coordinator->ContainerUuidHex());
    context.args.mount = (root / "private-mount-label").wstring();
    std::wstring mount_error;
    if (!Require(MountManifestSession(*coordinator, context.args, context, mount_error),
            "deferred rename binds a manifest session")) return false;
    context.payload_spool_volume_identity = "deferred-rename-volume";
    context.metadata_store->SetFilePayloadRangeProvider(
        [&context](const std::wstring& path, Store::PayloadIdentity identity, std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        { return ReadHydratedPayloadRangeForPath(&context, path, identity, offset, destination); });
    context.payload_spool = std::make_unique<apfsaccess::rw::PayloadSpool>(
        apfsaccess::rw::PayloadSpool::Options{root / "payload-spool", context.payload_spool_volume_identity, 1024 * 1024});
    const auto original = context.metadata_store->LookupCommittedInodeByPath(source);
    const auto outside_original = context.metadata_store->LookupCommittedInodeByPath(outside);
    if (!Require(original && outside_original, "deferred rename original identities are present")) return false;
    const auto initial_checkpoint = context.metadata_store->CheckpointXid();
    context.tx_manager = std::make_unique<Tx>(L"Conservative");
    context.tx_manager->SetVolumeIdentity(L"deferred-rename-volume");
    context.tx_manager->SetJournalPath((root / "accepted.wal").wstring());
    SeedRoot(context);
    if (!Require(MergeCommittedInodeStateIntoNodeIndex(&context), "deferred rename committed nodes import")) return false;
    if (!Require(MergeCommittedDirectoryChildrenIntoNodeIndex(&context, context.nodes.at(Key(&context, L"\\"))),
            "deferred rename volume root imports")) return false;
    int publication_attempts = 0;
    context.metadata_store->SetCommitStageHook([&](std::string_view stage)
    {
        if (stage == "before-apple-publish") ++publication_attempts;
        return true;
    });

    auto fs = BuildFileSystem(&context);
    PVOID opened = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    if (!Require(CB_Open(&fs, const_cast<PWSTR>(source.c_str()), FILE_NON_DIRECTORY_FILE,
            FILE_READ_DATA | DELETE | (pending_times ? FILE_WRITE_ATTRIBUTES : 0), &opened, &info) == STATUS_SUCCESS && opened,
            "deferred rename opens the source")) return false;
    constexpr UINT64 stamped_write_time = 133000000000000000ull;
    if (pending_times)
        ok &= Require(CB_SetBasicInfo(&fs, opened, INVALID_FILE_ATTRIBUTES, 0, 0, stamped_write_time, 0, &info) == STATUS_SUCCESS &&
                publication_attempts == 0 && context.tx_manager->Watermarks().accepted_sequence > 0,
            "the source's timestamp update is accepted and left pending");
    const auto renamed = CB_Rename(&fs, opened, const_cast<PWSTR>(source.c_str()), const_cast<PWSTR>(target.c_str()), shell_replace ? TRUE : FALSE);
    auto marks = context.tx_manager->Watermarks();
    if (renamed != STATUS_SUCCESS || publication_attempts != 0 || marks.apfs_durable_sequence >= marks.accepted_sequence)
        std::cerr << "[INFO] rename: status=0x" << std::hex << renamed << std::dec
                  << " publications=" << publication_attempts << " degraded=" << context.write_degraded
                  << " accepted=" << marks.accepted_sequence << " durable=" << marks.apfs_durable_sequence
                  << " queued=" << ManifestQueuedRequestCount(&context) << '\n';
    ok &= Require(renamed == STATUS_SUCCESS && publication_attempts == 0 && !context.write_degraded &&
            marks.accepted_sequence > 0 && marks.apfs_durable_sequence < marks.accepted_sequence,
        "a committed-file move is WAL-accepted without an APFS checkpoint");
    const auto read_all = [&](PVOID handle)
    {
        std::vector<std::byte> bytes(8192);
        ULONG read = 0;
        return CB_Read(&fs, handle, bytes.data(), 0, static_cast<ULONG>(bytes.size()), &read) == STATUS_SUCCESS &&
            read == bytes.size() && bytes == payload_for(0);
    };
    ok &= Require(read_all(opened), "the open handle reads original bytes through the pending move");
    {
        PVOID fresh = nullptr;
        FSP_FSCTL_FILE_INFO fresh_info{};
        PVOID stale = nullptr;
        ok &= Require(CB_Open(&fs, const_cast<PWSTR>(target.c_str()), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA,
                &fresh, &fresh_info) == STATUS_SUCCESS && fresh && fresh_info.FileSize == 8192 && read_all(fresh) &&
                CB_Open(&fs, const_cast<PWSTR>(source.c_str()), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA,
                    &stale, &fresh_info) == STATUS_OBJECT_NAME_NOT_FOUND,
            "the new name opens and reads before publication and the old name is gone");
        if (fresh) { CB_Cleanup(&fs, fresh, const_cast<PWSTR>(target.c_str()), 0); CB_Close(&fs, fresh); }
        if (stale) { CB_Cleanup(&fs, stale, const_cast<PWSTR>(source.c_str()), 0); CB_Close(&fs, stale); }
    }

    if (close_first)
    {
        CB_Cleanup(&fs, opened, const_cast<PWSTR>(target.c_str()), 0);
        CB_Close(&fs, opened);
        opened = nullptr;
        marks = context.tx_manager->Watermarks();
        ok &= Require(publication_attempts == 0 && !context.write_degraded &&
                marks.apfs_durable_sequence < marks.accepted_sequence,
            "closing the moved handle leaves the accepted move to the grouped checkpoint");
    }
    if (mode == "flush")
    {
        const auto flushed = CB_Flush(&fs, nullptr, nullptr);
        if (!NT_SUCCESS(flushed))
            std::wcerr << L"[INFO] rename flush: status=0x" << std::hex << flushed << std::dec
                       << L" recovery=" << context.runtime_recovery_reason
                       << L" commit=" << context.metadata_store->LastCommitFailureReason() << L'\n';
        marks = context.tx_manager->Watermarks();
        ok &= Require(NT_SUCCESS(flushed) && publication_attempts == 1 && !context.write_degraded &&
                marks.accepted_sequence == marks.cleanup_sequence,
            "volume Flush publishes the deferred move in one checkpoint and finalizes");
        if (!opened)
        {
            FSP_FSCTL_FILE_INFO reopened_info{};
            ok &= Require(CB_Open(&fs, const_cast<PWSTR>(target.c_str()), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA,
                    &opened, &reopened_info) == STATUS_SUCCESS && opened,
                "the moved file reopens under its new name after publication");
        }
        ok &= Require(opened && read_all(opened), "the moved file reads original bytes after publication");
        if (opened)
        {
            CB_Cleanup(&fs, opened, const_cast<PWSTR>(target.c_str()), 0);
            CB_Close(&fs, opened);
        }
    }
    // "crash": the handle is never closed; recovery sees only the WAL.

    context.metadata_store = nullptr; context.owned_metadata_store.reset(); context.tx_manager.reset();
    (void)coordinator->DrainAndStop(std::chrono::seconds(5));
    context.container_coordinator = nullptr; coordinator.reset();
    ResetRecoveryMarkerCache(&context);

    MountContext recovered;
    recovered.args = context.args; recovered.native_write_enabled = true;
    recovered.recovery_marker_file = context.recovery_marker_file;
    recovered.owned_metadata_store = std::make_unique<Store>(volume);
    recovered.metadata_store = recovered.owned_metadata_store.get();
    recovered.metadata_store->SetFilePayloadRangeProvider(
        [&recovered](const std::wstring& path, Store::PayloadIdentity identity, std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        { return ReadHydratedPayloadRangeForPath(&recovered, path, identity, offset, destination); });
    recovered.tx_manager = std::make_unique<Tx>(L"Conservative");
    recovered.tx_manager->SetVolumeIdentity(L"deferred-rename-volume");
    recovered.tx_manager->SetJournalPath((root / "accepted.wal").wstring());
    if (!Require(recovered.metadata_store->PrepareNativeWritePath(), "deferred rename recovery reader prepares")) return false;
    const bool replayed = RecoverForTest(recovered);
    const auto moved = recovered.metadata_store->LookupCommittedInodeByPath(target);
    const auto gone = recovered.metadata_store->LookupCommittedInodeByPath(source);
    const auto outside_inode = recovered.metadata_store->LookupCommittedInodeByPath(outside);
    std::vector<std::byte> moved_bytes, outside_bytes;
    if (!replayed || !moved || gone)
        std::wcerr << L"[INFO] rename replay: replayed=" << replayed << L" moved=" << moved.has_value()
                   << L" old=" << gone.has_value() << L" xid=" << recovered.metadata_store->CheckpointXid().value_or(0)
                   << L" initial=" << initial_checkpoint.value_or(0)
                   << L" recovery=" << recovered.runtime_recovery_reason
                   << L" commit=" << recovered.metadata_store->LastCommitFailureReason() << L'\n';
    ok &= Require(replayed && moved && moved->object_id == original->object_id && !gone &&
            initial_checkpoint && recovered.metadata_store->CheckpointXid() == *initial_checkpoint + 1 &&
            recovered.metadata_store->ReadCommittedFileRange(target, 0, 8192, moved_bytes) && moved_bytes == payload_for(0) &&
            outside_inode && outside_inode->object_id == outside_original->object_id &&
            recovered.metadata_store->ReadCommittedFileRange(outside, 0, 8192, outside_bytes) && outside_bytes == payload_for(1) &&
            (!pending_times || moved->modification_time_utc == stamped_write_time),
        mode == "flush"
            ? "the published move is durable under the new name with its bytes and unrelated files intact"
            : "WAL replay finishes the accepted move exactly once under the new name");
    return ok;
}
