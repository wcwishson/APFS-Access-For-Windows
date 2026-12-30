#pragma once

// 2.0: a new directory (with creation security) is WAL-accepted with no APFS
// checkpoint, a nested directory joins it, closing both handles leaves the
// work to the grouped checkpoint, and both a volume Flush and WAL replay after
// a crash publish both directories exactly once with their identities.
bool TestManifestDirectoryCreateDeferred(const std::string& mode)
{
    using Store = apfsaccess::rw::MetadataStore;
    using Tx = apfsaccess::rw::TransactionManager;
    bool ok = true;
    const auto root = std::filesystem::temp_directory_path() /
        (L"apfs-mkdir-deferred-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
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
        if (!Require(output.good(), "deferred mkdir image writes")) return false;
    }
    Store::VolumeContext volume;
    volume.device_path = image_path.wstring(); volume.volume_object_id = 101;
    const std::wstring outer = L"\\folder", inner = L"\\folder\\nested", existing = L"\\keep.bin";
    const auto payload = BuildPatternPayloadForTest(4096, 0x5a);
    {
        Store seed(volume);
        if (!Require(seed.PrepareNativeWritePath(), "deferred mkdir seed writer prepares")) return false;
        seed.SetFilePayloadProvider([&](const std::wstring& path, std::uint64_t length) -> std::optional<std::vector<std::byte>>
        {
            if (path == existing && length == payload.size()) return payload;
            return std::nullopt;
        });
        Store::MutationRequest create; create.operation = Store::MutationOperation::CreateFile; create.path = existing;
        Store::MutationRequest write; write.operation = Store::MutationOperation::Write; write.path = existing; write.length = payload.size();
        if (!Require(seed.StageMutation(create) == Store::MutationStatus::Applied &&
                seed.StageMutation(write) == Store::MutationStatus::Applied &&
                seed.CommitPendingMutations() == Store::CommitStatus::Committed,
                "deferred mkdir fixture publishes")) return false;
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
    if (!Require(coordinator != nullptr, "deferred mkdir opens strict container ownership")) return false;
    context.args.volume_object_id = 101;
    context.args.container_id = Utf8ToWide(coordinator->ContainerUuidHex());
    context.args.mount = (root / "private-mount-label").wstring();
    std::wstring mount_error;
    if (!Require(MountManifestSession(*coordinator, context.args, context, mount_error),
            "deferred mkdir binds a manifest session")) return false;
    context.payload_spool_volume_identity = "deferred-mkdir-volume";
    context.metadata_store->SetFilePayloadRangeProvider(
        [&context](const std::wstring& path, Store::PayloadIdentity identity, std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        { return ReadHydratedPayloadRangeForPath(&context, path, identity, offset, destination); });
    context.payload_spool = std::make_unique<apfsaccess::rw::PayloadSpool>(
        apfsaccess::rw::PayloadSpool::Options{root / "payload-spool", context.payload_spool_volume_identity, 1024 * 1024});
    const auto initial_checkpoint = context.metadata_store->CheckpointXid();
    context.tx_manager = std::make_unique<Tx>(L"Conservative");
    context.tx_manager->SetVolumeIdentity(L"deferred-mkdir-volume");
    context.tx_manager->SetJournalPath((root / "accepted.wal").wstring());
    SeedRoot(context);
    if (!Require(MergeCommittedInodeStateIntoNodeIndex(&context), "deferred mkdir committed nodes import")) return false;
    if (!Require(MergeCommittedDirectoryChildrenIntoNodeIndex(&context, context.nodes.at(Key(&context, L"\\"))),
            "deferred mkdir volume root imports")) return false;
    int publication_attempts = 0;
    context.metadata_store->SetCommitStageHook([&](std::string_view stage)
    {
        if (stage == "before-apple-publish") ++publication_attempts;
        return true;
    });

    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:(A;OICI;FA;;;WD)", SDDL_REVISION_1,
            &descriptor, nullptr), "deferred mkdir security descriptor builds")) return false;
    ScopeExit release{[&] { LocalFree(descriptor); }};

    auto fs = BuildFileSystem(&context);
    const auto make_directory = [&](const std::wstring& path, PVOID& handle)
    {
        FSP_FSCTL_FILE_INFO info{};
        const auto status = CB_Create(&fs, const_cast<PWSTR>(path.c_str()), FILE_DIRECTORY_FILE,
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, FILE_ATTRIBUTE_DIRECTORY, descriptor, 0, &handle, &info);
        if (status != STATUS_SUCCESS)
            std::cerr << "[INFO] mkdir status=0x" << std::hex << status << std::dec
                      << " degraded=" << context.write_degraded << '\n';
        return status == STATUS_SUCCESS && handle != nullptr && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    };
    PVOID outer_handle = nullptr, inner_handle = nullptr;
    ok &= Require(make_directory(outer, outer_handle), "the outer directory is created");
    auto marks = context.tx_manager->Watermarks();
    ok &= Require(publication_attempts == 0 && !context.write_degraded && marks.accepted_sequence > 0 &&
            marks.apfs_durable_sequence < marks.accepted_sequence && ManifestQueuedRequestCount(&context) == 0,
        "a new directory is WAL-accepted without an APFS checkpoint");
    ok &= Require(make_directory(inner, inner_handle), "a directory inside the pending directory is created");
    const auto outer_working = context.metadata_store->LookupWorkingInodeByPath(outer);
    const auto inner_working = context.metadata_store->LookupWorkingInodeByPath(inner);
    marks = context.tx_manager->Watermarks();
    ok &= Require(publication_attempts == 0 && outer_working && inner_working && outer_working->is_directory &&
            inner_working->is_directory && inner_working->parent_object_id == outer_working->object_id &&
            marks.apfs_durable_sequence < marks.accepted_sequence,
        "the nested directory joins the pending one without a checkpoint");
    if (outer_handle) { CB_Cleanup(&fs, outer_handle, const_cast<PWSTR>(outer.c_str()), 0); CB_Close(&fs, outer_handle); }
    if (inner_handle) { CB_Cleanup(&fs, inner_handle, const_cast<PWSTR>(inner.c_str()), 0); CB_Close(&fs, inner_handle); }
    marks = context.tx_manager->Watermarks();
    ok &= Require(publication_attempts == 0 && !context.write_degraded && marks.apfs_durable_sequence < marks.accepted_sequence,
        "closing the new directories leaves them to the grouped checkpoint");
    {
        PVOID listed = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        ok &= Require(CB_Open(&fs, const_cast<PWSTR>(inner.c_str()), FILE_DIRECTORY_FILE, FILE_READ_ATTRIBUTES,
                &listed, &info) == STATUS_SUCCESS && listed && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
            "the pending nested directory reopens before publication");
        if (listed) { CB_Cleanup(&fs, listed, const_cast<PWSTR>(inner.c_str()), 0); CB_Close(&fs, listed); }
    }
    if (mode == "flush")
    {
        const auto flushed = CB_Flush(&fs, nullptr, nullptr);
        marks = context.tx_manager->Watermarks();
        ok &= Require(NT_SUCCESS(flushed) && publication_attempts == 1 && !context.write_degraded &&
                marks.accepted_sequence == marks.cleanup_sequence,
            "volume Flush publishes both directories in one checkpoint and finalizes");
    }
    // "crash": nothing is published; recovery sees only the WAL.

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
    recovered.tx_manager->SetVolumeIdentity(L"deferred-mkdir-volume");
    recovered.tx_manager->SetJournalPath((root / "accepted.wal").wstring());
    if (!Require(recovered.metadata_store->PrepareNativeWritePath(), "deferred mkdir recovery reader prepares")) return false;
    const bool replayed = RecoverForTest(recovered);
    const auto outer_committed = recovered.metadata_store->LookupCommittedInodeByPath(outer);
    const auto inner_committed = recovered.metadata_store->LookupCommittedInodeByPath(inner);
    const auto kept = recovered.metadata_store->LookupCommittedInodeByPath(existing);
    std::vector<std::byte> kept_bytes;
    if (!replayed || !outer_committed || !inner_committed)
        std::wcerr << L"[INFO] mkdir replay: replayed=" << replayed << L" outer=" << outer_committed.has_value()
                   << L" inner=" << inner_committed.has_value()
                   << L" xid=" << recovered.metadata_store->CheckpointXid().value_or(0)
                   << L" initial=" << initial_checkpoint.value_or(0)
                   << L" recovery=" << recovered.runtime_recovery_reason
                   << L" commit=" << recovered.metadata_store->LastCommitFailureReason() << L'\n';
    ok &= Require(replayed && outer_committed && inner_committed && outer_working && inner_working &&
            outer_committed->is_directory && inner_committed->is_directory &&
            outer_committed->object_id == outer_working->object_id &&
            inner_committed->object_id == inner_working->object_id &&
            inner_committed->parent_object_id == outer_committed->object_id &&
            initial_checkpoint && recovered.metadata_store->CheckpointXid() == *initial_checkpoint + 1 &&
            kept && recovered.metadata_store->ReadCommittedFileRange(existing, 0, payload.size(), kept_bytes) &&
            kept_bytes == payload,
        mode == "flush"
            ? "the published directories are durable with their identities and unrelated files intact"
            : "WAL replay creates both accepted directories exactly once with their identities");
    return ok;
}
