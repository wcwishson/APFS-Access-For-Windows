#pragma once

// 2.0 acceptance regression: Explorer deletes a copied tree bottom-up (each
// file, then each emptied folder). With per-file deletes WAL-accepted, every
// folder delete must still reach the engine; a folder that vanishes from
// Windows but stays in APFS later fails its parent with DeleteDirectoryNotEmpty
// and leaves an undeletable, uncreatable name behind.
// Root cause found on hardware: a grouped checkpoint republishing a folder
// (its contents changed) unlinked it from its parent and re-linked it only when
// the parent already had an apfs_path, which folders created in this session
// lack until their own change is merged. The folder vanished from Windows.
// Modes: "plain", "rename" (a sibling folder renamed first), "move" (files
// moved out of one folder first). "copy-" builds the tree in this session;
// "copy2-" also publishes between creating each folder and filling it.
// "-flush" publishes after each folder's files.
bool TestManifestTreeDelete(const std::string& requested_mode)
{
    using Store = apfsaccess::rw::MetadataStore;
    using Tx = apfsaccess::rw::TransactionManager;
    const bool flush_between = requested_mode.size() > 6 &&
        requested_mode.compare(requested_mode.size() - 6, 6, "-flush") == 0;
    std::string mode = flush_between ? requested_mode.substr(0, requested_mode.size() - 6) : requested_mode;
    // "copy-*": the tree is created in this session (deferred folder creates and
    // fresh files, as an Explorer copy makes it) instead of being published first.
    const bool copy_in_session = mode.rfind("copy-", 0) == 0 || mode.rfind("copy2-", 0) == 0;
    // "copy2-*": a grouped checkpoint lands between creating each folder and filling it.
    const bool staggered = mode.rfind("copy2-", 0) == 0;
    if (copy_in_session) mode = mode.substr(staggered ? 6 : 5);
    bool ok = true;
    const auto root = std::filesystem::temp_directory_path() /
        (L"apfs-tree-delete-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    std::filesystem::create_directories(root);
    std::error_code ec;
    ScopeExit cleanup{[&]() { std::filesystem::remove_all(root, ec); }};
    const auto image_path = root / "volume.img";
    apfsaccess::testfixture::BuilderStore builder;
    builder.authoritative_checkpoint = true;
    builder.block_count = 1024;
    const auto image = apfsaccess::testfixture::BuildStoreImage(builder);
    {
        std::ofstream output(image_path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(image.data()), static_cast<std::streamsize>(image.size()));
        if (!Require(output.good(), "tree delete image writes")) return false;
    }
    Store::VolumeContext volume;
    volume.device_path = image_path.wstring(); volume.volume_object_id = 101;
    constexpr int kFolders = 12, kFiles = 3;
    const auto folder = [](int n) { return L"\\t\\d" + std::to_wstring(n); };
    const auto file = [&](int n, int k) { return folder(n) + L"\\sub\\f" + std::to_wstring(k) + L".bin"; };
    const auto payload = BuildPatternPayloadForTest(4096, 0x33);
    {
        Store seed(volume);
        if (!Require(seed.PrepareNativeWritePath(), "tree delete seed writer prepares")) return false;
        seed.SetFilePayloadProvider([&](const std::wstring&, std::uint64_t length) -> std::optional<std::vector<std::byte>>
        {
            if (length == payload.size()) return payload;
            return std::nullopt;
        });
        const auto mkdir = [&](const std::wstring& path)
        {
            Store::MutationRequest request; request.operation = Store::MutationOperation::CreateDirectory; request.path = path;
            return seed.StageMutation(request) == Store::MutationStatus::Applied;
        };
        bool staged = (copy_in_session || mkdir(L"\\t")) && mkdir(L"\\moved");
        for (int n = 1; n <= kFolders && staged && !copy_in_session; ++n)
        {
            staged = mkdir(folder(n)) && mkdir(folder(n) + L"\\sub");
            for (int k = 1; k <= kFiles && staged; ++k)
            {
                Store::MutationRequest create; create.operation = Store::MutationOperation::CreateFile; create.path = file(n, k);
                Store::MutationRequest write; write.operation = Store::MutationOperation::Write; write.path = file(n, k);
                write.length = payload.size();
                staged = seed.StageMutation(create) == Store::MutationStatus::Applied &&
                    seed.StageMutation(write) == Store::MutationStatus::Applied;
            }
        }
        const auto committed = staged ? seed.CommitPendingMutations() : Store::CommitStatus::NotReady;
        if (!staged || committed != Store::CommitStatus::Committed)
            std::wcerr << L"[INFO] tree fixture: stage=" << seed.LastMutationFailureReason()
                       << L" commit=" << seed.LastCommitFailureReason() << L'\n';
        if (!Require(staged && committed == Store::CommitStatus::Committed,
                "tree delete fixture publishes")) return false;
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
    if (!Require(coordinator != nullptr, "tree delete opens strict container ownership")) return false;
    context.args.volume_object_id = 101;
    context.args.container_id = Utf8ToWide(coordinator->ContainerUuidHex());
    context.args.mount = (root / "private-mount-label").wstring();
    std::wstring mount_error;
    if (!Require(MountManifestSession(*coordinator, context.args, context, mount_error),
            "tree delete binds a manifest session")) return false;
    context.payload_spool_volume_identity = "tree-delete-volume";
    context.metadata_store->SetFilePayloadRangeProvider(
        [&context](const std::wstring& path, Store::PayloadIdentity identity, std::uint64_t offset,
            std::span<std::byte> destination) -> bool
        { return ReadHydratedPayloadRangeForPath(&context, path, identity, offset, destination); });
    context.payload_spool = std::make_unique<apfsaccess::rw::PayloadSpool>(
        apfsaccess::rw::PayloadSpool::Options{root / "payload-spool", context.payload_spool_volume_identity, 1024 * 1024});
    context.tx_manager = std::make_unique<Tx>(L"Conservative");
    context.tx_manager->SetVolumeIdentity(L"tree-delete-volume");
    context.tx_manager->SetJournalPath((root / "accepted.wal").wstring());
    SeedRoot(context);
    if (!Require(MergeCommittedInodeStateIntoNodeIndex(&context), "tree delete committed nodes import")) return false;
    if (!Require(MergeCommittedDirectoryChildrenIntoNodeIndex(&context, context.nodes.at(Key(&context, L"\\"))),
            "tree delete volume root imports")) return false;

    auto fs = BuildFileSystem(&context);
    const auto report = [&](const char* step, const std::wstring& path, NTSTATUS status)
    {
        std::wstring reason;
        {
            std::lock_guard<std::recursive_mutex> runtime_lock(context.runtime_state_mutex);
            reason = context.last_native_mutation_failure_reason + L" @ " + context.last_native_mutation_failure_path;
        }
        std::wcerr << L"[INFO] tree " << step << L" " << path << L" status=0x" << std::hex << status << std::dec
                   << L" degraded=" << context.write_degraded << L" last=" << reason << L'\n';
    };
    const auto remove = [&](const std::wstring& path, bool directory)
    {
        // Explorer: open for DELETE, set the disposition, close.
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        auto status = CB_Open(&fs, const_cast<PWSTR>(path.c_str()), directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE,
            DELETE | FILE_READ_ATTRIBUTES, &handle, &info);
        if (status == STATUS_SUCCESS)
            status = CB_SetDelete(&fs, handle, const_cast<PWSTR>(path.c_str()), TRUE);
        if (handle)
        {
            CB_Cleanup(&fs, handle, const_cast<PWSTR>(path.c_str()), status == STATUS_SUCCESS ? FspCleanupDelete : 0);
            CB_Close(&fs, handle);
        }
        const bool gone = !context.nodes.contains(Key(&context, path));
        if (status != STATUS_SUCCESS || !gone || context.write_degraded) report("delete", path, status);
        return status == STATUS_SUCCESS && gone && !context.write_degraded;
    };
    const auto rename = [&](const std::wstring& from, const std::wstring& to, bool directory)
    {
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        auto status = CB_Open(&fs, const_cast<PWSTR>(from.c_str()), directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE,
            DELETE | FILE_READ_ATTRIBUTES, &handle, &info);
        if (status == STATUS_SUCCESS)
            status = CB_Rename(&fs, handle, const_cast<PWSTR>(from.c_str()), const_cast<PWSTR>(to.c_str()), TRUE);
        if (handle)
        {
            CB_Cleanup(&fs, handle, const_cast<PWSTR>(to.c_str()), 0);
            CB_Close(&fs, handle);
        }
        if (status != STATUS_SUCCESS) report("rename", from, status);
        return status == STATUS_SUCCESS;
    };

    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:(A;OICI;FA;;;WD)", SDDL_REVISION_1,
            &descriptor, nullptr), "tree delete security descriptor builds")) return false;
    ScopeExit release_descriptor{[&] { LocalFree(descriptor); }};
    if (copy_in_session)
    {
        const auto create = [&](const std::wstring& path, bool directory)
        {
            PVOID handle = nullptr;
            FSP_FSCTL_FILE_INFO info{};
            auto status = CB_Create(&fs, const_cast<PWSTR>(path.c_str()),
                directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE,
                directory ? FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES : FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
                directory ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE, descriptor, 0, &handle, &info);
            if (status == STATUS_SUCCESS && !directory)
            {
                ULONG written = 0;
                status = CB_Write(&fs, handle, const_cast<std::byte*>(payload.data()), 0, static_cast<ULONG>(payload.size()),
                    FALSE, FALSE, &written, &info);
                if (status == STATUS_SUCCESS && written != payload.size()) status = STATUS_UNSUCCESSFUL;
            }
            if (handle)
            {
                CB_Cleanup(&fs, handle, const_cast<PWSTR>(path.c_str()), 0);
                CB_Close(&fs, handle);
            }
            if (status != STATUS_SUCCESS) report("create", path, status);
            return status == STATUS_SUCCESS;
        };
        ok &= Require(create(L"\\t", true), "the copied tree root is created");
        for (int n = 1; n <= kFolders; ++n)
        {
            ok &= Require(create(folder(n), true) && create(folder(n) + L"\\sub", true), "a copied folder is created");
            if (staggered) ok &= Require(NT_SUCCESS(CB_Flush(&fs, nullptr, nullptr)), "a grouped checkpoint lands mid-copy");
            for (int k = 1; k <= kFiles; ++k) ok &= Require(create(file(n, k), false), "a copied file is created");
        }
    }

    std::vector<std::wstring> folders;
    for (int n = 1; n <= kFolders; ++n) folders.push_back(folder(n));
    if (mode == "rename")
    {
        ok &= Require(rename(folder(1), folder(1) + L" renamed", true), "a sibling folder renames");
        folders[0] = folder(1) + L" renamed";
    }
    std::vector<int> moved_from;
    if (mode == "move")
    {
        for (int k = 1; k <= kFiles; ++k)
            ok &= Require(rename(file(2, k), L"\\moved\\f" + std::to_wstring(k) + L".bin", false),
                "a file moves out of its folder");
        moved_from.push_back(2);
    }
    ok &= Require(NT_SUCCESS(CB_Flush(&fs, nullptr, nullptr)) && !context.write_degraded, "setup publishes");
    // Every folder still lists its contents after the setup publication.
    for (const auto& dir : folders)
    {
        const auto node = FindNode(&context, dir);
        const bool listed = node && EnsureDirectoryLoaded(&context, node) && [&] {
            std::lock_guard<std::mutex> lock(context.mutex);
            const auto sub = TryGetNodeLockedNormalized(&context, NormalizePath(dir + L"\\sub"));
            return sub && sub->is_directory && !node->children.empty();
        }();
        if (!listed) std::wcerr << L"[INFO] tree lost children of " << dir << L'\n';
        ok &= Require(listed, "a folder keeps its children after the setup publication");
    }

    // Explorer order: depth first, files before their folder.
    std::sort(folders.begin(), folders.end());
    for (const auto& dir : folders)
    {
        const bool emptied = dir == folder(2) && !moved_from.empty();
        for (int k = 1; k <= kFiles && !emptied; ++k)
        {
            const auto path = dir + L"\\sub\\f" + std::to_wstring(k) + L".bin";
            ok &= Require(remove(path, false), "a file deletes");
        }
        if (flush_between)
            ok &= Require(NT_SUCCESS(CB_Flush(&fs, nullptr, nullptr)), "the folder's file deletes publish");
        ok &= Require(remove(dir + L"\\sub", true), "an emptied folder deletes");
        ok &= Require(remove(dir, true), "its parent folder deletes");
    }
    ok &= Require(remove(L"\\t", true), "the tree root deletes");
    const auto flushed = CB_Flush(&fs, nullptr, nullptr);
    if (!NT_SUCCESS(flushed)) report("flush", L"", flushed);
    ok &= Require(NT_SUCCESS(flushed) && !context.write_degraded, "the tree delete publishes");
    {
        std::lock_guard<std::mutex> metadata_lock(context.metadata_mutex);
        const auto left = context.metadata_store->LookupCommittedInodeByPath(L"\\t");
        const auto working = context.metadata_store->LookupWorkingInodeByPath(L"\\t");
        if (left || working)
            for (const auto& dir : folders)
                std::wcerr << L"[INFO] tree engine " << dir << L" committed="
                           << context.metadata_store->LookupCommittedInodeByPath(dir).has_value() << L" sub="
                           << context.metadata_store->LookupCommittedInodeByPath(dir + L"\\sub").has_value() << L'\n';
        ok &= Require(!left && !working, "APFS no longer has the deleted tree");
    }
    // The name is reusable at once.
    {
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        const auto created = CB_Create(&fs, const_cast<PWSTR>(L"\\t"), FILE_DIRECTORY_FILE,
            FILE_READ_ATTRIBUTES, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &handle, &info);
        if (created != STATUS_SUCCESS) report("recreate", L"\\t", created);
        ok &= Require(created == STATUS_SUCCESS, "the deleted tree's name can be created again");
        if (handle) { CB_Cleanup(&fs, handle, const_cast<PWSTR>(L"\\t"), 0); CB_Close(&fs, handle); }
    }
    context.metadata_store = nullptr; context.owned_metadata_store.reset(); context.tx_manager.reset();
    (void)coordinator->DrainAndStop(std::chrono::seconds(5));
    context.container_coordinator = nullptr; coordinator.reset();
    return ok;
}
