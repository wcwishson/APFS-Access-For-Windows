#pragma once
// Reading a file or folder changes its "last opened" time. The time joins whatever is waiting to be
// saved, one save writes all of it, and a save that fails loses nothing.

bool ReadTimeJoinsSave(const std::wstring& path, bool with_data, std::string_view fail_stage)
{
    DeferredAccessTimeFixture302 owned(true);
    if (!DeferredAccessTimeScratch302() || !owned.Initialize(true)) return false;
    auto& c = *owned.fixture.context;
    auto fs = BuildFileSystem(&c);
    FSP_FSCTL_FILE_INFO info{};
    PVOID made = nullptr, writer = nullptr, reader = nullptr;
    if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\folder"), FILE_DIRECTORY_FILE, FILE_LIST_DIRECTORY,
            FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &made, &info) == STATUS_SUCCESS, "read time: a folder is made")) return false;
    CB_Close(&fs, made);
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "read time: the folder is saved")) return false;
    const auto before = *c.metadata_store->LookupCommittedInodeByPath(path);
    std::vector<std::byte> expected;
    if (!c.metadata_store->ReadCommittedFileRange(L"\\read18", 0, 4096, expected)) return false;
    if (with_data)
    {
        std::byte value{0x73};
        ULONG done = 0;
        if (!Require(CB_Open(&fs, const_cast<PWSTR>(L"\\read18"), FILE_NON_DIRECTORY_FILE | (FILE_OPEN << 24),
                FILE_WRITE_DATA, &writer, &info) == STATUS_SUCCESS &&
                CB_Write(&fs, writer, &value, 0, 1, FALSE, FALSE, &done, &info) == STATUS_SUCCESS && done == 1,
                "read time: another program writes")) return false;
        expected[0] = value;
    }
    const bool folder = before.is_directory;
    if (!Require(CB_Open(&fs, const_cast<PWSTR>(path.c_str()), (folder ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE) |
            (FILE_OPEN << 24), (folder ? FILE_LIST_DIRECTORY : FILE_READ_DATA) | FILE_READ_ATTRIBUTES, &reader, &info) ==
            STATUS_SUCCESS, "read time: a reader opens")) return false;
    CB_Cleanup(&fs, reader, nullptr, FspCleanupSetLastAccessTime);
    const bool known = CB_GetFileInfo(&fs, reader, &info) == STATUS_SUCCESS;
    const auto time = info.LastAccessTime;
    CB_Close(&fs, reader);

    unsigned saves = 0;
    c.metadata_store->SetCommitStageHook([&](std::string_view stage) {
        if (stage == "before-apple-publish") ++saves;
        return stage != fail_stage;
    });
    const bool saved = CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS;
    c.metadata_store->SetCommitStageHook({});
    if (!Require(known && saves == 1 && saved == fail_stage.empty() && c.write_degraded == !saved &&
            c.deferred_access_times.empty(), "read time: one save writes the time and the data")) return false;
    if (writer) CB_Close(&fs, writer);

    // The drive is opened again after a restart; a failed save is finished from the journal.
    MountContext again;
    again.args = c.args;
    again.native_write_enabled = true;
    again.session_root = c.session_root;
    again.recovery_marker_file = c.recovery_marker_file;
    again.payload_spool_volume_identity = c.payload_spool_volume_identity;
    ResetRecoveryMarkerCache(&c);
    c.metadata_store = nullptr; c.container_coordinator = nullptr;
    c.owned_metadata_store.reset(); c.tx_manager.reset(); c.payload_spool.reset();
    owned.fixture.coordinator.reset();
    again.owned_metadata_store = std::make_unique<apfsaccess::rw::MetadataStore>(owned.fixture.volume);
    again.metadata_store = again.owned_metadata_store.get();
    again.tx_manager = std::make_unique<apfsaccess::rw::TransactionManager>(L"Conservative");
    again.tx_manager->SetVolumeIdentity(Utf8ToWide(again.payload_spool_volume_identity));
    again.tx_manager->SetJournalPath((again.session_root / "accepted.wal").wstring());
    again.payload_spool = std::make_unique<apfsaccess::rw::PayloadSpool>(apfsaccess::rw::PayloadSpool::Options{
        again.session_root / "payload-spool", again.payload_spool_volume_identity, 1024 * 1024});
    if (!Require(RecoverForTest(again), "read time: the drive opens again")) return false;
    const auto after = again.metadata_store->LookupCommittedInodeByPath(path);
    std::vector<std::byte> actual;
    const auto marks = again.tx_manager->Watermarks();
    return Require(after && after->object_id == before.object_id && after->access_time_utc == time &&
        after->create_time_utc == before.create_time_utc && after->modification_time_utc == before.modification_time_utc &&
        after->change_time_utc == before.change_time_utc && after->mode == before.mode && after->owner == before.owner,
        "read time: only the last opened time changed") &&
        Require(again.metadata_store->ReadCommittedFileRange(L"\\read18", 0, 4096, actual) && actual == expected &&
            marks.accepted_sequence == marks.cleanup_sequence, "read time: the written data is there and nothing is left over");
}

bool TestReadTimesJoinSave()
{
    for (const auto* path : {L"\\", L"\\folder", L"\\read17"}) for (const bool with_data : {false, true})
        for (const auto* stage : {"", "before-apple-publish", "after-apple-publish"})
            if (!ReadTimeJoinsSave(path, with_data, stage))
            {
                std::wcerr << L"[DETAIL] " << path << L" data " << with_data << L" stage " << stage << std::endl;
                return false;
            }
    return true;
}
