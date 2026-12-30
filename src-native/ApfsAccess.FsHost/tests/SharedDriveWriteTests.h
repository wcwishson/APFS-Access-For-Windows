#pragma once
// Two everyday situations: copying to two volumes of one drive at once, and a write that does not fit the
// waiting room for unsaved data. Neither may fail other work or lose a byte.

bool SaveSmallFile(FSP_FILE_SYSTEM& fs, const std::wstring& path, const std::vector<std::byte>& bytes)
{
    PVOID handle = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    ULONG done = 0;
    if (CB_Create(&fs, const_cast<PWSTR>(path.c_str()), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA | FILE_WRITE_DATA,
            FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &handle, &info) != STATUS_SUCCESS) return false;
    const bool ok = CB_Write(&fs, handle, const_cast<std::byte*>(bytes.data()), 0, static_cast<ULONG>(bytes.size()),
        FALSE, FALSE, &done, &info) == STATUS_SUCCESS && done == bytes.size();
    CB_Cleanup(&fs, handle, const_cast<PWSTR>(path.c_str()), 0);
    CB_Close(&fs, handle);
    return ok;
}

bool TestTwoVolumesWriteAtOnce()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& a = *fixture.context;
    a.args.write_max_dirty_transactions = 128;
    MountContext b;
    b.args = a.args;
    b.args.volume_object_id = 102;
    b.args.volume = L"Beta";
    b.args.mount = L"private-sibling";
    b.native_write_enabled = true;
    SeedRoot(b);
    std::array<std::byte, 16> security{};
    SeedSecurity(b, security);
    b.session_root = a.session_root / "second";
    b.cache_root = b.session_root / "hydrate";
    b.recovery_marker_file = b.session_root / "recovery.marker";
    std::filesystem::create_directories(b.cache_root);
    std::wstring error;
    if (!Require(MountManifestSession(*fixture.coordinator, b.args, b, error), "two volumes: the second one opens")) return false;
    b.tx_manager = std::make_unique<apfsaccess::rw::TransactionManager>(L"Conservative");
    b.tx_manager->SetVolumeIdentity(L"two-volumes-second");
    b.tx_manager->SetJournalPath((b.session_root / "accepted.wal").wstring());
    b.payload_spool_volume_identity = "two-volumes-second";
    b.payload_spool = std::make_unique<apfsaccess::rw::PayloadSpool>(apfsaccess::rw::PayloadSpool::Options{
        b.session_root / "payload-spool", b.payload_spool_volume_identity, 1024 * 1024});
    b.metadata_store->SetFilePayloadRangeProvider([&b](const auto& path, auto id, auto offset, auto bytes) {
        return ReadHydratedPayloadRangeForPath(&b, path, id, offset, bytes); });
    if (!MergeCommittedInodeStateIntoNodeIndex(&b)) return false;
    a.container_session_contexts = b.container_session_contexts = {&a, &b};
    ShareMutationGate({&a, &b});
    ScopeExit apart{[&] {
        b.metadata_store->SetFilePayloadRangeProvider({});
        a.container_session_contexts.clear();
        b.container_session_contexts.clear();
    }};

    constexpr int kFiles = 40;
    std::atomic<int> failed{0};
    auto fs_a = BuildFileSystem(&a), fs_b = BuildFileSystem(&b);
    const auto copy = [&](FSP_FILE_SYSTEM& fs, std::uint8_t seed) {
        for (int i = 0; i < kFiles; ++i)
            if (!SaveSmallFile(fs, L"\\copy" + std::to_wstring(i), BuildPatternPayloadForTest(3000 + i * 131, static_cast<std::uint8_t>(seed + i)))) ++failed;
    };
    std::thread other([&] { copy(fs_b, 100); });
    copy(fs_a, 1);
    other.join();
    if (!Require(failed == 0 && CB_Flush(&fs_a, nullptr, nullptr) == STATUS_SUCCESS && CB_Flush(&fs_b, nullptr, nullptr) == STATUS_SUCCESS &&
            !a.write_degraded && !b.write_degraded, "two volumes: every write on both is accepted and saved")) return false;
    auto volume = fixture.volume;
    for (const auto& [oid, seed] : {std::pair{101, 1}, std::pair{102, 100}})
    {
        volume.volume_object_id = oid;
        apfsaccess::rw::MetadataStore fresh(volume);
        if (!Require(fresh.LoadCanonicalState(), "two volumes: the drive opens again")) return false;
        for (int i = 0; i < kFiles; ++i)
        {
            const auto expected = BuildPatternPayloadForTest(3000 + i * 131, static_cast<std::uint8_t>(seed + i));
            std::vector<std::byte> actual;
            if (!Require(fresh.ReadCommittedFileRange(L"\\copy" + std::to_wstring(i), 0, expected.size() + 1, actual) &&
                    actual == expected, "two volumes: each file is on its own volume with its own contents")) return false;
        }
    }
    return true;
}

bool TestWriteThatDoesNotFitIsRefusedAlone()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    c.payload_spool = std::make_unique<apfsaccess::rw::PayloadSpool>(apfsaccess::rw::PayloadSpool::Options{
        c.session_root / "small-spool", c.payload_spool_volume_identity, 1024 * 1024});
    PVOID handle = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    ULONG done = 99;
    auto large = BuildPatternPayloadForTest(2 * 1024 * 1024, 7);
    const auto little = BuildPatternPayloadForTest(5000, 9);
    if (!Require(SaveSmallFile(fs, L"\\before", little), "full store: a small file is accepted") ||
        !Require(CB_Create(&fs, const_cast<PWSTR>(L"\\large"), FILE_NON_DIRECTORY_FILE, FILE_WRITE_DATA,
            FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &handle, &info) == STATUS_SUCCESS, "full store: the large file is made")) return false;
    const auto status = CB_Write(&fs, handle, large.data(), 0, static_cast<ULONG>(large.size()), FALSE, FALSE, &done, &info);
    CB_Cleanup(&fs, handle, const_cast<PWSTR>(L"\\large"), 0);
    CB_Close(&fs, handle);
    if (!Require(status == STATUS_DISK_FULL && done == 0 && !c.write_degraded, "full store: only this write is refused") ||
        !Require(SaveSmallFile(fs, L"\\after", little) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded,
            "full store: the next file is accepted and saved")) return false;
    apfsaccess::rw::MetadataStore fresh(fixture.volume);
    if (!Require(fresh.LoadCanonicalState(), "full store: the drive opens again")) return false;
    for (const auto* path : {L"\\before", L"\\after"})
    {
        std::vector<std::byte> actual;
        if (!Require(fresh.ReadCommittedFileRange(path, 0, 6000, actual) && actual == little, "full store: both files are right")) return false;
    }
    const auto empty = fresh.LookupCommittedInodeByPath(L"\\large");
    return Require(empty && empty->logical_size == 0, "full store: the refused file has no contents");
}
