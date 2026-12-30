#pragma once
// Rename and size limit of a volume, driven through the real callback and control
// paths of two mounted volumes, with restarts in between. Included by FsHostSemanticsTests.cpp.
namespace volume_record_tests
{
struct TwoVolumes
{
    ContainerFixtureFile image{"volume-record", true};
    std::unique_ptr<apfsaccess::catalog::ContainerMountCoordinator> owner;
    std::vector<std::unique_ptr<MountContext>> sessions;
    std::filesystem::path journals = image.path.string() + ".journals";

    ~TwoVolumes() { Close(); std::error_code ec; std::filesystem::remove_all(journals, ec); }

    bool Open()
    {
        std::string error;
        std::filesystem::create_directories(journals);
        owner = apfsaccess::catalog::ContainerMountCoordinator::Open(image.path.string(), 0, error,
            apfsaccess::catalog::CatalogLoadPolicy::StrictApple, true, true);
        if (!Require(owner != nullptr, "volume record: container opens")) return false;
        for (const auto oid : {101ULL, 102ULL})
        {
            auto ctx = std::make_unique<MountContext>(); auto& c = *ctx;
            c.args = ManifestSessionArgs(image.path, oid, Utf8ToWide(owner->ContainerUuidHex()), L"record-" + std::to_wstring(oid), true);
            c.args.write_backend = L"Native"; 
            c.args.write_crash_replay_mode = L"ReplayIfSafe"; c.native_write_enabled = true;
            SeedRoot(c); std::array<std::byte, 16> security{}; SeedSecurity(c, security);
            const auto name = L"volume-record-" + std::to_wstring(oid);
            if (!Require(PrepareUnitHydrationRoot(c, name.c_str()) && ConfigureUnitRecoveryMarker(c, name.c_str()), "volume record: private folders")) return false;
            std::wstring mount_error;
            if (!Require(MountManifestSession(*owner, c.args, c, mount_error), "volume record: volume mounts")) return false;
            c.tx_manager = std::make_unique<apfsaccess::rw::TransactionManager>(L"Conservative");
            c.tx_manager->SetVolumeIdentity(L"unit-record-" + std::to_wstring(oid));
            c.tx_manager->SetJournalPath((journals / (std::to_wstring(oid) + L".wal")).wstring());
            sessions.push_back(std::move(ctx));
        }
        if (!Require(InitializeManifestCheckpointCensus(*owner, sessions, error), "volume record: startup census")) return false;
        for (auto& session : sessions)
            if (session->tx_manager->HasUnappliedAcceptedWork() &&
                !Require(ArmRecoveryMarkerForPendingWriteAheadLog(*session, true) && RecoverForTest(*session),
                    "volume record: accepted work replays at start")) return false;
        return true;
    }
    void Close()
    {
        std::error_code ec;
        for (auto& session : sessions)
        {
            StopDeferredCommitWorker(session.get()); session->tx_manager.reset();
            std::filesystem::remove(session->recovery_marker_file, ec); std::filesystem::remove_all(session->session_root, ec);
        }
        if (owner) (void)owner->DrainAndStop(std::chrono::seconds(5));
        sessions.clear(); owner.reset();
    }
    const apfsaccess::catalog::AppleVolumeCheckpointView& Volume(std::size_t i = 0)
    { return sessions[i]->metadata_store->AuthoritativeAppleCheckpointView()->volumes.at(i); }
    std::uint64_t Unit() { return sessions[0]->metadata_store->AuthoritativeAppleCheckpointView()->container.superblock.block_size; }
    std::uint64_t Limit() { return Volume().superblock.space.quota_block_count * Unit(); }
    NTSTATUS Rename(std::wstring name)
    {
        auto fs = BuildFileSystem(sessions[0].get()); FSP_FSCTL_VOLUME_INFO info{};
        return CB_SetVolumeLabel(&fs, name.data(), &info);
    }
    ContainerControlActionResult SetLimit(std::uint64_t seen, std::uint64_t bytes)
    {
        ContainerControlRequest request; request.action = ContainerControlAction::VolumeQuota;
        request.quota_seen_bytes = seen; request.quota_bytes = bytes;
        return VolumeQuotaForControl(*sessions[0], *owner, request);
    }
};

bool RenameAndLimit()
{
    TwoVolumes v;
    if (!v.Open()) return false;
    const auto files = v.Volume().root_tree.physical_block;
    const auto sibling = v.Volume(1).superblock_object.physical_block;
    auto xid = v.owner->CheckpointXid();
    if (!Require(v.Rename(L"Holiday photos") == STATUS_SUCCESS && v.owner->CheckpointXid() == xid + 1 &&
            v.Volume().superblock.name_utf8 == "Holiday photos" && v.sessions[0]->label == L"Holiday photos" &&
            v.Volume().root_tree.physical_block == files, "volume record: a rename is one save and moves no file record")) return false;
    const auto unit = v.Unit(), used = v.Volume().superblock.space.allocated_block_count * unit, limit = used + 100 * unit;
    xid = v.owner->CheckpointXid();
    for (const auto& [seen, bytes, code] : std::vector<std::tuple<std::uint64_t, std::uint64_t, std::string>>{
            {unit, limit, "VolumeQuotaChangedMeanwhile"}, {0, 0, "VolumeQuotaUnchanged"}, {0, used - unit, "VolumeQuotaBelowUsedSpace"}})
    {
        const auto refused = v.SetLimit(seen, bytes);
        if (!Require(!refused.success && refused.code == code && v.owner->CheckpointXid() == xid, "volume record: a wrong limit is refused before any write")) return false;
    }
    const auto set = v.SetLimit(0, limit - 1);
    if (!Require(set.success && set.code == "VolumeQuotaSet" && v.Limit() == limit && !v.Volume().superblock.space.reserve_block_count,
            "volume record: limit saved, rounded up to whole blocks")) return false;
    const auto space = CaptureReportedVolumeInfo(*v.sessions[0]);
    std::string error;
    if (!Require(!space.free_size_bytes || *space.free_size_bytes <= limit, "volume record: Windows sees the limited space") ||
        !Require(v.SetLimit(limit, 0).success && !v.Limit(), "volume record: limit removed") ||
        !Require(v.owner->RefreshSessionForRecovery(102, error) && v.Volume(1).superblock_object.physical_block == sibling,
            "volume record: the other volume is not touched")) return false;
    v.Close();
    return v.Open() && Require(v.Volume().superblock.name_utf8 == "Holiday photos" && !v.Limit(), "volume record: changes survive a restart");
}

bool Interrupted()
{
    for (const bool quota : {false, true}) for (const std::string cut : {"before-apple-publish", "before-apple-checkpoint-switch", "after-apple-publish"})
    {
        TwoVolumes v;
        if (!v.Open()) return false;
        v.sessions[0]->metadata_store->SetCommitStageHook([&](std::string_view stage) { return stage != cut; });
        const auto xid = v.owner->CheckpointXid();
        const auto limit = (v.Volume().superblock.space.allocated_block_count + 50) * v.Unit();
        const bool done = quota ? v.SetLimit(0, limit).success : v.Rename(L"After the cut") == STATUS_SUCCESS;
        if (!Require(!done && v.sessions[0]->recovery_active && v.sessions[0]->tx_manager->HasUnappliedAcceptedWork(),
                "volume record: an interrupted change is not reported as done") ||
            !Require(v.SetLimit(0, limit).code == "VolumeQuotaNotWritable", "volume record: no further change until the restart")) return false;
        v.Close();
        if (!v.Open() || !Require(v.owner->CheckpointXid() == xid + 1 && !v.sessions[0]->tx_manager->HasUnappliedAcceptedWork() &&
                !v.sessions[0]->recovery_active && (quota ? v.Limit() == limit : v.Volume().superblock.name_utf8 == "After the cut"),
                "volume record: the restart finishes the change exactly once")) return false;
    }
    return true;
}

bool LimitRequests()
{
    const auto token = std::string(64, 'b'); ContainerControlRequest request; std::string error;
    const auto parse = [&](const std::string& tail) {
        return ParseContainerControlRequestContents("APFS-CONTROL/1\n" + std::string(32, 'a') + "\n" + token + "\nvolume-quota\n101\n" + tail, token, request, error); };
    bool ok = Require(parse("0\n1048576\n") && request.action == ContainerControlAction::VolumeQuota && !request.quota_seen_bytes &&
        request.quota_bytes == 1048576, "volume record: limit request");
    ok &= Require(parse("1048576\n0\n") && request.quota_seen_bytes == 1048576 && !request.quota_bytes, "volume record: limit removal request");
    for (const auto* bad : {"", "0\n", "0\n01\n", "0\n-1\n", "0\n5 \n", "0\n1\n2\n", "18446744073709551616\n0\n"})
        ok &= Require(!parse(bad), "volume record: malformed limit request refused");
    return ok;
}
}
bool TestVolumeRenameAndLimit()
{
    return volume_record_tests::LimitRequests() && volume_record_tests::RenameAndLimit() && volume_record_tests::Interrupted();
}
