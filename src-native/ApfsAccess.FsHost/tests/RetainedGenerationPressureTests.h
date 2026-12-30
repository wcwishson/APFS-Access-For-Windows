#pragma once

// Include after the canonical mount-context fixtures in FsHostSemanticsTests.cpp.
namespace RetainedGenerationPressureTests
{
using Store = apfsaccess::rw::MetadataStore;
using Tx = apfsaccess::rw::TransactionManager;
using Spool = apfsaccess::rw::PayloadSpool;
using Wal = apfsaccess::rw::WriteAheadLog;
constexpr std::uint64_t Block = 4096;

struct Batch
{
    std::wstring path;
    std::vector<std::byte> payload;
    Store::PayloadIdentity identity;
    Spool::AppendResult reference;
    std::uint64_t preimage = 0, accepted = 0;
};

bool Accept(MountContext& c, Batch& batch, bool create)
{
    batch.preimage = c.metadata_store->CheckpointXid().value_or(0);
    if (!Require(c.tx_manager->Begin(), "W09 begin accepted batch")) return false;
    Tx::MutationIntent intent;
    intent.path = batch.path;
    Store::MutationRequest request;
    request.path = batch.path;
    if (create)
    {
        request.operation = Store::MutationOperation::CreateFile;
        const auto status = c.metadata_store->StageMutation(request, &batch.identity);
        if (!Require(status == Store::MutationStatus::Applied, "W09 stage new file")) return false;
        intent.kind = Tx::MutationKind::CreateFile;
        intent.object_id = batch.identity.object_id; intent.generation = batch.identity.generation;
        if (!Require(c.tx_manager->RecordMutation(intent), "W09 record new file")) return false;
    }
    request.operation = Store::MutationOperation::Write; request.length = batch.payload.size();
    if (!Require(c.metadata_store->StageMutation(request, &batch.identity) == Store::MutationStatus::Applied,
            "W09 stage payload write")) return false;
    intent.kind = Tx::MutationKind::Write;
    intent.object_id = batch.identity.object_id; intent.generation = batch.identity.generation;
    intent.wal_sequence = c.tx_manager->NextMutationSequence();
    if (!c.payload_spool->Append({c.payload_spool_volume_identity, intent.object_id, intent.generation,
            0, intent.wal_sequence, batch.payload}, &batch.reference)) return Require(false, "W09 append original spool");
    intent.length = intent.payload_length = batch.reference.payload_length;
    intent.payload_spool_offset = batch.reference.spool_offset;
    intent.payload_checksum = batch.reference.payload_sha256;
    c.pending_native_writes = true;
    if (!Require(c.tx_manager->RecordMutation(intent), "W09 record payload reference") ||
        !Require(c.payload_spool->FlushDirtyState(), "W09 make original spool durable") ||
        !Require(AcceptStagedByHand(c, L"W09PressureAccept", &batch.accepted),
            "W09 accept original source checkpoint")) return false;
    return true;
}

bool CheckReference(MountContext& c, const Batch& batch)
{
    Spool::PersistedRangeReference reference{c.payload_spool_volume_identity,
        batch.identity.object_id, batch.identity.generation, 0, batch.reference.payload_length,
        batch.reference.spool_offset, batch.reference.wal_sequence, batch.reference.payload_sha256};
    std::vector<std::byte> bytes;
    std::vector<Tx::AcceptedTransaction> transactions;
    if (!c.tx_manager->LoadAcceptedTransactionsSinceCleanup(transactions)) return false;
    const auto transaction = std::find_if(transactions.begin(), transactions.end(), [&](const auto& tx) {
        return tx.accepted_sequence == batch.accepted;
    });
    if (transaction == transactions.end()) return false;
    const auto write = std::find_if(transaction->mutations.begin(), transaction->mutations.end(), [](const auto& m) {
        return m.operation == Wal::OperationKind::Write;
    });
    return Require(transaction->preimage_checkpoint_xid == batch.preimage && write != transaction->mutations.end() &&
        write->object_id == reference.object_id && write->parent_object_id == reference.generation &&
        write->sequence == reference.wal_sequence && write->payload_offset == reference.spool_offset &&
        write->payload_length == reference.payload_length && write->payload_sha256 == reference.payload_sha256 &&
        write->inline_payload.empty() && c.payload_spool->ReadPersistedRange(reference, bytes) && bytes == batch.payload,
        "W09 original WAL generation, sequence, immutable spool offset and SHA256 remain exact");
}

bool CheckFile(Store& store, const Batch& batch)
{
    const auto inode = store.LookupCommittedInodeByPath(batch.path);
    std::vector<std::byte> bytes;
    return Require(inode && inode->object_id == batch.identity.object_id &&
        inode->private_id == batch.identity.object_id &&
        inode->logical_size == batch.payload.size() &&
        store.ReadCommittedFileRange(batch.path, 0, batch.payload.size() + 1, bytes) && bytes == batch.payload,
        "W09 canonical payload, EOF and inode identity match the accepted batch");
}

bool CheckHistory(const std::filesystem::path& image, const std::vector<std::byte>& original,
    std::uint64_t preimage, bool capture, std::vector<std::uint64_t>& protected_blocks)
{
    using namespace apfsaccess::catalog;
    using namespace apfsaccess::rw;
    HeldFileSource source(image.string());
    std::string error;
    const auto current = LoadAppleCheckpointView(source, 0, source.SizeBytes(), error);
    std::vector<AppleRecoveryCheckpointView> history;
    if (!Require(current && LoadAppleRecoveryCheckpoints(source, *current, {preimage}, history, error) && !history.empty(),
            ("W09 authoritative retained ownership and queue continuity: " + error).c_str())) return false;
    const auto old = std::find_if(history.begin(), history.end(), [&](const auto& h) {
        return h.checkpoint.container.superblock.xid == preimage;
    });
    if (!Require(old != history.end() && !old->payload_extents.empty(),
            "W09 historical payload ownership is nonempty")) return false;
    if (capture)
    {
        protected_blocks = old->metadata_blocks;
        for (const auto& extent : old->payload_extents)
            for (std::uint64_t i = 0; i < extent.block_count; ++i) protected_blocks.push_back(extent.physical_block + i);
    }
    for (const auto block : protected_blocks)
    {
        std::vector<std::byte> bytes;
        if (!Require(block < original.size() / Block && source.Read(block * Block, Block, bytes) &&
                std::equal(bytes.begin(), bytes.end(), original.begin() + block * Block),
                "W09 all retained metadata and payload blocks remain byte-identical")) return false;
    }
    return true;
}

// Starts again on what the last run left, through a new session; the app holds a writable image alone.
bool Reopen(DirectorySymlinkFixture& fixture, bool exclusive)
{
    auto& old = *fixture.context;
    const auto args = old.args;
    const auto root = old.session_root;
    const auto cache = old.cache_root;
    StopDeferredCommitWorker(&old);
    fixture.context.reset();
    fixture.coordinator.reset();
    fixture.context = std::make_unique<MountContext>();
    auto& c = *fixture.context;
    c.args = args; c.native_write_enabled = true;
    c.session_root = root; c.cache_root = cache; c.recovery_marker_file = root / "recovery.marker";
    c.owned_metadata_store = std::make_unique<Store>(fixture.volume);
    c.metadata_store = c.owned_metadata_store.get();
    c.tx_manager = std::make_unique<Tx>(L"Conservative");
    c.tx_journal_file = root / "accepted.wal";
    std::string journal_error;
    if (!Require(OpenTestJournal(*c.tx_manager, c.tx_journal_file.wstring(),
            L"directory-symlink-volume", journal_error),
            ("W09 original startup journal preserves evidence: " + journal_error).c_str())) return false;
    c.payload_spool_volume_identity = "directory-symlink-volume";
    c.payload_spool = std::make_unique<Spool>(Spool::Options{
        root / "payload-spool", c.payload_spool_volume_identity, 1024 * 1024});
    return Require(UseContainerSession(c, true, exclusive), "W09 the drive opens again");
}

void CloseSession(MountContext& c)
{
    c.metadata_store = nullptr;
    c.container_coordinator = nullptr;
    c.test_session_owner.reset();
}

bool Run(bool missing_receipt = false)
{
    DirectorySymlinkFixture fixture(true);
    auto spec = TwoProjectableVolumeStore();
    spec.volumes.resize(1); spec.authoritative_checkpoint = true; spec.dual_checkpoint = false; spec.xid = 20;
    spec.block_count = 256; spec.authoritative_checkpoint_ring_blocks = 16;
    spec.authoritative_internal_pool_blocks = 32; spec.authoritative_main_free_blocks = 80;
    if (!Require(WriteFileBytes(fixture.image.path, apfsaccess::testfixture::BuildStoreImage(spec)) &&
            fixture.Initialize(true), "W09 canonical low-space mount context initializes")) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 64;
    c.metadata_store->SetFilePayloadRangeProvider([&c](const auto&, auto identity, auto offset, auto destination) {
        std::size_t covered = 0;
        return c.payload_spool->ReadFullyCoveredRange({c.payload_spool_volume_identity, identity.object_id,
            identity.generation, offset, destination}, covered) && covered == destination.size();
    });
    Batch bystander{L"\\bystander", BuildPatternPayloadForTest(3 * Block + 17, 0x35)};
    Batch target{L"\\target", BuildPatternPayloadForTest(4 * Block + 29, 0x57)};
    const auto publish_clean = [&](Batch& batch) {
        if (!Accept(c, batch, true)) return false;
        const auto status = CommitNativeMutationsBestEffort(&c, L"W09Seed");
        std::fwprintf(stderr, L"[W09] seed=%ls status=%lx stage=%hs reason=%ls detail=%ls\n", batch.path.c_str(),
            static_cast<unsigned long>(status), c.metadata_store->LastCommitStage().c_str(),
            c.metadata_store->LastCommitFailureReason().c_str(), c.metadata_store->LastCommitFailureDetail().c_str());
        return NT_SUCCESS(status) && FinalizeMutationJournalBestEffort(&c, L"W09Seed");
    };
    if (!Require(publish_clean(bystander) && publish_clean(target), "W09 real accepted seed files publish and clean")) return false;
    // Move the next data publication to the end so the retained batch crosses zero.
    for (unsigned i = 0; i < 5 && c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock.xp_data_next < 13; ++i)
    {
        Batch warm{L"\\warm-" + std::to_wstring(i), BuildPatternPayloadForTest(7, 0x62)};
        if (!Require(publish_clean(warm), "W09 clean warmup positions the genuine checkpoint ring")) return false;
    }
    const auto original = ReadFileBytes(fixture.image.path);
    const auto source_xid = c.metadata_store->CheckpointXid().value_or(0);
    const auto data_next = c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock.xp_data_next;
    const auto desc_next = c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock.xp_desc_next;
    auto retained = std::make_unique<Store>(fixture.volume);
    if (!Require(retained->PrepareNativeWritePath(), "W09 retained canonical reader pins the original payload plan")) return false;
    Batch changed{target.path, BuildPatternPayloadForTest(target.payload.size(), 0xa7)};
    if (!Accept(c, changed, false)) return false;
    if (!Require(NT_SUCCESS(CommitNativeMutationsBestEffort(&c, L"W09Wrap")),
            "W09 accepted overwrite publishes with its original preimage retained")) return false;
    if (!missing_receipt && !Require(c.tx_manager->MarkApfsDurableThrough(changed.accepted),
            "W09 persist the verified publication receipt while retaining its original journal and pin")) return false;
    bool data_wrapped = c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock.xp_data_next < data_next;
    bool desc_wrapped = c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock.xp_desc_next < desc_next;
    std::vector<std::uint64_t> protected_blocks;
    if (!CheckHistory(fixture.image.path, original, source_xid, true, protected_blocks) ||
        !CheckReference(c, changed) || !CheckFile(*retained, target) || !CheckFile(*c.metadata_store, bystander)) return false;

    std::vector<Batch> batches{changed};
    bool blocked = false;
    for (unsigned i = 0; i < 8; ++i)
    {
        Batch next{L"\\pending-" + std::to_wstring(i), BuildPatternPayloadForTest(Block + 31, 0x71 + i)};
        if (!Require(Accept(c, next, true), "W09 later accepted generation retains its own payload reference")) return false;
        const auto before = ReadFileBytes(fixture.image.path);
        const auto wal = ReadFileBytes(c.session_root / "accepted.wal");
        const auto spool = ReadFileBytes(c.payload_spool->SpoolFilePath());
        const auto marks = c.tx_manager->Watermarks();
        const auto previous = c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock;
        const auto result = CommitNativeMutationsBestEffort(&c, L"W09PinnedPressure");
        std::fwprintf(stderr, L"[W09] next=%u status=%lx xid=%llu free=%llu detail=%ls\n", i,
            static_cast<unsigned long>(result), c.metadata_store->CheckpointXid().value_or(0),
            c.metadata_store->FreeSizeBytes().value_or(0) / Block, c.metadata_store->LastCommitFailureDetail().c_str());
        batches.push_back(next);
        if (result == STATUS_MEDIA_WRITE_PROTECTED)
        {
            blocked = true;
            const auto after = c.tx_manager->Watermarks();
            std::fwprintf(stderr, L"[W09] retained image=%d wal=%d spool=%d pending=%zu debt=%d marks=%llu/%llu/%llu->%llu/%llu/%llu stage=%hs reason=%ls runtime=%ls action=%ls enabled=%d degraded=%d recovery=%d\n",
                before == ReadFileBytes(fixture.image.path), wal == ReadFileBytes(c.session_root / "accepted.wal"),
                spool == ReadFileBytes(c.payload_spool->SpoolFilePath()), c.metadata_store->PendingMutationCount(),
                c.tx_manager->HasUnappliedAcceptedWork(), marks.accepted_sequence, marks.apfs_durable_sequence,
                marks.cleanup_sequence, after.accepted_sequence, after.apfs_durable_sequence, after.cleanup_sequence,
                c.metadata_store->LastCommitStage().c_str(), c.metadata_store->LastCommitFailureReason().c_str(),
                c.runtime_recovery_reason.c_str(), c.runtime_last_recovery_action.c_str(),
                c.native_write_enabled.load(), c.write_degraded.load(), c.recovery_active.load());
            if (!Require(before == ReadFileBytes(fixture.image.path) && wal == ReadFileBytes(c.session_root / "accepted.wal") &&
                    spool == ReadFileBytes(c.payload_spool->SpoolFilePath()) &&
                    c.metadata_store->PendingMutationCount() != 0 && c.tx_manager->HasUnappliedAcceptedWork() &&
                    c.tx_manager->Watermarks().accepted_sequence == marks.accepted_sequence &&
                    c.tx_manager->Watermarks().apfs_durable_sequence == marks.apfs_durable_sequence &&
                    c.tx_manager->Watermarks().cleanup_sequence == marks.cleanup_sequence &&
                    c.metadata_store->LastCommitStage() == "apple-plan-retention-blocked" &&
                    c.metadata_store->LastCommitFailureReason() == L"CheckpointRetentionExhausted" &&
                    c.runtime_recovery_reason == L"AcceptedWorkCapacityAdmissionRefused" &&
                    c.runtime_last_recovery_action == L"DowngradedAfterCapacityFailureWithJournalDebt" &&
                    !c.native_write_enabled && c.write_degraded && c.recovery_active,
                    "W09 accepted pinned-capacity debt latches recovery before image I/O and preserves original evidence")) return false;
            if (!Require(CommitNativeMutationsBestEffort(&c, L"W09LatchedRetry") == STATUS_MEDIA_WRITE_PROTECTED &&
                    before == ReadFileBytes(fixture.image.path) && wal == ReadFileBytes(c.session_root / "accepted.wal") &&
                    spool == ReadFileBytes(c.payload_spool->SpoolFilePath()) &&
                    c.metadata_store->PendingMutationCount() != 0 && c.tx_manager->HasUnappliedAcceptedWork() &&
                    c.tx_manager->Watermarks().accepted_sequence == marks.accepted_sequence &&
                    c.tx_manager->Watermarks().apfs_durable_sequence == marks.apfs_durable_sequence &&
                    c.tx_manager->Watermarks().cleanup_sequence == marks.cleanup_sequence,
                    "W09 same-owner retry cannot clear accepted retention debt or advance its receipts")) return false;
            break;
        }
        if (!Require(NT_SUCCESS(result), "W09 publication succeeds or retains accepted capacity debt")) return false;
        if (!missing_receipt && !Require(c.tx_manager->MarkApfsDurableThrough(next.accepted),
                "W09 published prefix has an actual durable receipt without cleanup")) return false;
        const auto& current = c.metadata_store->AuthoritativeAppleCheckpointView()->container.superblock;
        data_wrapped |= current.xp_data_next < previous.xp_data_next;
        desc_wrapped |= current.xp_desc_next < previous.xp_desc_next;
        // Saves the journal knows to be on the drive let go of the old state when room gets short.
        if (c.tx_manager->Watermarks().cleanup_sequence < changed.accepted &&
            !CheckHistory(fixture.image.path, original, source_xid, false, protected_blocks)) return false;
    }
    std::fprintf(stderr, "[W09] data-wrap=%d descriptor-wrap=%d batches=%zu protected-blocks=%zu\n",
        data_wrapped, desc_wrapped, batches.size(), protected_blocks.size());
    if (!missing_receipt)
    {
        for (const auto& batch : batches) if (!CheckFile(*c.metadata_store, batch)) return false;
        return Require(!blocked && batches.size() == 9 && c.tx_manager->Watermarks().cleanup_sequence >= changed.accepted &&
            c.native_write_enabled && !c.write_degraded, "W09 known saves never run out of room for the next one");
    }
    if (!Require(blocked && data_wrapped && desc_wrapped, "W09 both genuine checkpoint rings wrap under retained payload pins")) return false;
    for (const auto& batch : batches) if (!CheckReference(c, batch)) return false;
    const auto wal = ReadFileBytes(c.session_root / "accepted.wal");
    const auto spool = ReadFileBytes(c.payload_spool->SpoolFilePath());
    const auto image = ReadFileBytes(fixture.image.path);
    retained.reset();
    if (!Reopen(fixture, false)) return false;
    auto& r = *fixture.context;
    // Nothing says which of the saves arrived, so the next start changes nothing and keeps all of it.
    return Require(!RecoverForTest(r) && r.runtime_recovery_reason == L"AcceptedReplayPreimageCheckpointMismatch" &&
        image == ReadFileBytes(fixture.image.path) && wal == ReadFileBytes(r.tx_journal_file) &&
        spool == ReadFileBytes(r.payload_spool->SpoolFilePath()) && r.tx_manager->HasUnappliedAcceptedWork() &&
        !r.metadata_store->PendingMutationCount() && CheckFile(*r.metadata_store, bystander) &&
        CheckFile(*r.metadata_store, changed), "W09 unexplained saves are left exactly as they are");
}
}
