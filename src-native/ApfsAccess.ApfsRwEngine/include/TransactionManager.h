#pragma once

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "WriteAheadLog.h"
#include "PayloadSpool.h"

namespace apfsaccess::rw
{
class TransactionManager
{
public:
    enum class MutationKind
    {
        CreateFile,
        CreateDirectory,
        Write,
        SetFileSize,
        Rename,
        Delete,
        SetBasicInfo,
        SetSymbolicLinkTarget,
        RemoveSymbolicLinkTarget,
        SetExtendedAttribute,
        RemoveExtendedAttribute,
        SetInodeMetadata = 12,
        // No payload; length is allocation bytes, EOF becomes min(previous EOF, length).
        SetAllocationSize = 13,
        RestoreDirectoryFromSymbolicLink = 14,
        RewriteCompressedContent = 15,
        // 16, 21, 22 and 23 are retired; see WriteAheadLog::OperationKind.
        RenameVolume = 17,
        CreateSnapshot = 18,
        DeleteSnapshot = 19,
        SetVolumeQuotaReserve = 20,
    };

    struct MutationIntent
    {
        MutationKind kind = MutationKind::Write;
        std::wstring path;
        std::wstring secondary_path;
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        std::uint64_t wal_sequence = 0;
        std::uint64_t object_id = 0;
        std::uint64_t generation = 0;
        std::uint64_t payload_spool_offset = 0;
        std::uint64_t payload_length = 0;
        std::uint64_t timestamp_utc = 0;
        std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> payload_checksum{};
        std::vector<std::byte> inline_payload;
        bool replace_if_exists = false;
        std::optional<UnlinkOutcome> unlink_outcome;
    };

    struct DurabilityWatermarks
    {
        std::uint64_t accepted_sequence = 0;
        std::uint64_t apfs_durable_sequence = 0;
        std::uint64_t cleanup_sequence = 0;
    };

    // Written to the journal just before a save's last step, the switch of the drive to checkpoint
    // `checkpoint_xid`. If the drive shows exactly that checkpoint after a power cut, every accepted
    // change up to `accepted_sequence` is on it.
    struct PublicationNote
    {
        std::uint64_t accepted_sequence = 0;
        std::uint64_t checkpoint_xid = 0;
        std::array<std::uint8_t, WriteAheadLog::PayloadHashSize> superblock_sha256{};
    };

    struct AcceptedTransaction
    {
        std::uint64_t transaction_id = 0;
        std::uint64_t accepted_sequence = 0;
        std::vector<WriteAheadLog::Record> mutations;
        std::uint64_t preimage_checkpoint_xid = 0;
    };

    enum class RetainedHistoryCoverage { NoAcceptedHistory, RetainedComplete, Unavailable };

    enum class State
    {
        Idle,
        Active,
        Committing,
        Failed,
    };

    explicit TransactionManager(std::wstring safety_level);
    bool RemoveCompactionLeftovers() const { return journal_.RemoveCompactionLeftovers(); }

    [[nodiscard]] const std::wstring& ConfiguredVolumeIdentity() const noexcept { return volume_identity_; }
    [[nodiscard]] State CurrentState() const noexcept;
    [[nodiscard]] bool Begin();
    [[nodiscard]] bool Accept(std::uint64_t preimage_checkpoint_xid = 0);
    [[nodiscard]] bool AcceptForDeferredCommit(
        std::uint64_t* accepted_sequence = nullptr,
        std::uint64_t preimage_checkpoint_xid = 0,
        bool hold = false);
    void SetPayloadFlush(std::function<bool()> flush_payload) { journal_.SetPayloadFlush(std::move(flush_payload)); }
    // Writes the records held back for a shared payload flush. A killed program no longer loses them.
    [[nodiscard]] bool WriteHeldAcceptances();
    [[nodiscard]] bool WaitForDeferredAcceptanceDurability(
        std::uint64_t accepted_sequence);
    [[nodiscard]] bool FlushDeferredAcceptanceDurabilityNow(
        std::uint64_t accepted_sequence);
    // How long the oldest accepted change has waited for the disk; zero when none does.
    [[nodiscard]] std::chrono::milliseconds OldestUnflushedAcceptanceAge() const;
    // Caller holds the journal gate. Flush the validated retained original even
    // when a readable Cleaned marker has already retired all accepted boundaries.
    // Never creates/reseeds evidence; a failed flush poisons this owner.
    void MarkDeferredAcceptanceDurabilityFailure() noexcept;
    [[nodiscard]] bool CanAddInlinePayload(std::size_t payload_bytes) const noexcept;
    [[nodiscard]] bool CanAcceptWithoutPayloadSpoolFlush() const noexcept;
    [[nodiscard]] bool CanFinalizeWithoutPayloadSpoolFlush(
        bool allow_process_local_coverage = true);
    [[nodiscard]] bool Commit(std::uint64_t preimage_checkpoint_xid = 0);
    [[nodiscard]] bool Abort();
    [[nodiscard]] bool RecordMutation(const MutationIntent& mutation);
    [[nodiscard]] bool FlushPreparedRecords();
    [[nodiscard]] bool MarkApfsDurableThrough(std::uint64_t accepted_sequence);
    [[nodiscard]] bool MarkCleanedThrough(std::uint64_t durable_sequence);
    [[nodiscard]] bool OwnsJournalForMaintenance(const std::wstring& path, const std::wstring& identity) const
    { return journal_path_ == path && volume_identity_ == identity && journal_.HasExclusiveWriterLease(); }
    // Caller holds the session journal gate. These observations cannot repair
    // or remove compaction evidence while authenticating a recovery source.
    [[nodiscard]] std::uint64_t ObservedJournalWriterLeaseGeneration() const
    { return journal_.ExclusiveWriterLeaseGeneration(); }
    [[nodiscard]] std::uint64_t ObservedJournalAppendLeaseGeneration() const
    { return journal_.ValidatedAppendLeaseGeneration(); }
    // Owner-enrolled canonical journal identity ("apfs-vol:<container>:<oid>"),
    // recorded by the session owner from catalog-resolved owner-known values.
    // The configured volume identity (recovery/legacy form) is never disturbed:
    // recovery storage keys, spool identity and legacy evidence recognition keep
    // working. First enrollment wins; remapping to a different identity refuses.
    bool EnrollCanonicalJournalIdentity(std::wstring canonical_identity);
    [[nodiscard]] const std::wstring& EnrolledCanonicalJournalIdentity() const noexcept
    { return canonical_journal_identity_; }
    [[nodiscard]] bool OwnsEnrolledCanonicalJournal(const std::wstring& path, const std::wstring& canonical) const
    {
        return !canonical.empty() && journal_path_ == path &&
            canonical_journal_identity_ == canonical && journal_.HasExclusiveWriterLease();
    }
    // Ensures this owner holds the exclusive writer lease for its configured
    // journal (idempotent). Reads, validates, reseeds and mutates nothing;
    // the gate still verifies path, identity, cleanliness and currency, and
    // the commit path opens append handles as before. Refuses while another
    // live owner holds the identity.
    bool AcquireJournalOwnership(std::string& error);
    // Read-only seeding permits a caller to retain its file fence until ownership is acquired.
    void SetJournalPath(std::wstring journal_path, bool acquire_writer_lease = true);
    // Configured at mount; read without the caller's tx lock for pressure checks.
    [[nodiscard]] const std::wstring& JournalPath() const noexcept { return journal_path_; }
    [[nodiscard]] std::uint64_t JournalMaxBytes() const noexcept { return journal_max_bytes_; }
    // How much of the journal holds work that is not on the drive yet.
    [[nodiscard]] std::uint64_t UnsavedJournalBytes();
    void SetVolumeIdentity(std::wstring volume_identity);
    [[nodiscard]] bool JournalMatchesVolumeIdentity(const std::wstring& identity) const noexcept
    { return !journal_path_.empty() && volume_identity_ == identity; }
    void SetJournalMaxBytesForTest(std::uint64_t max_bytes);
    [[nodiscard]] std::uint64_t CurrentTransactionId() const noexcept;
    [[nodiscard]] bool RetainAcceptedSequenceProof(std::uint64_t transaction_id);
    void ReleaseAcceptedSequenceProof(std::uint64_t transaction_id) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> AcceptedSequenceForTransaction(
        std::uint64_t transaction_id) const noexcept;
    [[nodiscard]] std::size_t RetainedAcceptedSequenceProofCount() const noexcept;
    [[nodiscard]] std::size_t TrackedAcceptedBoundaryCount() const noexcept;
    [[nodiscard]] static constexpr std::size_t MaxRetainedAcceptedSequenceProofs() noexcept
    {
        return 64;
    }
    // Consecutive boundaries that pin the same checkpoints share one cached run, so an
    // ordinary burst of accepted changes on one checkpoint uses a single run.
    [[nodiscard]] static constexpr std::size_t MaxCachedCheckpointPinRuns() noexcept { return 4096; }
    [[nodiscard]] static constexpr std::size_t MaxCachedCheckpointPinEntries() noexcept { return 65536; }
    [[nodiscard]] std::uint64_t NextMutationSequence() const noexcept;
    [[nodiscard]] std::uint64_t LastCommittedSequence() const noexcept;
    [[nodiscard]] DurabilityWatermarks Watermarks() const noexcept;
    // Covers all work accepted so far. Failing to write it costs nothing but the shortcut after a power cut.
    bool NotePublication(std::uint64_t checkpoint_xid,
        const std::array<std::uint8_t, WriteAheadLog::PayloadHashSize>& superblock_sha256);
    // Notes above the durable watermark, oldest first.
    [[nodiscard]] const std::vector<PublicationNote>& PublicationNotes() const noexcept { return publication_notes_; }
    [[nodiscard]] bool HasUnappliedAcceptedWork() const noexcept;
    [[nodiscard]] bool RecoveryStateValid() const noexcept;
    [[nodiscard]] bool CanClearRecoveryState() const;
    [[nodiscard]] bool LoadUnappliedAcceptedTransactions(
        std::vector<AcceptedTransaction>& transactions,
        std::string* failure_reason = nullptr);
    [[nodiscard]] bool LoadAcceptedTransactionsSinceCleanup(
        std::vector<AcceptedTransaction>& transactions,
        std::string* failure_reason = nullptr,
        WalReadLimits limits = {});
    [[nodiscard]] bool LoadRequiredCheckpointXidsSinceCleanup(
        std::vector<std::uint64_t>& checkpoint_xids,
        std::string* failure_reason = nullptr);
    // Side-effect-free management census; never acquires a writer lease,
    // creates an empty WAL, truncates a torn tail, or changes a watermark.
    [[nodiscard]] static bool InspectAcceptedTransactionsReadOnly(const std::filesystem::path& path,
        const std::string& identity, std::vector<AcceptedTransaction>& transactions,
        DurabilityWatermarks& watermarks, std::string& error);
    [[nodiscard]] std::size_t PendingMutationCount() const noexcept;
    [[nodiscard]] std::uint64_t DurableJournalAppendCount() const noexcept;
    [[nodiscard]] std::uint64_t DurableJournalAppendMicroseconds() const noexcept;
    [[nodiscard]] std::uint64_t DurableJournalAppendMaxMicroseconds() const noexcept;
    [[nodiscard]] std::uint64_t DeferredWalGroupFlushCount() const noexcept;
    [[nodiscard]] std::uint64_t JournalAppendHandleOpenCount() const;
    [[nodiscard]] std::uint64_t JournalAppendHandleFlushCount() const;
    [[nodiscard]] std::uint64_t FinalizationCoverageCacheHitCount() const noexcept;
    [[nodiscard]] std::uint64_t FinalizationCoverageWalScanCount() const noexcept;
    [[nodiscard]] std::uint64_t FinalizationCoverageWalScanMicroseconds() const noexcept;
    [[nodiscard]] static std::string WideToUtf8(const std::wstring& value);
    void SetJournalFaultInjectionHook(WriteAheadLog::FaultInjectionHook hook);
    void InvalidateJournalReadCacheForTest() noexcept;

    // Fault-injection hook used by the planned deterministic crash harness.
    void SetFaultInjectionHook(std::function<void(const std::string& stage)> hook);
    void NotifyStage(const std::string& stage);

private:
    bool CollectAcceptedTransactions(const std::vector<WriteAheadLog::Record>& records,
        bool include_checkpointed_transactions, std::vector<AcceptedTransaction>& transactions,
        std::string* failure_reason);
    enum class FinalizationCoverageTrust
    {
        Unknown,
        Trusted,
        Poisoned,
    };

    [[nodiscard]] bool PersistTransactionBatchLocked(
        const wchar_t* outcome,
        bool durable_flush = true,
        std::uint64_t preimage_checkpoint_xid = 0,
        bool hold = false);
    [[nodiscard]] bool AppendWatermarkLocked(
        WriteAheadLog::RecordState state,
        std::uint64_t target_sequence);
    [[nodiscard]] bool AppendWalRecordWithCleanup(WriteAheadLog::Record& record, bool durable_flush, std::uint64_t first_sequence_to_keep);
    [[nodiscard]] bool AppendPreparedMutationLocked(MutationIntent& mutation);
    [[nodiscard]] WriteAheadLog::Record BuildTransactionMarkerLocked(
        const wchar_t* outcome,
        const std::string& volume_identity,
        std::uint64_t preimage_checkpoint_xid) const;
    [[nodiscard]] bool IsAcceptedBoundary(std::uint64_t sequence) const noexcept;
    [[nodiscard]] std::uint64_t SafeCompactionFloor(std::uint64_t preferred_floor) const noexcept;
    void ObserveDurableJournalAppend(std::uint64_t elapsed_microseconds) noexcept;
    [[nodiscard]] bool LoadAcceptedTransactionsAfter(
        bool include_checkpointed_transactions,
        std::vector<AcceptedTransaction>& transactions,
        std::string* failure_reason,
        WalReadLimits limits = {});
    void ConfigureJournal();
    [[nodiscard]] bool SeedIdsFromExistingJournal(bool acquire_writer_lease);
    [[nodiscard]] bool SeedIdsFromJournalRecords(
        const std::vector<WriteAheadLog::Record>& records,
        std::uint64_t writer_generation);
    [[nodiscard]] bool JournalStateMatchesWriterLease() const;
    [[nodiscard]] bool EnsureDeferredAcceptanceDurability(
        std::uint64_t accepted_sequence,
        bool coalesce);
    void ClearBufferedPreparedRecords() noexcept;
    void InvalidateFinalizationCoverage(bool poison) noexcept;
    void PruneAcceptedBoundariesThrough(std::uint64_t cleanup_sequence) noexcept;
    void InvalidateCheckpointPinCensus() noexcept;
    void AdvanceCheckpointPinCensusGeneration(std::uint64_t before, std::uint64_t after, bool compacted) noexcept;
    void CacheAcceptedCheckpointPins(std::uint64_t sequence, std::vector<std::uint64_t> pins);
    void SeedCheckpointPinCensus(const std::vector<WriteAheadLog::Record>& records, std::uint64_t writer_generation);

    struct AcceptedSequenceProof
    {
        std::uint64_t accepted_sequence = 0;
        std::size_t retain_count = 0;
    };

    std::wstring safety_level_;
    State state_ = State::Idle;
    std::function<void(const std::string& stage)> fault_hook_;
    std::wstring journal_path_;
    std::wstring volume_identity_;
    std::wstring canonical_journal_identity_;
    WriteAheadLog journal_;
    std::uint64_t journal_max_bytes_ = 64ull * 1024ull * 1024ull;
    std::uint64_t journal_saved_bytes_ = 0;
    std::uint64_t next_transaction_id_ = 1;
    std::uint64_t next_sequence_ = 1;
    std::uint64_t last_committed_sequence_ = 0;
    std::uint64_t highest_checkpointed_marker_sequence_ = 0;
    DurabilityWatermarks watermarks_{};
    std::vector<PublicationNote> publication_notes_;
    bool recovery_state_valid_ = true;
    std::uint64_t current_transaction_id_ = 0;
    std::uint64_t durable_journal_append_count_ = 0;
    std::uint64_t durable_journal_append_microseconds_ = 0;
    std::uint64_t durable_journal_append_max_microseconds_ = 0;
    mutable std::mutex deferred_wal_state_mutex_;
    std::condition_variable deferred_wal_state_cv_;
    std::mutex deferred_wal_append_mutex_;
    std::uint64_t deferred_wal_pending_sequence_ = 0;
    std::uint64_t deferred_wal_durable_sequence_ = 0;
    std::chrono::steady_clock::time_point deferred_wal_oldest_unflushed_{};
    std::uint64_t deferred_wal_group_flush_count_ = 0;
    std::uint64_t deferred_wal_group_flush_microseconds_ = 0;
    bool deferred_wal_flush_in_progress_ = false;
    // Durability waiters inside EnsureDeferredAcceptanceDurability, and how many
    // more flushes keep the group-commit window after waiters last overlapped.
    std::uint32_t deferred_wal_waiters_ = 0;
    std::uint32_t deferred_wal_window_credit_ = 0;
    bool deferred_wal_flush_failed_ = false;
    std::unordered_set<std::uint64_t> accepted_boundaries_;
    std::unordered_set<std::uint64_t> accepted_boundaries_requiring_payload_spool_flush_;
    mutable FinalizationCoverageTrust finalization_coverage_trust_ = FinalizationCoverageTrust::Unknown;
    mutable std::uint64_t finalization_coverage_writer_generation_ = 0;
    std::uint64_t journal_state_writer_generation_ = 0;
    mutable std::uint64_t finalization_coverage_cache_hit_count_ = 0;
    mutable std::uint64_t finalization_coverage_wal_scan_count_ = 0;
    mutable std::uint64_t finalization_coverage_wal_scan_microseconds_ = 0;
    bool journal_append_ambiguous_ = false;
    bool current_transaction_requires_payload_spool_flush_ = false;
    std::vector<MutationIntent> pending_mutations_;
    std::vector<WriteAheadLog::Record> buffered_prepared_records_;
    // Avoid rescanning every prepared record for each small-write admission check.
    std::size_t buffered_inline_payload_bytes_ = 0;
    bool buffered_prepared_records_have_empty_write_payload_ = false;
    bool buffered_prepared_records_have_incomplete_inline_payload_ = false;
    std::unordered_map<std::uint64_t, AcceptedSequenceProof> accepted_transaction_sequences_;
    // Only unresolved boundary XIDs, never mutation or inline payload copies.
    struct CheckpointPinRun
    {
        std::vector<std::uint64_t> sequences; // Accepted boundaries, ascending.
        std::vector<std::uint64_t> pins;      // Sorted and unique.
    };
    std::deque<CheckpointPinRun> accepted_checkpoint_pins_;
    std::size_t cached_checkpoint_pin_boundaries_ = 0;
    std::size_t cached_checkpoint_pin_entries_ = 0;
    std::uint64_t checkpoint_pin_census_writer_generation_ = 0;
    bool checkpoint_pin_census_trusted_ = false;
};
} // namespace apfsaccess::rw
