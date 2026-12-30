#pragma once

#include "UnlinkOutcome.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apfsaccess::rw
{
struct WalReadLimits
{
    std::uint64_t bytes = UINT64_MAX;
    std::size_t records = SIZE_MAX;
};

class WriteAheadLog
{
public:
    static constexpr std::size_t PayloadHashSize = 32;
    static constexpr std::size_t MaxInlinePayloadBytes = 1024u * 1024u;
    static constexpr std::size_t MaxExtendedAttributePayloadBytes = MaxInlinePayloadBytes;
    static constexpr std::size_t MaxExtendedAttributeNameBytes = 821;

    enum class OperationKind : std::uint32_t
    {
        CreateFile = 1,
        CreateDirectory = 2,
        Write = 3,
        SetFileSize = 4,
        Rename = 5,
        Delete = 6,
        SetBasicInfo = 7,
        SetSymbolicLinkTarget = 8,
        RemoveSymbolicLinkTarget = 9,
        SetExtendedAttribute = 10,
        RemoveExtendedAttribute = 11,
        SetInodeMetadata = 12,
        SetAllocationSize = 13,
        RestoreDirectoryFromSymbolicLink = 14,
        RewriteCompressedContent = 15,
        // 16, 21, 22 and 23 belonged to file operations no release could write, 24 to the repair tool of 1.0.7; never reuse them.
        RenameVolume = 17,
        CreateSnapshot = 18,
        DeleteSnapshot = 19,
        SetVolumeQuotaReserve = 20,
        TransactionMarker = 100,
        CompactionIndex = 101,
        DurabilityWatermark = 102,
    };

    enum class RecordState : std::uint32_t
    {
        Prepared = 1,
        ApfsApplied = 2,
        Checkpointed = 3,
        Cleaned = 4,
        Accepted = 5,
        PublishArmed = 6,
        CleanupArmed = 7,
    };

    enum class ReadStatus
    {
        Ok,
        IoError,
        Corrupt,
        ChecksumMismatch,
        VersionMismatch,
        VolumeMismatch,
        ResourceLimit,
    };

    enum class AppendResult
    {
        Succeeded,
        RejectedBeforeWrite,
        BytesMayHavePersisted,
    };

    enum class CompactionResult
    {
        Succeeded,
        RejectedBeforeWrite,
        BytesMayHavePersisted,
    };

    using FaultInjectionHook = std::function<bool(std::string_view stage)>;

    struct Options
    {
        std::filesystem::path path;
        std::string volume_identity;
        std::uint64_t max_bytes = 64ull * 1024ull * 1024ull;
    };

    struct Record
    {
        std::string volume_identity;
        std::uint64_t transaction_id = 0;
        std::uint64_t sequence = 0;
        OperationKind operation = OperationKind::Write;
        RecordState state = RecordState::Prepared;
        // Accepted transaction markers store their required preimage checkpoint XID here.
        std::uint64_t object_id = 0;
        std::uint64_t parent_object_id = 0;
        std::uint64_t payload_spool_id = 0;
        std::uint64_t payload_offset = 0;
        std::uint64_t payload_length = 0;
        std::uint64_t logical_offset = 0;
        std::uint64_t logical_length = 0;
        std::uint64_t flags = 0;
        std::array<std::uint8_t, PayloadHashSize> payload_sha256{};
        std::vector<std::byte> inline_payload;
        std::string path_utf8;
        std::string secondary_path_utf8;
        std::optional<UnlinkOutcome> unlink_outcome;
    };

    struct ReadResult
    {
        ReadStatus status = ReadStatus::Ok;
        bool recovered_torn_tail = false;
        std::vector<Record> records;
    };

    struct Counters
    {
        std::uint64_t append_handle_open_count = 0;
        std::uint64_t append_handle_flush_count = 0;
    };

    explicit WriteAheadLog(Options options);
    ~WriteAheadLog();

    WriteAheadLog(const WriteAheadLog&) = delete;
    WriteAheadLog& operator=(const WriteAheadLog&) = delete;

    void Reconfigure(Options options);

    // Ensures only the exclusive writer lease (named-pipe mutual exclusion).
    // Reads, validates, opens handles, reseeds and mutates nothing else.
    [[nodiscard]] bool AcquireWriterLeaseOnly() const { return EnsureWriterLease(); }
    [[nodiscard]] bool AcquireExclusiveWriterLease() const;
    [[nodiscard]] bool Append(const Record& record, bool durable_flush = true) const;
    [[nodiscard]] bool AppendBatch(const std::vector<Record>& records, bool durable_flush = true) const;
    [[nodiscard]] AppendResult AppendWithResult(
        const Record& record,
        bool durable_flush = true,
        std::uint64_t expected_writer_generation = 0) const;
    [[nodiscard]] AppendResult AppendBatchWithResult(
        const std::vector<Record>& records,
        bool durable_flush = true,
        std::uint64_t expected_writer_generation = 0,
        bool hold = false) const;
    [[nodiscard]] bool FlushPendingAppends() const;
    // A batch that names bytes outside the journal may be held in memory, so that several of them share
    // one flush of those bytes. The journal calls `flush_payload` before it writes a held batch, and writes
    // all of them before anything else is appended, flushed, read or compacted.
    void SetPayloadFlush(std::function<bool()> flush_payload) { if (!flush_payload_) flush_payload_ = std::move(flush_payload); }
    [[nodiscard]] bool WriteHeld() const;
    [[nodiscard]] std::optional<std::uint64_t> KnownBytes() const noexcept
    { return append_handle_size_known_ ? std::optional(append_handle_size_ + held_.size()) : std::nullopt; }
    [[nodiscard]] bool Compact(std::uint64_t minimum_sequence_to_keep) const;
    // At a clean end: without the helper files of the last compaction the journal is one file that can be copied.
    bool RemoveCompactionLeftovers() const;
    [[nodiscard]] CompactionResult CompactWithResult(
        std::uint64_t minimum_sequence_to_keep,
        std::uint64_t expected_writer_generation = 0) const;
    [[nodiscard]] ReadResult ReadAll() const;
    [[nodiscard]] ReadResult ReadAllWithExclusiveWriterLease(WalReadLimits limits = {}) const;

    [[nodiscard]] static ReadResult ReadAll(
        const std::filesystem::path& path,
        const std::string& expected_volume_identity);
    // One volume has one writer on the whole PC. Test programs that run side by side use the same
    // made-up volumes, so each run sets a scope of its own before it opens a journal.
    static void SetWriterLeaseScopeForTest(std::string scope);
    [[nodiscard]] static std::vector<std::uint8_t> EncodeForTest(
        const Record& record,
        std::uint16_t version_override = 0);
    [[nodiscard]] static bool InlinePayloadIsConsistent(const Record& record);
    [[nodiscard]] static bool InodeMetadataMutationIsConsistent(const Record& record);
    [[nodiscard]] static bool AllocationSizeMutationIsConsistent(const Record& record);
    [[nodiscard]] static bool DirectoryRestoreMutationIsConsistent(const Record& record);
    [[nodiscard]] static bool SnapshotIntentIsConsistent(const Record& record);
    [[nodiscard]] static bool VolumeRenameIsConsistent(const Record& record);
    [[nodiscard]] static bool VolumeQuotaReserveIsConsistent(const Record& record);
    [[nodiscard]] static bool CompressionRewriteIsConsistent(const Record& record);
    [[nodiscard]] static bool ExtendedAttributeMutationIsConsistent(const Record& record);
    [[nodiscard]] static bool UnlinkOutcomeIsConsistent(const Record& record);
    [[nodiscard]] Counters SnapshotCounters() const;
    [[nodiscard]] bool HasExclusiveWriterLease() const;
    [[nodiscard]] std::uint64_t ExclusiveWriterLeaseGeneration() const;
    // The same answer without opening files again: the open journal denies everyone else writing,
    // renaming and deleting it, so the full check is made once for each time it is opened.
    [[nodiscard]] std::uint64_t HeldAppendLeaseGeneration() const;
    [[nodiscard]] std::uint64_t ValidatedAppendLeaseGeneration() const;
    void SetFaultInjectionHook(FaultInjectionHook hook);

private:
    friend class TransactionManager;
    enum class EncodedAppendResult
    {
        Succeeded,
        RejectedBeforeWrite,
        BytesMayHavePersisted,
    };

    [[nodiscard]] bool EnsureAppendHandle(
        bool resolve_compaction_intent = true,
        bool allow_create = true) const;
    [[nodiscard]] bool EnsureWriterLease() const;
    [[nodiscard]] bool CloseAppendFileHandle() const noexcept;
    [[nodiscard]] bool CloseWriterLeaseHandle() const noexcept;
    [[nodiscard]] bool CloseAppendHandle() const noexcept;
    [[nodiscard]] bool PersistCompactionIntent(
        std::uint32_t volume_serial,
        std::uint64_t file_id,
        RecordState state = RecordState::Prepared,
        std::uint64_t replacement_file_id = 0,
        bool* bytes_may_have_persisted = nullptr,
        bool namespace_durable = false) const;
    [[nodiscard]] bool ReadLatestCompactionIntent(
        void* intent_handle,
        std::uint32_t intent_volume_serial,
        std::uint64_t intent_file_id,
        Record& latest_intent) const;
    [[nodiscard]] bool DeleteRetainedCompactionTemp(
        std::uint32_t volume_serial,
        std::uint64_t replacement_file_id) const;
    [[nodiscard]] bool CleanupPreIntentCompactionOrphans() const;
    [[nodiscard]] bool DeleteCompletedCompactionPredecessorTombstone(
        std::uint32_t volume_serial,
        std::uint64_t predecessor_file_id) const;
    [[nodiscard]] bool ClearCompletedCompactionIntentForNewCompaction() const;
    [[nodiscard]] bool RestoreMissingCanonicalForPublishArmedIntent() const;
    [[nodiscard]] bool ResolvePendingCompactionIntent() const;
    [[nodiscard]] bool ClearCompactionIntent(
        const Record& intent,
        std::uint32_t intent_volume_serial,
        std::uint64_t intent_file_id) const;
    [[nodiscard]] bool TruncateAppendHandle(std::uint64_t complete_prefix_bytes) const;
    [[nodiscard]] bool FlushAppendHandle() const;
    [[nodiscard]] EncodedAppendResult AppendEncoded(const std::vector<std::uint8_t>& encoded) const;
    void RegisterPath();
    void UnregisterPath() noexcept;
    [[nodiscard]] static bool TryTransferRegisteredHandlesForPath(
        const std::filesystem::path& path,
        const WriteAheadLog* successor);
    [[nodiscard]] static ReadResult ReadAllInternal(
        const std::filesystem::path& path,
        const std::string& expected_volume_identity,
        bool repair_torn_tail,
        std::uint64_t* complete_prefix_bytes,
        WalReadLimits limits = {});

    Options options_;
    mutable void* append_handle_ = nullptr;
    mutable void* writer_lease_handle_ = nullptr;
    mutable std::wstring writer_lease_name_;
    mutable std::uint64_t append_handle_size_ = 0;
    mutable bool append_handle_size_known_ = false;
    static constexpr std::size_t kMaxHeldBatches = 16;
    mutable std::vector<std::uint8_t> held_;
    mutable std::size_t held_batches_ = 0;
    std::function<bool()> flush_payload_;
    mutable std::uint64_t append_handle_open_count_ = 0;
    mutable std::uint64_t validated_open_count_ = 0; // 0: not checked since it was opened
    mutable std::uint64_t append_handle_flush_count_ = 0;
    mutable std::uint64_t writer_lease_generation_ = 0;
    FaultInjectionHook fault_injection_hook_;
    std::wstring registered_path_;
};
} // namespace apfsaccess::rw
