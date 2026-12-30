#pragma once

#include "ApfsFormat.h"
#include "ApfsTransactionWriter.h"
#include "BlockDevice.h"
#include "ExtentAllocator.h"
#include "UnlinkOutcome.h"
#include "WriteAheadLog.h"
#include "ApfsSnapshotStore.h"

#include <atomic>
#include <cstdint>
#include <cstddef>
#include <array>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace apfsaccess::catalog { class ContainerMountCoordinator; }

namespace apfsaccess::rw
{
struct AppleVolumeReplayBoundary;
class TransactionManager;
class PayloadSpool;
struct AppleCheckpointPublicationPlan;
struct NativeApfsVolumeProjection;
class MetadataStore
{
    friend class catalog::ContainerMountCoordinator;
    struct PreparedAppleMetadataPlan;
    struct RawAttributeReadPlan;
    struct CompressionReadSnapshot;
public:
    enum class NodeType : std::uint8_t
    {
        RegularFile,
        Directory,
        SymbolicLink,
        Fifo,
        Socket,
        CharacterDevice,
        BlockDevice,
    };

    enum class MutationStatus
    {
        Applied,
        NotReady,
        InvalidRequest,
        AllocationFailed,
        UnsupportedOperation,
        CapacityBlocked,
    };

    enum class CommitStatus
    {
        Committed,
        NothingToCommit,
        NotReady,
        NotWritable,
        AllocationFailed,
        InvariantFailed,
        PersistFailed,
        FlushFailed,
        RetentionBlocked,
        CapacityBlocked,
    };

    enum class MutationOperation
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
        SetAllocationSize = 13,
        RestoreDirectoryFromSymbolicLink = 14,
        RewriteCompressedContent = 15,
        RenameVolume = 17,
        SetVolumeQuotaReserve = 20,
    };

    enum class NativeWriteCommitModel
    {
        ScaffoldCheckpoint,
        CanonicalApfsCheckpoint,
    };

    enum class NativeWriteValidationState
    {
        Scaffold,
        CanonicalImageValidated,
        HardwarePilotValidated,
        CrossOsValidated,
        Stable,
    };

    struct InodeRecord;

    struct MutationRequest
    {
        MutationOperation operation = MutationOperation::Write;
        std::wstring path;
        std::wstring secondary_path;
        std::uint64_t offset = 0;
        std::uint64_t length = 0;
        bool replace_if_exists = false;
        std::uint64_t timestamp_utc = 0;
        // When populated by accepted-WAL replay, these fields bind the
        // mutation to the object incarnation recorded before acceptance.
        // Ordinary foreground requests leave them zero and retain the
        // existing path-based staging behavior.
        std::uint64_t object_id = 0;
        std::uint64_t generation = 0;
        std::optional<UnlinkOutcome> expected_unlink_outcome;
        std::vector<std::byte> inline_payload;
        // Process-local callback bytes used to bind a manifest write after
        // metadata staging. This is never serialized as metadata or WAL
        // payload; the prepublication hook consumes it into the payload spool.
        std::vector<std::byte> deferred_payload;
        bool deferred_payload_bound = false;
        bool operator==(const MutationRequest&) const = default;
    };

    // The changes waiting for the next save, in order, with an index: finding one file's
    // changes costs the same however many files are waiting. Path keys are built when a
    // change is added, so reading the list never modifies it.
    class PendingMutationList
    {
    public:
        struct Keys { std::wstring path, secondary; };

        [[nodiscard]] auto begin() const noexcept { return requests_.begin(); }
        [[nodiscard]] auto end() const noexcept { return requests_.end(); }
        [[nodiscard]] auto rbegin() const noexcept { return requests_.rbegin(); }
        [[nodiscard]] auto rend() const noexcept { return requests_.rend(); }
        [[nodiscard]] bool empty() const noexcept { return requests_.empty(); }
        [[nodiscard]] std::size_t size() const noexcept { return requests_.size(); }
        [[nodiscard]] const MutationRequest& front() const { return requests_.front(); }
        [[nodiscard]] const MutationRequest& back() const { return requests_.back(); }
        [[nodiscard]] const MutationRequest& operator[](std::size_t index) const { return requests_[index]; }
        [[nodiscard]] const Keys& KeysOf(std::size_t index) const { return keys_[index]; }
        // Positions, in order, of the changes that name this path (as either path) or object.
        [[nodiscard]] const std::vector<std::size_t>& WithPath(const std::wstring& key) const;
        [[nodiscard]] const std::vector<std::size_t>& WithObject(std::uint64_t object_id) const;
        [[nodiscard]] bool Has(MutationOperation operation) const
        { return counts_.at(static_cast<std::size_t>(operation)) != 0; }
        [[nodiscard]] bool AllOrdinary() const noexcept;
        // The most bytes these changes can need: each file counts at its largest size so far.
        [[nodiscard]] std::uint64_t ContentBytes() const noexcept { return content_bytes_; }

        void Add(MutationRequest request, Keys keys);
        void Replace(std::size_t index, MutationRequest request, Keys keys);
        void Remove(std::size_t index);
        void Truncate(std::size_t count);
        void BindLast(std::uint64_t object_id, std::uint64_t generation);
        void NoteContent(const InodeRecord& inode);
        void Clear() { *this = {}; }

    private:
        void Link(std::size_t index);
        void UnlinkFrom(std::size_t first);

        std::deque<MutationRequest> requests_;
        std::deque<Keys> keys_;
        std::unordered_map<std::wstring, std::vector<std::size_t>> by_path_;
        std::unordered_map<std::uint64_t, std::vector<std::size_t>> by_object_;
        std::unordered_map<std::uint64_t, std::uint64_t> content_by_object_;
        std::uint64_t content_bytes_ = 0;
        std::array<std::size_t, 32> counts_{};
    };

    struct ObjectMapUpdate
    {
        std::uint64_t object_id = 0;
        std::uint64_t physical_address = 0;
        std::uint64_t logical_size = 0;
        std::uint64_t xid = 0;
        bool operator==(const ObjectMapUpdate&) const = default;
    };

    struct InodeRecord
    {
        std::uint64_t object_id = 0;
        std::uint64_t parent_object_id = 0;
        std::wstring name;
        std::wstring full_path;
        bool is_directory = false;
        std::uint64_t logical_size = 0;
        std::uint64_t data_physical_address = 0;
        std::uint64_t xid = 0;
        std::uint64_t timestamp_utc = 0;
        // Original APFS bytes. Empty only for legacy/private fixtures and root.
        std::string name_utf8;
        std::uint64_t private_id = 0;
        std::uint64_t create_time_utc = 0;
        std::uint64_t modification_time_utc = 0;
        std::uint64_t change_time_utc = 0;
        std::uint64_t access_time_utc = 0;
        std::uint64_t internal_flags = 0;
        std::uint32_t link_count = 1;
        std::uint32_t directory_entry_count = 0;
        std::uint32_t default_protection_class = 0;
        std::uint32_t write_generation = 0;
        std::uint32_t bsd_flags = 0;
        std::uint32_t owner = 0;
        std::uint32_t group = 0;
        std::uint16_t mode = 0;
        std::uint16_t reserved_pad = 0;
        NodeType node_type = NodeType::RegularFile;
        std::string symlink_target_utf8;
        // Native data-stream allocation; absent only in legacy/private fixtures.
        std::optional<std::uint64_t> allocation_size;
        // Native proof for directory/symlink kind changes; recheck live children.
        bool directory_symlink_metadata_safe = false;
        bool operator==(const InodeRecord&) const = default;
    };

    // The files as the next save will write them. Remembers which may differ from the last save, so
    // a save looks at those alone. A change of a file's directory entries counts as well.
    class WorkingInodes
    {
    public:
        using Map = std::unordered_map<std::uint64_t, InodeRecord>;

        operator const Map&() const noexcept { return map_; }
        [[nodiscard]] auto begin() const noexcept { return map_.begin(); }
        [[nodiscard]] auto end() const noexcept { return map_.end(); }
        [[nodiscard]] auto find(std::uint64_t id) const { return map_.find(id); }
        [[nodiscard]] const InodeRecord& at(std::uint64_t id) const { return map_.at(id); }
        [[nodiscard]] bool contains(std::uint64_t id) const { return map_.contains(id); }
        [[nodiscard]] std::size_t size() const noexcept { return map_.size(); }
        [[nodiscard]] bool empty() const noexcept { return map_.empty(); }

        InodeRecord& Edit(std::uint64_t id) { touched_.insert(id); return map_[id]; }
        void erase(std::uint64_t id) { touched_.insert(id); map_.erase(id); }
        void Touch(std::uint64_t id) { touched_.insert(id); }
        void clear() { map_.clear(); touched_.clear(); known_ = false; }
        // A state that is not the last save: what differs is unknown.
        void Replace(Map map) { map_ = std::move(map); touched_.clear(); known_ = false; }
        void StartFrom(const Map& committed) { map_ = committed; Settle(); }
        void Settle() { touched_.clear(); known_ = true; }
        void SetGeneration(std::uint64_t xid) { for (auto& [_, inode] : map_) inode.xid = xid; }
        // Null: unknown, compare everything.
        [[nodiscard]] const std::unordered_set<std::uint64_t>* Touched() const noexcept { return known_ ? &touched_ : nullptr; }

    private:
        Map map_;
        std::unordered_set<std::uint64_t> touched_;
        bool known_ = false;
    };

    struct CommittedInodeChange
    {
        std::uint64_t object_id = 0;
        std::wstring previous_path;
        std::optional<InodeRecord> current;
    };

    struct PayloadIdentity
    {
        std::uint64_t object_id = 0;
        std::uint64_t generation = 0;
    };

    struct DirectoryLink
    {
        std::uint64_t parent_object_id = 0;
        std::wstring entry_name;
        std::uint64_t child_object_id = 0;
        std::uint64_t xid = 0;
        std::string entry_name_utf8;
        std::uint64_t sibling_id = 0;
        std::uint64_t date_added = 0;
        std::uint16_t flags = 0;
        bool operator==(const DirectoryLink&) const = default;
    };

    using SpacemanAllocation = ExtentAllocator::Extent;

    struct FileExtent
    {
        std::uint64_t logical_offset = 0;
        std::uint64_t physical_address = 0;
        std::uint64_t bytes = 0;
        bool operator==(const FileExtent&) const = default;
    };

    // A committed read plan owns the metadata needed for a device read. The
    // common single-extent shape stays inline; fragmented files retain a
    // lifetime-stable immutable extent snapshot so the caller can release the
    // metadata lock before I/O without copying on every read.
    struct CommittedFileReadPlan
    {
        std::uint64_t object_id = 0;
        std::uint64_t logical_size = 0;
        std::uint64_t data_physical_address = 0;
        FileExtent single_extent{};
        bool has_single_extent = false;
        std::shared_ptr<const std::vector<FileExtent>> extents_snapshot;
        // Compression evidence, NOT a read capability or a mutation authorization.
        // Kept true even when the bounded decoder can serve this representation.
        bool unsupported_content_transform = false;
        std::shared_ptr<const CompressionReadSnapshot> compression_snapshot;
        // No I/O: means a stable candidate is captured, not that its bytes have
        // passed decoding. Call ReadCommittedFileRangeFromPlan even at EOF.
        [[nodiscard]] bool HasCompressionReadCandidate() const noexcept
        { return compression_snapshot != nullptr; }
    };

    struct FileMutationExtents
    {
        std::vector<FileExtent> file_extents;
        std::vector<SpacemanAllocation> allocations;
    };

    struct VolumeContext
    {
        std::wstring device_path;
        std::wstring volume_name;
        bool allow_raw_physical_write = false;
        // Explicit operator opt-in for canonical-commit writes to one admitted
        // raw APFS store range (deny-write shared open, GPT disk GUID plus APFS
        // partition containment binding, container-range write clamp, and NXSB
        // identity revalidation). Default-closed; test-only overrides never
        // enable this path.
        bool allow_raw_device_canonical_commit = false;
        bool integrity_check_on_mount = true;
        std::wstring crash_replay_mode = L"FailClosed";
        std::uint64_t device_offset_bytes = 0;
        // Explicitly selected APFS volume object ID (catalog-resolved). Zero
        // preserves legacy behavior; native projection sites fail closed on 0.
        std::uint64_t volume_object_id = 0;
        // A sibling volume may legitimately advance the shared container XID
        // while this volume's own persisted state remains unchanged.
        bool shared_container_session = false;
        // Exact identity for shared-container recovery records.
        std::string container_uuid_hex;
        std::string volume_uuid_hex;
        // Selected APSB name-policy bits; case-insensitive until a catalog supplies them.
        std::uint64_t incompatible_features = catalog::kIncompatCaseInsensitive;
    };

    explicit MetadataStore(VolumeContext context);
    static void VerifyAdoptedChangesForTest() { verify_adopted_changes_for_test_ = true; }
    // Shares an externally owned raw-device lease (container sessions). A
    // null lease falls back to a private device opened from the context.
    explicit MetadataStore(
        VolumeContext context, std::shared_ptr<BlockDevice> device);

    [[nodiscard]] const VolumeContext& Context() const noexcept;
    [[nodiscard]] const BlockDevice& Device() const noexcept;
    [[nodiscard]] bool LoadContainerState();
    [[nodiscard]] bool LoadVolumeState();
    [[nodiscard]] bool LoadCanonicalState();
    [[nodiscard]] bool LoadContainerSuperblocks();
    [[nodiscard]] bool LoadObjectMap();
    // `changed`: after a save, the only files whose places can be new.
    [[nodiscard]] bool LoadSpacemanState(const std::unordered_set<std::uint64_t>* changed = nullptr);
    [[nodiscard]] bool IsContainerLoaded() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> BlockSizeBytes() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> TotalBlocks() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> TotalSizeBytes() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> FreeSizeBytes() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t> CheckpointXid() const noexcept;
    // Changes whenever the store is explicitly re-prepared. Coordinators use
    // this to detect a retained borrowed-store reload that did not publish a
    // new checkpoint/XID.
    [[nodiscard]] std::uint64_t StateEpoch() const noexcept;
    [[nodiscard]] std::uint64_t DebugAppleTransactionPlanningCount() const noexcept;
    [[nodiscard]] const catalog::AppleCheckpointView* AuthoritativeAppleCheckpointView() const noexcept;
    [[nodiscard]] bool ValidateRequiredRecoveryCheckpoints(
        const std::vector<std::uint64_t>& checkpoint_xids, std::string& error) const;
    [[nodiscard]] bool FindAcceptedReplayBoundary(std::uint64_t accepted_preimage_xid,
        AppleVolumeReplayBoundary& boundary, std::string& error) const;
    // Read-only, bounded sole-owner ordinary-image proof from the original WAL.
    // Caller serializes all mutations on the shared device through receipt
    // handoff and retains its exclusive source observation across that handoff.
    // Reconstructs complete canonical publications using uncached source reads.

    [[nodiscard]] bool PrepareNativeWritePath();
    // After saves of other volumes in the container: this volume is as it was, the space map is not.
    // False: prepare again.
    [[nodiscard]] bool FollowOtherVolumes();
    // The same, but returns at once when the drive has not changed since the last time.
    [[nodiscard]] bool EnsureNativeWritePath() { return IsPreparedForDriveAsItIs() || PrepareNativeWritePath(); }
    // Explicit raw-device writer admission. Requires the operator opt-in flag,
    // a loaded authoritative container (for the range limit and the identity
    // revalidation tuple), and a successful exclusive GPT-bound open. Fails
    // closed with a typed reason; regular files never take this path.
    [[nodiscard]] bool AdmitRawDeviceWriter(std::string& out_error);
    // Opens one snapshot of the volume for reading: the one with this number or, when it is zero, with this
    // name. Only for a store that has loaded nothing yet; afterwards nothing can be changed through it.
    [[nodiscard]] bool OpenSnapshot(std::uint64_t xid, const std::string& name_utf8, std::string& error);
    [[nodiscard]] bool IsImmutableSnapshotView() const noexcept;
    [[nodiscard]] const std::string& SnapshotName() const noexcept { return snapshot_name_; }
    [[nodiscard]] const std::string& SnapshotVolumeName() const noexcept { return snapshot_volume_name_; }
    [[nodiscard]] bool IsNativeWriteReady() const noexcept;
    [[nodiscard]] bool SupportsFileAllocationSize() const;
    [[nodiscard]] bool IsCommitPathReady() const noexcept;
    [[nodiscard]] bool IsRecoveryRequired() const noexcept;
    // Copies the newest container superblock to block zero, as macOS does on a clean eject. Other
    // APFS tools read a stale block zero as a drive that was unplugged while in use.
    [[nodiscard]] bool RefreshCheckpointAnchor(std::string& error);
    [[nodiscard]] std::wstring RecoveryReason() const;
    [[nodiscard]] std::wstring LastIntegrityFailureReason() const;
    [[nodiscard]] std::optional<std::uint64_t> LastIntegrityFailureObjectId() const noexcept;
    [[nodiscard]] std::wstring LastMutationFailureReason() const;
    // Call before staging callback companion metadata; performs no mutation or WAL acceptance.
    [[nodiscard]] MutationStatus PreflightNativeSparseMutation(
        const MutationRequest& request, std::uint64_t* allocation = nullptr) const;
    // Evaluates a proposed mutation using the normal undo log, then restores
    // all staged state. No payload provider, WAL or device write is invoked.
    [[nodiscard]] MutationStatus PreflightNativeCapacityMutation(const MutationRequest& request,
        const std::vector<std::uint64_t>& required_checkpoint_xids = {});
    static constexpr std::size_t MaximumCapacityPreviewRequests = 8;
    [[nodiscard]] MutationStatus PreflightNativeCapacityMutations(std::span<const MutationRequest> requests,
        const std::vector<std::uint64_t>& required_checkpoint_xids = {});
    [[nodiscard]] std::vector<MutationRequest> DebugSnapshotPendingMutations() const
        { return {pending_mutations_.begin(), pending_mutations_.end()}; }
    [[nodiscard]] CommitStatus CheckPendingAppleCapacity(
        const std::vector<std::uint64_t>& required_checkpoint_xids = {});
    [[nodiscard]] MutationStatus StageMutation(
        const MutationRequest& request,
        PayloadIdentity* out_staged_payload_identity = nullptr,
        std::optional<UnlinkOutcome>* out_unlink_outcome = nullptr);
    [[nodiscard]] MutationStatus ApplyMutation(
        const MutationRequest& request,
        PayloadIdentity* out_staged_payload_identity = nullptr,
        std::optional<UnlinkOutcome>* out_unlink_outcome = nullptr);
    [[nodiscard]] CommitStatus CommitTransaction(
        const std::vector<std::uint64_t>& required_checkpoint_xids = {});
    // RetentionBlocked performs no device I/O and preserves pending mutations,
    // identities, working state and payload bindings for an exact pinned retry.
    [[nodiscard]] CommitStatus CommitCanonicalTransaction(
        const std::vector<std::uint64_t>& required_checkpoint_xids = {});
    [[nodiscard]] CommitStatus CommitPendingMutations(
        const std::vector<std::uint64_t>& required_checkpoint_xids = {});
    [[nodiscard]] bool ReplayOrRecover();
    [[nodiscard]] bool VerifyIntegrity(bool graph_checked = false) const;
    [[nodiscard]] bool IsPreparedForDriveAsItIs() const;
    [[nodiscard]] bool IsCanonicalCommitReady() const noexcept;
    [[nodiscard]] bool IsProductionCanonicalPathActive() const noexcept;
    [[nodiscard]] std::wstring LastCanonicalGateFailure() const;
    [[nodiscard]] std::string LastCommitStage() const;
    [[nodiscard]] std::wstring LastCommitFailureReason() const;
    [[nodiscard]] std::wstring LastCommitFailureDetail() const;
    [[nodiscard]] std::optional<std::uint64_t> LastCommitFailureObjectId() const noexcept;
    [[nodiscard]] std::string LastReplayStage() const;
    [[nodiscard]] std::string LastCommitBlobMagic() const;
    [[nodiscard]] std::string PerformanceJson() const;
    [[nodiscard]] NativeWriteCommitModel ActiveCommitModel() const noexcept;
    [[nodiscard]] NativeWriteValidationState ValidationState() const noexcept;
    [[nodiscard]] std::size_t PendingMutationCount() const noexcept;
    [[nodiscard]] bool PendingMutationsAreContentWritesOnly() const noexcept;
    // Metadata serialization required. This proves the pending shape, not WAL durability.
    [[nodiscard]] std::optional<PayloadIdentity> PendingWriteTimestampIdentity(
        const std::wstring& path, std::uint64_t object_id) const;
    struct FreshFileCohort
    {
        std::wstring path;
        PayloadIdentity identity{};
        std::uint64_t source_checkpoint = 0;
        std::vector<MutationRequest> initial_attributes;
    };
    // Shape proof only. The caller must separately prove durable acceptance and pins.
    [[nodiscard]] bool PendingFreshFileCohortMatches(const FreshFileCohort& cohort) const;
    // A new file whose every byte waits in the journal's storage: it can be read by number alone.
    [[nodiscard]] bool PendingFreshFileIsFullyWritten(const FreshFileCohort& cohort) const;
    // What a file holds once its waiting changes are saved, found by its number alone: names may already be ahead.
    // Metadata serialization required. False when a written part is missing; never zeros in its place.
    [[nodiscard]] bool ReadPendingFileRange(const PayloadIdentity& identity, bool only_new_files,
        std::uint64_t offset, std::span<std::byte> destination,
        const std::function<bool(std::uint64_t, std::span<std::byte>)>& read_written_range) const;
    [[nodiscard]] bool PendingMutationsAreDeletesOnly() const noexcept;
    [[nodiscard]] bool PendingMutationsCanContinueDeferredClose() const;
    [[nodiscard]] std::size_t PendingObjectMapUpdateCount() const noexcept;
    // Management must not discard direct allocator reservations during reload.
    // Conservatively includes any working free-list/cursor divergence.
    [[nodiscard]] bool HasUncommittedAllocatorState() const noexcept {
        return working_next_ephemeral_extent_ != next_ephemeral_extent_ ||
            working_spaceman_free_extents_ != committed_spaceman_free_extents_;
    }
    [[nodiscard]] std::size_t PendingAllocationCount() const noexcept;
    [[nodiscard]] std::size_t PendingSpacemanAllocationIndexCount() const noexcept;
    [[nodiscard]] std::size_t PendingDeallocationCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingBasicInfoCoalescePathFallbackCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingSetFileSizeCoalescePathFallbackCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingPayloadRenamePathScanCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingPayloadDeletePathScanCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingPayloadSummaryPathScanCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingObjectMapUpdateScanCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingCloseDelaySummaryRebuildCount() const noexcept;
    [[nodiscard]] std::uint64_t WorkingFreeExtentSanitizeCount() const noexcept;
    [[nodiscard]] std::size_t PendingPayloadObjectSummaryCount() const noexcept;
    [[nodiscard]] std::uint64_t PendingPayloadByteEstimate() const;
    // 2.0 amortized deferred-capacity admission (coordinator only): true when
    // every pending mutation from index `first` on is an ordinary file
    // operation, and an upper bound on the content bytes the pending set can
    // allocate at publication.
    [[nodiscard]] bool PendingMutationsAreOrdinarySince(std::size_t first) const noexcept;
    // The operations the amortized admission budget covers (see above).
    [[nodiscard]] static bool IsOrdinaryCapacityOperation(MutationOperation operation) noexcept;
    [[nodiscard]] std::uint64_t PendingContentBytesUpperBound() const;
    // True when a pending mutation other than a timestamp update names this
    // path (as source or target) or has pending payload for this object.
    [[nodiscard]] bool PendingMutationsTouchContent(const std::wstring& path, std::uint64_t object_id) const;
    // Exact block need (payload plus metadata) measured by the last capacity
    // dry run that planned a plain volume transaction; nullopt otherwise.
    [[nodiscard]] std::optional<std::uint64_t> LastCapacityPlanBlocks() const noexcept { return last_capacity_plan_blocks_; }
    [[nodiscard]] std::uint64_t PendingPayloadDirtyByteEstimate() const noexcept;
    // Files that were made longer in advance, as copies do, and whose end is not written yet.
    struct UnwrittenEnd { std::wstring path; std::uint64_t object_id = 0, written = 0, size = 0; };
    [[nodiscard]] std::vector<UnwrittenEnd> UnwrittenEnds(std::uint64_t at_least) const;
    [[nodiscard]] std::optional<std::uint64_t> LastCommittedXid() const noexcept;
    [[nodiscard]] std::size_t CommittedObjectCount() const noexcept;
    [[nodiscard]] std::size_t CommittedAllocationCount() const noexcept;
    [[nodiscard]] std::size_t CommittedFreeExtentCount() const noexcept;
    [[nodiscard]] bool PendingMutationsCanDelayClose() const;
    [[nodiscard]] std::size_t CommittedInodeCount() const noexcept;
    [[nodiscard]] std::optional<InodeRecord> LookupCommittedInodeByPath(const std::wstring& path) const;
    [[nodiscard]] std::optional<InodeRecord> LookupCommittedInodeByObjectId(std::uint64_t object_id) const;
    [[nodiscard]] std::optional<InodeRecord> LookupWorkingInodeByObjectId(std::uint64_t object_id) const;
    [[nodiscard]] std::optional<AppleXattrRecord> LookupCommittedExtendedAttribute(
        std::uint64_t object_id, const std::string& name_utf8) const;
    [[nodiscard]] std::optional<AppleXattrRecord> LookupWorkingExtendedAttribute(
        std::uint64_t object_id, const std::string& name_utf8) const;
    [[nodiscard]] std::vector<AppleXattrRecord> SnapshotWorkingExtendedAttributes(
        std::uint64_t object_id) const;
    [[nodiscard]] bool ReadCommittedExtendedAttributeRange(
        std::uint64_t object_id, const std::string& name_utf8, std::uint64_t offset,
        std::span<std::byte> destination, std::size_t& out_bytes_read) const;
    [[nodiscard]] std::optional<DirectoryLink> LookupCommittedDirectoryLinkByPath(const std::wstring& path) const;
    [[nodiscard]] std::optional<std::vector<InodeRecord>> SnapshotCommittedDirectoryChildInodes(std::uint64_t parent_object_id) const;
    [[nodiscard]] std::vector<InodeRecord> SnapshotCommittedInodes() const;
    [[nodiscard]] std::vector<CommittedInodeChange> SnapshotLastCommittedInodeChanges() const;
    [[nodiscard]] std::vector<CommittedInodeChange> TakeLastCommittedInodeChanges();
    [[nodiscard]] bool SetCommittedReadExtents(std::uint64_t object_id, std::vector<FileExtent> extents);
    [[nodiscard]] std::size_t DebugWorkingDirectoryChildCount(std::uint64_t parent_object_id) const;
    [[nodiscard]] std::size_t DebugWorkingDirectoryDescendantCount(std::uint64_t parent_object_id) const;
    [[nodiscard]] std::uint64_t DebugWorkingDirectoryChildLinearScanCount() const noexcept;
    [[nodiscard]] std::size_t DebugWorkingInodeCount() const noexcept;
    [[nodiscard]] std::optional<InodeRecord> LookupWorkingInodeByPath(const std::wstring& path) const;
    [[nodiscard]] std::optional<std::uint64_t> LookupWorkingAllocationByObjectId(std::uint64_t object_id,
        std::uint64_t* xid = nullptr) const noexcept
    {
        const auto found = working_inodes_.find(object_id);
        if (found == working_inodes_.end()) return std::nullopt;
        if (xid) *xid = found->second.xid;
        return found->second.allocation_size;
    }
    [[nodiscard]] std::optional<InodeRecord> DebugLookupWorkingInodeByPath(const std::wstring& path) const;
    // Everything not saved yet, to tell whether a step left it untouched.
    struct PendingState
    {
        std::uint64_t checkpoint_xid = 0;
        std::vector<ObjectMapUpdate> object_map_updates;
        std::vector<SpacemanAllocation> allocations;
        std::vector<SpacemanAllocation> deallocations;
        std::unordered_map<std::uint64_t, std::optional<InodeRecord>> inodes;
        std::unordered_map<std::uint64_t, std::vector<DirectoryLink>> links;
        bool operator==(const PendingState&) const = default;
    };
    [[nodiscard]] PendingState CapturePendingState() const;
    [[nodiscard]] const std::vector<SpacemanAllocation>& PendingAllocations() const noexcept { return pending_spaceman_allocations_; }
    [[nodiscard]] const std::vector<SpacemanAllocation>& PendingDeallocations() const noexcept { return pending_spaceman_deallocations_; }
    [[nodiscard]] std::optional<PayloadIdentity> LookupWorkingPayloadIdentityByPath(const std::wstring& path) const;
    // The FsHost already owns the normalized, case-folded working path key for
    // open nodes. Avoid rebuilding it during dirty-read identity probes.
    [[nodiscard]] std::optional<PayloadIdentity> LookupWorkingPayloadIdentityByCanonicalPathKey(
        const std::wstring& canonical_path_key) const;
    [[nodiscard]] std::size_t DebugWorkingFreeExtentCount() const noexcept;
    [[nodiscard]] std::uint64_t DebugWorkingFreeExtentTotalBytes() const noexcept;
    [[nodiscard]] bool ReadCommittedFileRange(
        const std::wstring& path,
        std::uint64_t offset,
        std::size_t bytes_to_read,
        std::vector<std::byte>& out_payload) const;
    [[nodiscard]] bool ReadCommittedFileRangeInto(
        const std::wstring& path,
        std::uint64_t offset,
        std::size_t bytes_to_read,
        std::byte* destination,
        std::size_t destination_size,
        std::size_t& out_bytes_read) const;
    // The FsHost already holds a normalized, case-folded path key for open
    // nodes. Avoid rebuilding that key on every dirty small-file read.
    [[nodiscard]] bool ReadCommittedFileRangeIntoCanonicalPathKey(
        const std::wstring& canonical_path_key,
        const std::wstring& trace_path,
        std::uint64_t offset,
        std::size_t bytes_to_read,
        std::byte* destination,
        std::size_t destination_size,
        std::size_t& out_bytes_read) const;
    [[nodiscard]] std::optional<CommittedFileReadPlan> SnapshotCommittedFileReadPlan(
        const std::wstring& canonical_path_key, std::uint64_t object_id = 0) const;
    // Mutation guard only, including compression formats supported for reads.
    // Call under the same metadata serialization as lookup/staging.
    [[nodiscard]] bool HasUnsupportedContentTransform(std::uint64_t object_id) const;
    // Read-only preparation. Journal this exact request before staging/acceptance.
    // All calls and the ensuing transaction require the host's exclusive read gate.
    // A bounded Open admission check; source identity and all data are revalidated at mutation.
    [[nodiscard]] bool HasSupportedCompressionRewriteHeader(std::uint64_t object_id, std::uint64_t logical_size) const;
    [[nodiscard]] bool PrepareCompressionRewrite(const std::wstring& path, MutationRequest& out) const;
    [[nodiscard]] static bool CompressionRewriteFromWal(const WriteAheadLog::Record& record, MutationRequest& out);
    // Use with the originating, still-open store. Compressed plans validate
    // before EOF, preserve the destination on failure, and report zero bytes.
    // A candidate can still fail for unsupported/corrupt input or policy limits;
    // never fall back to default extents or a host payload after such failure.
    [[nodiscard]] bool ReadCommittedFileRangeFromPlan(
        const CommittedFileReadPlan& plan,
        const std::wstring& trace_path,
        std::uint64_t offset,
        std::size_t bytes_to_read,
        std::byte* destination,
        std::size_t destination_size,
        std::size_t& out_bytes_read) const;
    [[nodiscard]] bool WritePreparedFileRange(
        const std::wstring& path,
        std::uint64_t offset,
        std::span<const std::byte> payload);
    void SetCommitStageHook(
        std::function<bool(std::string_view stage)> hook,
        bool require_strict_verification = true);
    // Told which checkpoint is about to become the drive's current one, right before the switch.
    using PublicationNoteHook = std::function<void(std::uint64_t checkpoint_xid,
        const std::array<std::uint8_t, 32>& superblock_sha256)>;
    void SetPublicationNoteHook(PublicationNoteHook hook) { publication_note_hook_ = std::move(hook); }

    // For a caller that saves while it holds both locks. Until the switch to the new state a save only
    // fills free blocks and changes nothing in memory, so others may read meanwhile. Whoever changes
    // this store has to hold a further lock that the caller keeps. Null pointers end the permission.
    void LetOthersReadWhileSaving(std::shared_mutex* gate, std::mutex* store) { read_gate_ = gate; read_store_ = store; }
    // Whether that exact checkpoint is the drive's current one, or one that the current one was built on.
    [[nodiscard]] bool CheckpointWasPublished(std::uint64_t checkpoint_xid,
        const std::array<std::uint8_t, 32>& superblock_sha256) const;
    void SetAfterUnlinkHookForTests(std::function<bool()> hook)
    {
        after_unlink_hook_for_tests_ = std::move(hook);
    }
    void SetSparsePreflightHookForTests(std::function<void()> hook)
    {
        sparse_preflight_hook_for_tests_ = std::move(hook);
    }
    void SetSparseResizePublicationHookForTests(std::function<void()> hook)
    {
        sparse_resize_publication_hook_for_tests_ = std::move(hook);
    }
    void SetFilePayloadProvider(
        std::function<std::optional<std::vector<std::byte>>(const std::wstring& path, std::uint64_t logical_size)> provider);
    void SetFilePayloadRangeProvider(
        std::function<bool(
            const std::wstring& path,
            PayloadIdentity identity,
            std::uint64_t offset,
            std::span<std::byte> destination)> provider);

    // Used by tests to take space away by hand.
    [[nodiscard]] std::optional<std::uint64_t> AllocateExtent(std::uint64_t bytes);
    [[nodiscard]] bool FreeExtent(std::uint64_t physical_address, std::uint64_t bytes);
    [[nodiscard]] bool FreeExtent(
        std::uint64_t physical_address,
        std::uint64_t bytes,
        ExtentAllocator::AddFreeExtentUndo* undo);

private:
    [[nodiscard]] bool FreshFileCohortHistoryMatches(const FreshFileCohort& cohort, bool for_payload) const;
    friend struct NativeCheckpointHandoffTestAccess;
    [[nodiscard]] bool LoadVolumeState(const catalog::RandomAccessSource& source);
    [[nodiscard]] bool LoadContainerSuperblocks(const catalog::RandomAccessSource& source);
    // Only the container's own header; what is in memory of the volume stays.
    [[nodiscard]] bool ReadContainerHeader(const catalog::RandomAccessSource& source);
    void ForgetVolumeState();
    void ForgetPendingChanges();
    [[nodiscard]] bool LoadObjectMap(const catalog::RandomAccessSource* source,
        const catalog::AppleCheckpointView* fresh_checkpoint,
        std::optional<BlockDevice::StableImageIdentity> image_identity = {},
        std::string raw_identity = {});
    [[nodiscard]] std::shared_ptr<const RawAttributeReadPlan> SnapshotRawAttributeReadPlan(
        std::uint64_t object_id, const std::string& name_utf8) const;
    [[nodiscard]] bool ReadRawAttributeRange(const RawAttributeReadPlan& plan,
        std::uint64_t offset, std::span<std::byte> destination, std::size_t& out_bytes_read) const;
    [[nodiscard]] bool DecodeCommittedCompressionRange(const CommittedFileReadPlan& plan,
        std::uint64_t offset, std::size_t bytes_to_read, std::vector<std::byte>& output) const;
    [[nodiscard]] bool IsResourceForkOwnerSupported(
        std::uint64_t object_id, bool allow_deleted = false) const;
    [[nodiscard]] bool IsContentIndependentAttributeForOwner(
        const AppleXattrRecord& attribute, bool allow_deleted = false) const;
    struct PerfCounter
    {
        std::atomic<std::uint64_t> count{0};
        std::atomic<std::uint64_t> total_us{0};
        std::atomic<std::uint64_t> max_us{0};
        std::atomic<std::uint64_t> last_us{0};

        void Observe(std::uint64_t elapsed_us) noexcept;
    };
    struct PreparedPayloadRange
    {
        std::uint64_t offset = 0;
        std::uint64_t bytes = 0;
    };
    struct PayloadRangeByteDelta
    {
        std::uint64_t added_bytes = 0;
        std::uint64_t removed_bytes = 0;
    };
    struct ScopedPerfTimer;

    [[nodiscard]] static std::uint32_t ReadLe32(const std::vector<std::byte>& buffer, std::size_t offset);
    [[nodiscard]] static std::uint64_t ReadLe64(const std::vector<std::byte>& buffer, std::size_t offset);
    [[nodiscard]] static std::uint64_t StableObjectIdFromPath(const std::wstring& path);
    [[nodiscard]] static std::wstring NormalizePath(const std::wstring& path);
    [[nodiscard]] std::wstring CanonicalPathKey(const std::wstring& normalized_path) const;
    [[nodiscard]] std::wstring CanonicalPathKeyFromPath(const std::wstring& path) const;
    [[nodiscard]] std::wstring CanonicalPathKeyFromNormalizedPath(const std::wstring& normalized_path) const;
    [[nodiscard]] std::wstring CanonicalNameKey(const std::wstring& name) const;
    [[nodiscard]] static bool IsRootPath(const std::wstring& normalized_path);
    [[nodiscard]] bool IsDescendantPath(const std::wstring& candidate_path, const std::wstring& parent_path) const;
    [[nodiscard]] static bool IsDescendantPathKey(const std::wstring& candidate_key, const std::wstring& parent_key);
    [[nodiscard]] static std::wstring ParentPath(const std::wstring& normalized_path);
    [[nodiscard]] static std::wstring LeafName(const std::wstring& normalized_path);
    [[nodiscard]] static bool IsLikelyRawDevicePath(const std::wstring& path);
    [[nodiscard]] std::uint64_t RootDirectoryObjectId() const;
    [[nodiscard]] bool CanUseAppleTransactionWriter(std::wstring* out_reason = nullptr) const;
    [[nodiscard]] CommitStatus CommitApplePendingMutations(
        const std::vector<std::uint64_t>& required_checkpoint_xids, bool capacity_only = false,
        std::shared_ptr<PreparedAppleMetadataPlan>* out_prepared = nullptr,
        std::shared_ptr<PreparedAppleMetadataPlan> prepared = {},
        bool only_changed_objects = true);
    [[nodiscard]] CommitStatus CheckPendingAppleCapacity(
        const std::vector<std::uint64_t>& required_checkpoint_xids,
        std::shared_ptr<PreparedAppleMetadataPlan>* out_prepared);
    [[nodiscard]] CommitStatus CommitCanonicalTransaction(
        const std::vector<std::uint64_t>& required_checkpoint_xids,
        std::shared_ptr<PreparedAppleMetadataPlan> prepared);
    [[nodiscard]] CommitStatus CommitPendingMutations(
        const std::vector<std::uint64_t>& required_checkpoint_xids,
        std::shared_ptr<PreparedAppleMetadataPlan> prepared);
    [[nodiscard]] MutationStatus ApplyMutationCore(const MutationRequest& request,
        PayloadIdentity* out_staged_payload_identity, std::optional<UnlinkOutcome>* out_unlink_outcome,
        bool capacity_preview, std::span<const MutationRequest> capacity_tail = {},
        const std::vector<std::uint64_t>& capacity_pins = {});
    [[nodiscard]] std::optional<std::uint64_t> ResolveObjectBlockIndex(std::uint64_t object_or_block) const;
    [[nodiscard]] bool IsReservedMetadataBlock(std::uint64_t block_index) const;
    [[nodiscard]] bool RunTouchesReservedMetadata(std::uint64_t first, std::uint64_t count) const;
    void TakeSpaceMap(const catalog::AppleSpacemanView& map);
    [[nodiscard]] bool EnsureRootState();
    [[nodiscard]] bool ValidateInodeGraphState(
        const std::unordered_map<std::uint64_t, InodeRecord>& inode_table,
        const std::unordered_map<std::wstring, std::uint64_t>& path_index,
        const std::vector<DirectoryLink>& directory_links,
        bool require_root_object
    ) const;
    void RefreshObjectIdAllocator(const std::unordered_set<std::uint64_t>* changed = nullptr);
    void SyncWorkingStateFromCommitted();
    [[nodiscard]] MutationStatus RejectMutation(std::wstring reason);
    [[nodiscard]] std::uint64_t ResolveUniqueObjectId(const std::wstring& normalized_path);
    [[nodiscard]] std::optional<InodeRecord> LookupWorkingInode(const std::wstring& normalized_path) const;
    [[nodiscard]] std::optional<InodeRecord> LookupWorkingInodeByCanonicalPathKey(const std::wstring& canonical_path_key) const;
    [[nodiscard]] const InodeRecord* LookupWorkingInodeByCanonicalPathKeyView(const std::wstring& canonical_path_key) const;
    [[nodiscard]] const InodeRecord* LookupCommittedInodeByPathView(const std::wstring& path) const;
    [[nodiscard]] const InodeRecord* LookupCommittedInodeByCanonicalPathKeyView(const std::wstring& canonical_path_key) const;
    struct DirectoryLinkIndexKey
    {
        std::uint64_t parent_object_id = 0;
        std::wstring entry_name;

        friend bool operator==(const DirectoryLinkIndexKey& left, const DirectoryLinkIndexKey& right) noexcept
        {
            return left.parent_object_id == right.parent_object_id &&
                   left.entry_name == right.entry_name;
        }
    };
    struct DirectoryLinkIndexKeyHash
    {
        std::size_t operator()(const DirectoryLinkIndexKey& key) const noexcept
        {
            auto seed = std::hash<std::uint64_t>{}(key.parent_object_id);
            seed ^= std::hash<std::wstring>{}(key.entry_name) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            return seed;
        }
    };
    [[nodiscard]] DirectoryLinkIndexKey BuildWorkingDirectoryLinkIndexKey(std::uint64_t parent_object_id, const std::wstring& entry_name) const;
    void RebuildWorkingDirectoryIndexes();
    [[nodiscard]] bool HasWorkingChildren(std::uint64_t parent_object_id) const;
    void AddWorkingDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id);
    void RemoveWorkingDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id);
    [[nodiscard]] std::vector<std::uint64_t> SnapshotWorkingDirectoryDescendantObjectIds(std::uint64_t parent_object_id) const;
    void UpsertWorkingDirectoryLink(
        std::uint64_t parent_object_id,
        const std::wstring& entry_name,
        std::uint64_t child_object_id,
        std::uint64_t xid,
        std::string entry_name_utf8 = {},
        std::uint64_t sibling_id = 0,
        std::uint64_t date_added = 0,
        std::uint16_t flags = 0);
    void RemoveWorkingDirectoryLink(std::uint64_t parent_object_id, const std::wstring& entry_name);
    void ClearCommittedDirectoryLinkIndexes();
    void RebuildCommittedDirectoryLinkIndex();
    void RemoveCommittedDirectoryLink(std::uint64_t parent, const std::wstring& name);
    void AddCommittedDirectoryLink(DirectoryLink link);
    using ObjectLinks = std::unordered_map<std::uint64_t, std::vector<DirectoryLink>>;
    using DirectoryLinkIndex = std::unordered_map<DirectoryLinkIndexKey, std::size_t, DirectoryLinkIndexKeyHash>;
    // Brings the committed and working state up to date after a save that only needed the changed
    // objects, by reading those back. False: the state must be loaded again as a whole.
    [[nodiscard]] bool AdoptCommittedChange(const catalog::RandomAccessSource& source,
        const std::unordered_set<std::uint64_t>& touched, const std::unordered_set<std::uint64_t>& changed);
    // The directory entries of these objects, in a fixed order.
    [[nodiscard]] ObjectLinks LinksOf(const std::unordered_set<std::uint64_t>& objects, const WorkingInodes::Map& inodes,
        const std::vector<DirectoryLink>& links, const DirectoryLinkIndex& index) const;
    // What ValidateInodeGraphState checks, for the touched objects only: the others are as they were.
    [[nodiscard]] bool ValidateTouchedInodes(const std::unordered_set<std::uint64_t>& touched,
        const ObjectLinks& old_links, const ObjectLinks& new_links) const;
    [[nodiscard]] bool CheckInodeShape(std::uint64_t object_id, const InodeRecord& inode, bool working) const;
    // For test programs: an object that changed without being touched, or 0.
    [[nodiscard]] std::uint64_t UntrackedChange() const;
    // Test programs load the whole state as well after every such save, and compare.
    static inline bool verify_adopted_changes_for_test_ = false;
    [[nodiscard]] std::string DifferenceFromReload() const;
    void AddCommittedDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id);
    void RemoveCommittedDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id);
    [[nodiscard]] bool StageObjectMapUpdate(std::uint64_t object_id, std::uint64_t physical_address, std::uint64_t logical_size);
    void RebuildPendingObjectMapUpdateIndex();
    [[nodiscard]] bool StageSpacemanAllocation(std::uint64_t physical_address, std::uint64_t bytes);
    void RebuildPendingSpacemanAllocationIndex();
    void ErasePendingSpacemanAllocationAt(std::size_t index);
    void ResizePendingSpacemanAllocationAt(std::size_t index, std::uint64_t bytes);
    [[nodiscard]] std::optional<std::size_t> FindPendingSpacemanAllocationIndex(std::uint64_t physical_address) const;
    [[nodiscard]] bool PendingSpacemanAllocationsOverlap(std::uint64_t physical_address, std::uint64_t bytes) const;
    [[nodiscard]] bool StageSpacemanDeallocation(std::uint64_t physical_address, std::uint64_t bytes);
    [[nodiscard]] std::optional<std::vector<FileExtent>> AllocateFileExtents(std::uint64_t logical_size);
    [[nodiscard]] std::uint64_t StreamingGrowthReservationBytes(
        std::uint64_t current_aligned_bytes,
        std::uint64_t required_aligned_bytes) const noexcept;
    [[nodiscard]] bool IsCommittedNativeSparseFile(std::uint64_t object_id) const;
    [[nodiscard]] std::optional<std::uint64_t> NativeSparseWriteAllocation(
        std::uint64_t object_id, std::uint64_t offset, std::uint64_t length,
        std::optional<std::uint64_t> resized = std::nullopt) const;
    [[nodiscard]] bool NativeSparseOwnershipEligible(std::uint64_t object_id) const;
    [[nodiscard]] std::uint64_t NativeSparseRetainedSize(std::uint64_t object_id) const;
    [[nodiscard]] std::optional<FileMutationExtents> CommittedFileExtentsForMutation(const InodeRecord& inode) const;
    [[nodiscard]] bool PendingReadExtentsCoverLogicalRange(
        std::uint64_t object_id,
        std::uint64_t offset,
        std::uint64_t length) const;
    [[nodiscard]] bool StageCommittedFileExtentDeallocations(const FileMutationExtents& extents);
    [[nodiscard]] bool HasPendingSpacemanAllocation(std::uint64_t physical_address, std::uint64_t bytes) const;
    [[nodiscard]] bool WritePreparedFileRangeFromExtents(
        std::uint64_t object_id,
        const std::vector<FileExtent>& extents,
        std::uint64_t offset,
        std::span<const std::byte> payload);
    PayloadRangeByteDelta RememberPayloadRange(
        std::unordered_map<std::uint64_t, std::vector<PreparedPayloadRange>>& ranges_by_object,
        std::uint64_t object_id,
        std::uint64_t offset,
        std::uint64_t bytes);
    void RememberPreparedPayloadRange(std::uint64_t object_id, std::uint64_t offset, std::uint64_t bytes);
    void RememberPendingWrittenRange(std::uint64_t object_id, std::uint64_t offset, std::uint64_t bytes);
    void ClearPendingWrittenRanges(std::uint64_t object_id);
    [[nodiscard]] static std::uint64_t SumPayloadRangeBytes(
        const std::vector<PreparedPayloadRange>& ranges) noexcept;
    void ReplacePendingWrittenRanges(
        std::uint64_t object_id,
        std::optional<std::vector<PreparedPayloadRange>> ranges);
    void RebuildPendingWriteObjectIds();
    void ClearPendingPayloadObjectSummary();
    void ClearPendingPayloadPathKeys();
    void InsertPendingPayloadPathKey(const std::wstring& path_key, std::uint64_t object_id);
    void InsertPendingPayloadPathKey(std::wstring&& path_key, std::uint64_t object_id);
    void ErasePendingPayloadPathKey(const std::wstring& path_key);
    [[nodiscard]] std::optional<std::uint64_t> LookupPendingPayloadPathObjectId(const std::wstring& path_key) const;
    void ClearPendingPayloadSummary();
    void RefreshPendingPayloadSummaryForObject(std::uint64_t object_id);
    void RemovePendingPayloadSummaryForObject(std::uint64_t object_id);
    void TrackPendingPayloadSummaryObject(std::uint64_t object_id);
    void CompactPendingPayloadSummaryObjectOrder();
    void InvalidatePendingPayloadPathKeyOrder();
    void EnsurePendingPayloadPathKeyOrder();
    void RebuildPendingPayloadSummary();
    [[nodiscard]] std::optional<std::uint64_t> AllocateExtentFromSanitizedWorkingFreeExtents(std::uint64_t bytes);
    [[nodiscard]] std::optional<std::uint64_t> AllocateExtentFromSanitizedWorkingFreeExtents(
        std::uint64_t bytes,
        ExtentAllocator::ContiguousAllocationUndo* undo);
    [[nodiscard]] const std::vector<FileExtent>* LookupSortedReadExtents(std::uint64_t object_id) const;
    void TrackPendingPayloadSummaryMutation(
        const MutationRequest& request,
        const std::wstring& normalized_path,
        const std::wstring& normalized_secondary_path,
        std::optional<std::uint64_t> known_object_id = std::nullopt,
        const std::wstring* canonical_path_key = nullptr,
        const std::wstring* canonical_secondary_path_key = nullptr);
    void ClearPendingCloseDelaySummary();
    void UntrackPendingCloseDelaySummaryWriteMutation(const MutationRequest& request);
    void TrackPendingCloseDelaySummaryMutation(const MutationRequest& request);
    void TrackPendingCloseDelaySummaryMutation(
        const MutationRequest& request,
        const std::wstring& normalized_path,
        std::optional<std::uint64_t> known_object_id = std::nullopt,
        const std::wstring* canonical_path_key = nullptr);
    void RebuildPendingCloseDelaySummary();
    void RebuildPendingBasicInfoMutationIndex();
    [[nodiscard]] bool CoalescePendingSetFileSizeMutation(
        std::uint64_t object_id,
        const MutationRequest& request,
        const std::wstring* canonical_path_key = nullptr);
    [[nodiscard]] bool CoalescePendingBasicInfoMutation(
        std::uint64_t object_id,
        const MutationRequest& request,
        const std::wstring* canonical_path_key = nullptr);
    [[nodiscard]] bool CoalescePendingRenameMutation(
        std::uint64_t object_id,
        const MutationRequest& request,
        const std::wstring& source_path_key,
        const std::wstring& destination_path_key);
    [[nodiscard]] PendingMutationList::Keys PendingMutationKeys(const MutationRequest& request) const;
    void AddPendingMutation(const MutationRequest& request);
    void ReplacePendingMutation(std::size_t index, const MutationRequest& request);
    [[nodiscard]] bool CoalescePendingWriteMutation(std::uint64_t object_id, const MutationRequest& request);
    [[nodiscard]] bool CoalescePendingWriteMutation(
        std::uint64_t object_id,
        const MutationRequest& request,
        const std::wstring* canonical_path_key = nullptr,
        const std::wstring* normalized_path = nullptr);
    struct WorkingDirectoryChildKey
    {
        std::uint64_t parent_object_id = 0;
        std::uint64_t child_object_id = 0;

        friend bool operator==(const WorkingDirectoryChildKey& left, const WorkingDirectoryChildKey& right) noexcept
        {
            return left.parent_object_id == right.parent_object_id &&
                   left.child_object_id == right.child_object_id;
        }
    };
    struct WorkingDirectoryChildKeyHash
    {
        std::size_t operator()(const WorkingDirectoryChildKey& key) const noexcept
        {
            auto seed = std::hash<std::uint64_t>{}(key.parent_object_id);
            seed ^= std::hash<std::uint64_t>{}(key.child_object_id) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            return seed;
        }
    };
    [[nodiscard]] std::uint64_t AlignExtentBytes(std::uint64_t bytes) const noexcept;
    [[nodiscard]] bool ExtentOverlapsReservedMetadata(std::uint64_t physical_address, std::uint64_t bytes) const;
    [[nodiscard]] bool ExtentOverlapsLiveAllocation(std::uint64_t physical_address, std::uint64_t bytes) const;
    [[nodiscard]] bool ExtentOverlapsEffectiveLiveAllocation(std::uint64_t physical_address, std::uint64_t bytes) const;
    [[nodiscard]] std::optional<std::uint64_t> AdvancePastReservedMetadata(
        std::uint64_t physical_address,
        std::uint64_t bytes) const;
    [[nodiscard]] std::optional<std::uint64_t> AdvancePastUnavailableExtent(
        std::uint64_t physical_address,
        std::uint64_t bytes) const;
    [[nodiscard]] bool SanitizeWorkingFreeExtents();
    [[nodiscard]] bool AllowCommitStage(std::string_view stage);
    void InvalidateCommittedObjectMapOrderCache() const noexcept;
    void InvalidateCommittedReadExtentSnapshotCache() const noexcept;
    void InvalidateCommittedReadExtentSnapshotCacheForObject(std::uint64_t object_id) const noexcept;
    struct CommittedObjectMapOrderEntry
    {
        std::uint64_t object_id = 0;
        const ObjectMapUpdate* update = nullptr;
    };
    void InvalidateCommittedInodeOrderCache() const noexcept;
    struct CommittedInodeOrderEntry
    {
        std::uint64_t object_id = 0;
        std::wstring path_key;
        const InodeRecord* inode = nullptr;
        bool persist_full_path = false;
        std::size_t serialized_record_bytes = 0;
    };
    [[nodiscard]] const std::vector<CommittedInodeOrderEntry>* OrderedCommittedInodeEntries() const;
    [[nodiscard]] bool ShouldPersistCommittedInodeFullPath(const InodeRecord& inode) const;
    void RefreshCanonicalGateState() const;
    void RecordIntegrityFailure(std::wstring reason, std::uint64_t object_id = 0) const;
    [[nodiscard]] std::wstring ResolveIntegrityCheckFailureRecoveryReason() const;
    void MarkRecoveryRequired(std::wstring reason);
    void ClearRecoveryRequired();
    static void AppendLe32(std::vector<std::byte>& blob, std::uint32_t value);
    static void AppendLe64(std::vector<std::byte>& blob, std::uint64_t value);
    static void WriteLe32(std::vector<std::byte>& buffer, std::size_t offset, std::uint32_t value);
    static void WriteLe64(std::vector<std::byte>& buffer, std::size_t offset, std::uint64_t value);

    VolumeContext context_;
    // Shared raw-device lease: private per store by default, shared across
    // sibling sessions when a container coordinator supplies one.
    std::shared_ptr<BlockDevice> device_;
    // Default-empty enrollment; the runtime grants only one exact SNP2 payload
    // while its original coordinator serializes staging and publication.
    bool container_loaded_ = false;
    bool object_map_loaded_ = false;
    bool spaceman_loaded_ = false;
    std::uint32_t block_size_ = 4096;
    std::uint64_t total_blocks_ = 0;
    std::uint64_t checkpoint_xid_ = 0;
    std::uint64_t loaded_superblock_checkpoint_xid_ = 0;
    std::uint64_t active_superblock_offset_ = 0;
    std::uint64_t alternate_superblock_offset_ = 0;
    std::vector<std::byte> active_superblock_bytes_;
    std::unordered_map<std::uint64_t, std::uint64_t> checkpoint_ephemeral_object_block_map_;
    std::vector<std::uint64_t> active_checkpoint_map_blocks_;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> active_checkpoint_ephemeral_block_ranges_;
    std::optional<catalog::AppleCheckpointView> authoritative_apple_checkpoint_view_;
    std::uint64_t first_superblock_block_ = 0;
    std::uint64_t first_meta_block_ = 0;
    std::uint32_t current_superblock_map_index_ = 0;
    std::uint32_t current_meta_index_ = 0;
    std::uint32_t next_meta_index_ = 0;
    std::uint64_t spaceman_object_id_ = 0;
    std::uint64_t container_omap_object_id_ = 0;
    std::uint64_t root_directory_object_id_ = 0;
    std::uint64_t checkpoint_anchor_block_ = 0;
    std::optional<std::uint64_t> spaceman_free_bytes_;
    std::uint64_t next_ephemeral_extent_ = 0;
    std::uint64_t working_next_ephemeral_extent_ = 0;
    std::uint64_t next_generated_object_id_ = 1;
    std::uint64_t highest_committed_apple_file_system_object_id_ = 0;
    std::uint64_t state_epoch_ = 0;
    bool native_write_ready_ = false;
    bool commit_path_ready_ = false;
    bool canonical_state_loaded_ = false;
    bool canonical_commit_ready_ = false;
    mutable bool production_canonical_path_active_ = false;
    mutable std::wstring last_canonical_gate_failure_;
    std::string last_commit_stage_;
    mutable std::wstring last_commit_failure_reason_;
    mutable std::wstring last_commit_failure_detail_;
    mutable std::optional<std::uint64_t> last_commit_failure_object_id_;
    std::string last_replay_stage_;
    bool write_device_allowed_ = false;
    bool recovery_required_ = false;
    std::wstring recovery_reason_;
    mutable std::wstring last_integrity_failure_reason_;
    mutable std::optional<std::uint64_t> last_integrity_failure_object_id_;
    std::wstring last_mutation_failure_reason_;
    std::optional<std::uint64_t> last_committed_xid_;
    std::unordered_map<std::uint64_t, std::uint64_t> superblock_object_block_map_;
    PendingMutationList pending_mutations_;
    std::unordered_set<std::uint64_t> pending_write_object_ids_;
    std::unordered_map<std::uint64_t, std::size_t> pending_write_mutation_index_by_object_id_;
    std::unordered_map<std::uint64_t, std::size_t> pending_basic_info_mutation_index_by_object_id_;
    std::unordered_map<std::wstring, std::uint64_t> pending_payload_path_keys_;
    std::map<std::wstring, std::uint64_t> pending_payload_path_key_order_;
    bool pending_payload_path_key_order_valid_ = true;
    std::unordered_set<std::uint64_t> pending_payload_object_ids_;
    std::vector<std::uint64_t> pending_payload_object_order_;
    std::unordered_map<std::uint64_t, std::size_t> pending_payload_object_order_index_;
    std::unordered_map<std::uint64_t, std::uint64_t> pending_payload_object_bytes_by_id_;
    std::uint64_t pending_payload_total_bytes_ = 0;
    std::optional<std::uint64_t> last_capacity_plan_blocks_;
    std::uint64_t pending_payload_dirty_bytes_ = 0;
    std::unordered_map<std::uint64_t, std::size_t> pending_object_map_update_index_;
    std::unordered_set<std::uint64_t> pending_close_delay_created_file_object_ids_;
    std::size_t pending_close_delay_write_count_ = 0;
    std::size_t pending_close_delay_payload_write_count_ = 0;
    std::size_t pending_close_delay_metadata_only_count_ = 0;
    bool pending_close_delay_mixed_valid_ = true;
    bool pending_close_delay_continue_valid_ = true;
    std::unordered_map<std::uint64_t, ObjectMapUpdate> committed_object_map_;
    mutable bool committed_object_map_order_cache_valid_ = false;
    mutable std::uint64_t committed_object_map_order_generation_ = 0;
    std::unordered_map<std::uint64_t, InodeRecord> committed_inodes_;
    std::unordered_map<std::uint64_t, std::map<std::string, AppleXattrRecord>> committed_extended_attributes_;
    std::unordered_map<std::uint64_t, std::shared_ptr<const std::vector<FileExtent>>> committed_attribute_stream_extents_;
    mutable std::vector<CommittedInodeOrderEntry> committed_inode_order_cache_;
    mutable bool committed_inode_order_cache_valid_ = false;
    mutable std::uint64_t committed_inode_order_cache_generation_ = 0;
    mutable std::uint64_t committed_inode_order_generation_ = 0;
    mutable std::optional<std::size_t> committed_inode_checkpoint_required_bytes_cache_;
    std::unordered_map<std::wstring, std::uint64_t> committed_path_index_;
    std::vector<CommittedInodeChange> last_committed_inode_changes_;
    std::vector<DirectoryLink> committed_directory_links_;
    std::unordered_map<std::uint64_t, std::vector<std::uint64_t>> committed_child_object_ids_by_parent_;
    std::unordered_map<WorkingDirectoryChildKey, std::size_t, WorkingDirectoryChildKeyHash> committed_child_index_by_parent_child_;
    std::unordered_map<WorkingDirectoryChildKey, std::size_t, WorkingDirectoryChildKeyHash> committed_link_count_by_parent_child_;
    std::unordered_map<std::uint64_t, std::unordered_set<std::size_t>> committed_directory_link_indices_by_parent_;
    std::unordered_map<DirectoryLinkIndexKey, std::size_t, DirectoryLinkIndexKeyHash> committed_directory_link_index_;
    std::unordered_map<std::uint64_t, std::vector<FileExtent>> committed_read_extents_;
    struct CommittedReadExtentSnapshotCacheEntry
    {
        std::shared_ptr<const std::vector<FileExtent>> extents;
        std::uint64_t last_use = 0;
    };
    mutable std::unordered_map<std::uint64_t, CommittedReadExtentSnapshotCacheEntry>
        committed_read_extent_snapshot_cache_;
    mutable std::uint64_t committed_read_extent_snapshot_cache_use_ = 0;
    mutable std::uint64_t committed_read_extent_snapshot_cache_bytes_ = 0;
    std::unordered_map<std::uint64_t, std::vector<FileExtent>> working_read_extents_;
    std::unordered_map<std::uint64_t, std::vector<FileExtent>> pending_read_extent_updates_;
    mutable std::atomic<std::uint64_t> last_raw_mutation_count_{0};
    mutable std::atomic<std::uint64_t> last_compacted_mutation_count_{0};
    mutable std::atomic<std::uint64_t> pending_write_coalesce_scan_count_{0};
    mutable std::atomic<std::uint64_t> pending_basic_info_coalesce_path_fallback_count_{0};
    mutable std::atomic<std::uint64_t> pending_set_file_size_coalesce_path_fallback_count_{0};
    mutable std::atomic<std::uint64_t> pending_object_map_update_scan_count_{0};
    mutable std::atomic<std::uint64_t> pending_close_delay_summary_rebuild_count_{0};
    mutable std::atomic<std::uint64_t> working_free_extent_sanitize_count_{0};
    mutable std::atomic<std::uint64_t> working_free_extent_sanitize_skip_count_{0};
    mutable std::atomic<std::uint64_t> free_extent_sanitize_count_{0};
    mutable std::atomic<std::uint64_t> free_extent_sanitize_skip_count_{0};
    mutable std::atomic<std::uint64_t> mutation_restore_dedupe_hash_fast_path_count_{0};
    mutable std::atomic<std::uint64_t> pending_spaceman_allocation_index_rebuild_count_{0};
    mutable std::atomic<std::uint64_t> pending_spaceman_allocation_index_local_erase_count_{0};
    mutable std::atomic<std::uint64_t> pending_spaceman_allocation_index_local_resize_count_{0};
    mutable std::atomic<std::uint64_t> mutation_working_free_snapshot_count_{0};
    mutable std::atomic<std::uint64_t> mutation_working_free_local_undo_count_{0};
    mutable std::atomic<std::uint64_t> prepared_payload_single_extent_direct_write_count_{0};
    mutable std::atomic<std::uint64_t> committed_single_extent_read_fast_path_count_{0};
    mutable std::atomic<std::uint64_t> committed_read_extent_snapshot_cache_hit_count_{0};
    mutable std::atomic<std::uint64_t> committed_read_extent_snapshot_cache_miss_count_{0};
    mutable std::atomic<std::uint64_t> committed_directory_link_index_rebuild_count_{0};
    mutable std::atomic<std::uint64_t> inode_checkpoint_order_rebuild_count_{0};
    mutable std::atomic<std::uint64_t> inode_checkpoint_order_cache_hit_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_rename_path_scan_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_delete_path_scan_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_summary_path_scan_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_path_order_build_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_range_local_merge_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_range_full_merge_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_object_order_iteration_count_{0};
    mutable std::atomic<std::uint64_t> pending_payload_object_order_compaction_count_{0};
    WorkingInodes working_inodes_;
    std::unordered_map<std::wstring, std::uint64_t> working_path_index_;
    std::vector<DirectoryLink> working_directory_links_;
    std::unordered_map<std::uint64_t, std::size_t> working_child_count_by_parent_;
    std::unordered_map<std::uint64_t, std::vector<std::uint64_t>> working_child_object_ids_by_parent_;
    std::unordered_map<WorkingDirectoryChildKey, std::size_t, WorkingDirectoryChildKeyHash> working_child_index_by_parent_child_;
    std::unordered_map<WorkingDirectoryChildKey, std::size_t, WorkingDirectoryChildKeyHash> working_link_count_by_parent_child_;
    std::unordered_map<DirectoryLinkIndexKey, std::size_t, DirectoryLinkIndexKeyHash> working_directory_link_index_;
    mutable std::atomic<std::uint64_t> working_directory_child_linear_scan_count_{0};
    // The runs in each chunk, kept as long as its bits are the same.
    struct ChunkRuns { catalog::ChunkBits bits; std::uint64_t start = 0, count = 0; std::vector<SpacemanAllocation> used, free; };
    std::vector<ChunkRuns> chunk_runs_;
    catalog::KnownSpaceChunks known_chunks_;
    std::vector<SpacemanAllocation> committed_spaceman_allocations_;
    std::vector<SpacemanAllocation> committed_spaceman_free_extents_;
    std::vector<SpacemanAllocation> working_spaceman_free_extents_;
    bool working_free_extents_sanitized_ = false;
    std::vector<ObjectMapUpdate> pending_object_map_updates_;
    std::vector<SpacemanAllocation> pending_spaceman_allocations_;
    std::map<std::uint64_t, std::size_t> pending_spaceman_allocation_index_;
    std::vector<SpacemanAllocation> pending_spaceman_deallocations_;
    bool tracking_spaceman_free_extent_delta_ = false;
    bool pending_spaceman_untracked_free_extent_delta_ = false;
    bool pending_spaceman_released_existing_allocation_ = false;
    std::unordered_map<std::uint64_t, std::vector<PreparedPayloadRange>> prepared_payload_ranges_;
    std::unordered_map<std::uint64_t, std::vector<PreparedPayloadRange>> pending_written_ranges_;
    // Where the waiting changes under this name start to be about the file that has the name now:
    // after the last rename or delete that took the name from another file.
    [[nodiscard]] std::size_t FirstPendingIndexForCurrentName(const std::wstring& key) const;
    // The file a waiting change belongs to; zero when only its name is known and has changed hands since.
    [[nodiscard]] std::uint64_t PendingMutationOwner(std::size_t index) const;
    std::function<bool(std::string_view stage)> commit_stage_hook_;
    PublicationNoteHook publication_note_hook_;
    std::shared_mutex* read_gate_ = nullptr;
    std::mutex* read_store_ = nullptr;
    bool others_read_ = false; // Changed only by the saving thread.
    std::function<bool()> after_unlink_hook_for_tests_;
    std::function<void()> sparse_preflight_hook_for_tests_;
    std::function<void()> sparse_resize_publication_hook_for_tests_;
    bool commit_stage_hook_requires_strict_verification_ = false;
    std::function<std::optional<std::vector<std::byte>>(const std::wstring&, std::uint64_t)> file_payload_provider_;
    std::function<bool(const std::wstring&, PayloadIdentity, std::uint64_t, std::span<std::byte>)> file_payload_range_provider_;
    std::vector<std::byte> object_map_checkpoint_serialization_buffer_;
    std::vector<std::byte> spaceman_checkpoint_serialization_buffer_;
    std::vector<std::byte> inode_checkpoint_serialization_buffer_;
    std::vector<std::byte> replay_checkpoint_serialization_buffer_;
    mutable PerfCounter apply_mutation_perf_;
    mutable PerfCounter commit_pending_perf_;
    mutable PerfCounter commit_transaction_perf_;
    mutable PerfCounter commit_canonical_perf_;
    mutable PerfCounter apple_filesystem_tree_read_perf_;
    mutable PerfCounter apple_record_preparation_perf_;
    mutable PerfCounter apple_transaction_planning_perf_;
    mutable PerfCounter apple_checkpoint_publication_perf_;
    mutable PerfCounter apple_canonical_state_reload_perf_;
    mutable PerfCounter validate_inode_graph_perf_;
    mutable PerfCounter snapshot_committed_inodes_perf_;
    mutable PerfCounter read_committed_range_perf_;
    mutable PerfCounter allocation_lookup_perf_;
    mutable PerfCounter free_list_lookup_perf_;
    mutable PerfCounter take_last_committed_inode_changes_perf_;
    mutable PerfCounter committed_directory_link_index_rebuild_perf_;
    mutable PerfCounter ensure_root_state_perf_;
    [[nodiscard]] bool InstallVolumeProjection(NativeApfsVolumeProjection& projection);
    bool immutable_snapshot_view_ = false;
    std::string snapshot_name_;
    std::string snapshot_volume_name_;
    // A canonical raw-volume projection is immutable for a checkpoint XID.
    // Reusing it avoids rescanning the complete native catalog after every
    // metadata reload while still forcing a fresh projection for each new
    // durable checkpoint.
};
} // namespace apfsaccess::rw
