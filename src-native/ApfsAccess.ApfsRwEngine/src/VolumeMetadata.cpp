#include "VolumeMetadata.h"
#include <bcrypt.h>
#include "ApfsSharedSpace.h"
#include "ContainerEdit.h"

namespace apfsaccess::rw
{
struct VolumeMetadataPlanAccess {
    static void Seal(VolumeRenamePlan& p, const MetadataStore* store) { p.sealed_payload_=p.request.inline_payload; p.sealed_store_=store; }
    static bool Matches(const VolumeRenamePlan& p, const MetadataStore* store) { return store && p.sealed_store_==store && !p.sealed_payload_.empty() && p.sealed_payload_==p.request.inline_payload; }
};
namespace
{
using Store = MetadataStore;
using Owner = catalog::ContainerMountCoordinator;
using Result = catalog::ContainerCommitResult;
class Source final : public catalog::RandomAccessSource
{
public:
    explicit Source(const BlockDevice& device) : device_(device) {}
    std::uint64_t SizeBytes() const override { return device_.GetGeometry().total_bytes; }
    bool Read(std::uint64_t offset, std::size_t size, std::vector<std::byte>& bytes) const override
    { return device_.Read(offset, size, bytes) && bytes.size() == size; }
private:
    const BlockDevice& device_;
};
bool Fail(std::string& error, const char* reason) { error = reason; return false; }
const catalog::AppleVolumeCheckpointView* Volume(const catalog::AppleCheckpointView& cp, std::uint64_t oid)
{
    const auto it = std::find_if(cp.volumes.begin(), cp.volumes.end(),
        [&](const auto& volume) { return volume.superblock.object_id == oid; });
    return it == cp.volumes.end() ? nullptr : &*it;
}
bool ReadSuperblock(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& cp,
    const catalog::AppleVolumeCheckpointView& volume, std::vector<std::byte>& bytes)
{
    return source.Read(volume.superblock_object.physical_block * cp.container.superblock.block_size,
        cp.container.superblock.block_size, bytes);
}
bool ReadTree(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& cp,
    const catalog::AppleVolumeCheckpointView& volume, const catalog::AppleObjectLocation& root,
    std::vector<catalog::BtreeRecord>& records, std::string& error)
{
    catalog::BtreeReadPolicy policy;
    policy.enforce_object_identity = true;
    policy.root_object_id = root.object_id;
    policy.storage_type = root.type;
    policy.subtype = root.subtype;
    const bool physical = (root.type & catalog::kObjectStorageTypeMask) == catalog::kObjectPhysical;
    return catalog::ReadBtreeLeafRecords(source, cp.container.superblock.block_size, root.physical_block,
        physical, physical ? 0 : volume.superblock.omap_oid, cp.container.superblock.xid, policy, records, error);
}
bool EqualRecords(std::vector<catalog::BtreeRecord> left, std::vector<catalog::BtreeRecord> right)
{
    const auto less = [](const auto& a, const auto& b) { return std::tie(a.key, a.value) < std::tie(b.key, b.value); };
    std::sort(left.begin(), left.end(), less); std::sort(right.begin(), right.end(), less);
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin(),
        [](const auto& a, const auto& b) { return a.key == b.key && a.value == b.value; });
}
bool SamePreservedSuperblock(std::vector<std::byte> before, std::vector<std::byte> after, bool limits = false)
{
    if (before.size() != after.size() || before.size() < 0x3c0) return false;
    // Only checksum, object XID, allocated block accounting, physical OMAP and
    // lifetime COW counters may change in addition to the explicit label.
    for (const auto offset : {0u, 0x10u, 0x58u, 0x80u, 0xe0u, 0xe8u})
    {
        std::fill_n(before.begin() + offset, 8, std::byte{});
        std::fill_n(after.begin() + offset, 8, std::byte{});
    }
    if (limits) {
        std::fill_n(before.begin() + 0x48, 16, std::byte{});
        std::fill_n(after.begin() + 0x48, 16, std::byte{});
    } else {
        std::fill_n(before.begin() + 0x2c0, 256, std::byte{});
        std::fill_n(after.begin() + 0x2c0, 256, std::byte{});
    }
    return before == after;
}
bool ValidatePreimage(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& cp,
    const NativeVolumeRename& rename, std::string& error)
{
    const auto* volume = Volume(cp, rename.volume);
    NativeVolumeRename checked;
    if (!DecodeNativeVolumeMetadata(EncodeNativeVolumeRename(rename), checked) || !volume ||
        cp.container.superblock.uuid_hex != rename.container_uuid || cp.container.superblock.xid != rename.checkpoint ||
        volume->superblock.uuid_hex != rename.volume_uuid || !volume->superblock.name_valid ||
        volume->superblock.name_utf8 != rename.old_label)
        return Fail(error, "VolumeRenameStaleIdentityOrCheckpoint");
    if (!CheckAppleVolumeWriteFeatures(cp.container.superblock, volume->superblock, error)) return false;
    // Everyone who shows these limits multiplies them by the block size.
    if ((std::max)(rename.quota_blocks, rename.reserve_blocks) > INT64_MAX / cp.container.superblock.block_size)
        return Fail(error, "VolumeQuotaReserveTooLarge");
    std::vector<std::byte> bytes;
    if (!ReadSuperblock(source, cp, *volume, bytes) || bytes != rename.superblock)
        return Fail(error, "VolumeRenameSuperblockPreimageChanged");
    if (rename.reserve_blocks) {
        auto proposed = cp;
        for (auto& peer : proposed.volumes) if (peer.superblock.object_id == rename.volume)
            peer.superblock.space.reserve_block_count = rename.reserve_blocks;
        catalog::ApfsSharedSpaceProjection space;
        if (!catalog::TryProjectAppleSharedSpace(proposed, space, error)) return false;
    }
    return true;
}
bool Hash(std::span<const std::byte> bytes, std::array<std::uint8_t, 32>& out)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
    const auto status = BCryptHash(algorithm, nullptr, 0,
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(bytes.data())), static_cast<ULONG>(bytes.size()), out.data(), 32);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return status >= 0;
}
bool Finalize(Owner& owner, TransactionManager& journal, std::uint64_t oid, std::uint64_t sequence, std::string& error)
{
    if (!sequence || !journal.MarkApfsDurableThrough(sequence) || !journal.MarkCleanedThrough(sequence))
        return Fail(error, "VolumeRenameJournalFinalizationFailed");
    std::vector<std::uint64_t> pins;
    return journal.LoadRequiredCheckpointXidsSinceCleanup(pins, &error) &&
        owner.UpdateRequiredCheckpointXids(oid, pins, error, journal.HasUnappliedAcceptedWork());
}
}

bool ValidateVolumeMetadataMutation(const Store& store, const Store::MutationRequest& request, std::string& error)
{
    error.clear();
    NativeVolumeRename rename;
    const auto* cp = store.AuthoritativeAppleCheckpointView();
    if ((request.operation != Store::MutationOperation::RenameVolume && request.operation != Store::MutationOperation::SetVolumeQuotaReserve) || !store.IsNativeWriteReady() ||
        store.IsRecoveryRequired() || !cp || request.path != L"\\" || !request.secondary_path.empty() ||
        request.offset || request.timestamp_utc || request.replace_if_exists || request.expected_unlink_outcome ||
        request.length != request.inline_payload.size() || !DecodeNativeVolumeMetadata(request.inline_payload, rename) ||
        request.object_id != rename.volume || request.generation != rename.checkpoint + 1 ||
        store.Context().volume_object_id != rename.volume || store.Context().container_uuid_hex != rename.container_uuid ||
        store.Context().volume_uuid_hex != rename.volume_uuid)
        return Fail(error, "VolumeRenameRequestInvalid");
    if (rename.quota_reserve != (request.operation == Store::MutationOperation::SetVolumeQuotaReserve))
        return Fail(error, "VolumeMetadataOperationMismatch");
    return ValidatePreimage(Source(store.Device()), *cp, rename, error);
}

static bool PrepareVolumeMetadata(Owner& owner, std::uint64_t oid, std::string_view label,
    std::optional<std::pair<std::uint64_t, std::uint64_t>> limits, VolumeRenamePlan& out, std::string& error)
{
    error.clear();
    if (!limits && !ValidNativeVolumeLabel(label)) return Fail(error, "VolumeRenameLabelInvalid");
    auto* store = owner.FindSessionStore(oid);
    if (!oid || owner.IsRecoveryRequired() || !owner.CheckpointCensusRequired() || !store ||
        store->PendingMutationCount() || !store->IsNativeWriteReady()) return Fail(error, "VolumeRenameOwnerNotReady");
    for (const auto& pins : owner.CheckpointCensusSnapshot())
        if (pins.unapplied_accepted_work) return Fail(error, "VolumeRenameAcceptedOwnerConflict");
    const auto* cp = store->AuthoritativeAppleCheckpointView();
    const auto* volume = cp ? Volume(*cp, oid) : nullptr;
    if (!volume) return Fail(error, "VolumeRenameVolumeMissing");
    NativeVolumeRename rename;
    rename.checkpoint = cp->container.superblock.xid; rename.volume = oid;
    rename.container_uuid = cp->container.superblock.uuid_hex; rename.volume_uuid = volume->superblock.uuid_hex;
    rename.old_label = volume->superblock.name_utf8; rename.new_label = std::string(label);
    if (!ReadSuperblock(Source(store->Device()), *cp, *volume, rename.superblock)) return Fail(error, "VolumeRenameReadFailed");
    if (limits) {
        rename.quota_reserve = true; rename.reserve_blocks = limits->first; rename.quota_blocks = limits->second;
        rename.new_label = rename.old_label;
    }
    Store::MutationRequest request;
    request.operation = limits ? Store::MutationOperation::SetVolumeQuotaReserve : Store::MutationOperation::RenameVolume; request.path = L"\\";
    request.object_id = oid; request.generation = rename.checkpoint + 1;
    request.inline_payload = EncodeNativeVolumeRename(rename); request.length = request.inline_payload.size();
    if (!ValidateVolumeMetadataMutation(*store, request, error)) return false;
    if (limits) {
        std::vector<std::uint64_t> required{rename.checkpoint};
        for (const auto& pins : owner.CheckpointCensusSnapshot())
            required.insert(required.end(), pins.required_checkpoint_xids.begin(), pins.required_checkpoint_xids.end());
        AppleVolumeTransactionPlan preview;
        if (!PlanVolumeMetadataCheckpoint(Source(store->Device()), *cp, rename, required, preview, error)) return false;
    }
    out.request = std::move(request); out.owner = &owner; out.consumed = false;
    out.expires = std::chrono::steady_clock::now() + std::chrono::minutes(5);
    VolumeMetadataPlanAccess::Seal(out, store);
    return true;
}

bool PlanVolumeMetadataCheckpoint(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& cp,
    const NativeVolumeRename& rename, const std::vector<std::uint64_t>& pins,
    AppleVolumeTransactionPlan& out, std::string& error)
{
    out = {}; error.clear();
    if (!ValidatePreimage(source, cp, rename, error)) return false;
    auto superblock = rename.superblock;
    const auto put = [&](std::size_t at, std::uint64_t n) { for (unsigned i = 0; i < 8; ++i) superblock[at + i] = std::byte((n >> (8 * i)) & 255); };
    if (rename.quota_reserve) {
        // Reserve accounting is not maintained: the spaceman reserve totals
        // (sm_fs_reserve_block_count/alloc_count, 0xb8/0xc0) stay as found,
        // so only reserve 0 keeps them consistent. The product keeps 0.
        put(0x48, rename.reserve_blocks); put(0x50, rename.quota_blocks);
    } else {
        std::fill_n(superblock.begin() + 0x2c0, 256, std::byte{});
        std::transform(rename.new_label.begin(), rename.new_label.end(), superblock.begin() + 0x2c0,
            [](char c) { return std::byte(static_cast<unsigned char>(c)); });
    }
    return volume_management::PlanVolumeSuperblock(source, cp, rename.volume, std::move(superblock), pins, out, error);
}

bool VolumeMetadataFromWal(const WriteAheadLog::Record& record, Store::MutationRequest& out)
{
    if ((record.operation != WriteAheadLog::OperationKind::RenameVolume && record.operation != WriteAheadLog::OperationKind::SetVolumeQuotaReserve) ||
        !WriteAheadLog::VolumeRenameIsConsistent(record) || !WriteAheadLog::VolumeQuotaReserveIsConsistent(record)) return false;
    Store::MutationRequest request;
    request.operation = static_cast<Store::MutationOperation>(record.operation); request.path = L"\\";
    request.object_id = record.object_id; request.generation = record.parent_object_id;
    request.inline_payload = record.inline_payload; request.length = request.inline_payload.size();
    out = std::move(request); return true;
}

bool VerifyPublishedVolumeRename(const Store& store, const NativeVolumeRename& rename, std::string& error)
{
    error.clear();
    const auto* current = store.AuthoritativeAppleCheckpointView();
    if (!current || store.PendingMutationCount() || current->container.superblock.xid <= rename.checkpoint ||
        store.Context().volume_object_id != rename.volume || current->container.superblock.uuid_hex != rename.container_uuid)
        return Fail(error, "VolumeRenamePublicationNotObserved");
    Source source(store.Device());
    std::optional<catalog::AppleCheckpointView> preimage; std::vector<AppleRecoveryCheckpointView> history;
    const catalog::AppleCheckpointView* after = nullptr;
    if (current->container.superblock.xid == rename.checkpoint + 1) {
        // Just published: the generation before the current one is the preimage.
        preimage = catalog::LoadAppleCheckpointView(source, 0, source.SizeBytes(), error, rename.checkpoint); after = current;
        if (!preimage) return false;
    } else {
        // Found again after a restart: later generations of this or another volume may
        // have followed. Pick the proof endpoints by generation from the retained chain.
        AppleVolumeReplayBoundary boundary;
        if (!FindAppleVolumeReplayBoundary(source, *current, rename.volume, rename.checkpoint, boundary, error) ||
            !boundary.first_changed_checkpoint_xid) return Fail(error, "VolumeRenamePublicationBoundaryMissing");
        if (!LoadAppleRecoveryCheckpoints(source, *current, {rename.checkpoint}, history, error)) return false;
        if (*boundary.first_changed_checkpoint_xid != rename.checkpoint + 1) return Fail(error, "VolumeRenamePublicationPreimageMismatch");
        for (const auto& entry : history) {
            if (entry.checkpoint.container.superblock.xid == rename.checkpoint) preimage = entry.checkpoint;
            if (entry.checkpoint.container.superblock.xid == rename.checkpoint + 1) after = &entry.checkpoint;
        }
        if (!preimage || !after) return Fail(error, "VolumeRenamePublicationPreimageMissing");
    }
    const auto& before = *preimage;
    if (!ValidatePreimage(source, before, rename, error)) return Fail(error, "VolumeRenamePublicationPreimageMismatch");
    if (before.volumes.size() != after->volumes.size()) return Fail(error, "VolumeRenameSiblingSetChanged");
    for (const auto& old_volume : before.volumes)
    {
        const auto* new_volume = Volume(*after, old_volume.superblock.object_id);
        std::vector<std::byte> a, b;
        if (!new_volume || !ReadSuperblock(source, before, old_volume, a) || !ReadSuperblock(source, *after, *new_volume, b)) return false;
        if (old_volume.superblock.object_id != rename.volume)
        {
            if (a != b) return Fail(error, "VolumeRenameSiblingChanged");
            continue;
        }
        if (a != rename.superblock || !SamePreservedSuperblock(a, b, rename.quota_reserve) || !new_volume->superblock.name_valid ||
            new_volume->superblock.name_utf8 != rename.new_label || new_volume->superblock.uuid_hex != rename.volume_uuid)
            return Fail(error, "VolumeRenamePublishedMetadataMismatch");
        if (rename.quota_reserve && (new_volume->superblock.space.quota_block_count != rename.quota_blocks ||
            new_volume->superblock.space.reserve_block_count != rename.reserve_blocks ||
            (rename.quota_blocks && new_volume->superblock.space.allocated_block_count > rename.quota_blocks)))
            return Fail(error, "VolumeQuotaReservePublishedLimitsMismatch");
        const std::optional<catalog::AppleObjectLocation> old_roots[] = {old_volume.root_tree, old_volume.extentref_tree,
            old_volume.snapshot_metadata_tree, old_volume.file_extent_tree};
        const std::optional<catalog::AppleObjectLocation> new_roots[] = {new_volume->root_tree, new_volume->extentref_tree,
            new_volume->snapshot_metadata_tree, new_volume->file_extent_tree};
        for (unsigned i = 0; i != 4; ++i)
        {
            if (old_roots[i].has_value() != new_roots[i].has_value()) return Fail(error, "VolumeRenameTreeSetChanged");
            if (!old_roots[i]) continue;
            // The trees stay where they are; 1.0.7 and older rewrote them.
            if (old_roots[i]->physical_block == new_roots[i]->physical_block && old_volume.superblock.omap_oid == new_volume->superblock.omap_oid) continue;
            std::vector<catalog::BtreeRecord> left, right;
            if (!ReadTree(source, before, old_volume, *old_roots[i], left, error) ||
                !ReadTree(source, *after, *new_volume, *new_roots[i], right, error) || !EqualRecords(left, right))
                return Fail(error, "VolumeRenameTreeRecordsChanged");
        }
    }
    return true;
}

Result ApplyVolumeMetadata(Owner& owner, TransactionManager& journal, VolumeRenamePlan& plan, VolumeRenameObserver observer = {})
{
    Result result;
    const bool already_consumed = plan.consumed;
    plan.consumed = true;
    if (already_consumed || plan.owner != &owner || std::chrono::steady_clock::now() >= plan.expires)
    { result.error = "VolumeRenamePlanInvalidOrConsumed"; return result; }
    NativeVolumeRename rename;
    if (!owner.CheckpointCensusRequired() || !DecodeNativeVolumeMetadata(plan.request.inline_payload, rename) ||
        journal.JournalPath().empty() || journal.CurrentState() != TransactionManager::State::Idle || journal.PendingMutationCount() ||
        !journal.RecoveryStateValid() || journal.HasUnappliedAcceptedWork())
    { result.error = "VolumeRenameOwnerConflict"; return result; }
    observer.Mark("rename.journal-debt");
    std::vector<TransactionManager::AcceptedTransaction> existing;
    if (!journal.LoadAcceptedTransactionsSinceCleanup(existing) || !existing.empty())
    { result.error = "VolumeRenameJournalDebt"; return result; }
    if (!VolumeMetadataPlanAccess::Matches(plan, owner.FindSessionStore(rename.volume)))
    { result.error = "VolumeRenamePlanChanged"; return result; }
    const auto fault = [&](std::string_view stage) { return plan.fault_hook_for_tests && plan.fault_hook_for_tests(stage); };
    bool acceptance_started = false;
    std::uint64_t sequence = 0;
    try
    {
        observer.Mark("rename.coordinator");
        result = owner.Commit(rename.volume, {plan.request},
            [&](const auto& requests, const auto& identities, std::uint64_t xid, auto& pins, std::string& error) {
                observer.Mark("rename.acceptance");
                if (requests.size() != 1 || identities.size() != 1 || xid != rename.checkpoint ||
                    requests[0].inline_payload != plan.request.inline_payload || identities[0].object_id != rename.volume ||
                    identities[0].generation != xid + 1) return Fail(error, "VolumeRenameAcceptanceIdentityMismatch");
                if (fault("before-acceptance")) return Fail(error, "VolumeMetadataInjectedBeforeAcceptance");
                // Last source/identity/census proof while the coordinator still
                // holds serialization and before a byte enters accepted WAL.
                const auto* live = owner.FindSessionStore(rename.volume);
                if (!live) return Fail(error,"VolumeRenameSessionMissing");
                if (!ValidateVolumeMetadataMutation(*live, requests[0], error)) return false;
                TransactionManager::MutationIntent intent;
                intent.kind = rename.quota_reserve ? TransactionManager::MutationKind::SetVolumeQuotaReserve : TransactionManager::MutationKind::RenameVolume; intent.path = L"\\";
                intent.object_id = rename.volume; intent.generation = xid + 1;
                intent.inline_payload = requests[0].inline_payload;
                intent.length = intent.payload_length = intent.inline_payload.size();
                if (!Hash(intent.inline_payload, intent.payload_checksum)) return Fail(error, "VolumeRenameAcceptanceHashFailed");
                acceptance_started = true;
                if (!journal.Begin() || !journal.RecordMutation(intent) || !journal.Accept(xid))
                    return Fail(error, "VolumeRenameDurableAcceptanceFailed");
                sequence = journal.Watermarks().accepted_sequence;
                const bool accepted = sequence && journal.LoadRequiredCheckpointXidsSinceCleanup(pins, &error);
                observer.Mark("rename.publication");
                return accepted;
            }, {}, {}, false, {},
            [&](const Store& live, auto& requests, std::string& error) {
                observer.Mark("rename.validate");
                const bool valid = requests.size() == 1 && ValidateVolumeMetadataMutation(live, requests[0], error);
                observer.Mark("rename.stage-checkpoint");
                return valid;
            },
            [&](const Store& live, std::uint64_t, std::string& error) {
                observer.Mark("rename.verify");
                const bool verified = VerifyPublishedVolumeRename(live, rename, error);
                observer.Mark("rename.coordinator-complete");
                return verified;
            });
        if (result.commit_status_code == static_cast<int>(Store::CommitStatus::Committed) &&
            result.committed && !result.commit_recovery_required)
        {
            observer.Mark("rename.finalize");
            if (fault("before-durable-watermark")) result.error="VolumeMetadataInjectedBeforeDurable";
            else if (!journal.MarkApfsDurableThrough(sequence)) result.error="VolumeMetadataDurableWatermarkFailed";
            else if (fault("before-cleanup")) result.error="VolumeMetadataInjectedBeforeCleanup";
            else if (Finalize(owner, journal, rename.volume, sequence, result.error)) {
                // A crash here has no debt; the fresh owner must see an empty
                // WAL suffix and must never publish the operation twice.
                if (!fault("after-cleanup")) return result;
                result.error="VolumeMetadataInjectedAfterCleanup";
                result.commit_recovery_required=true;
                result.commit_status_code=static_cast<int>(Store::CommitStatus::InvariantFailed);
                return result;
            }
        }
    }
    catch (...) { result.error = "VolumeRenameException"; }
    if (acceptance_started)
    {
        // Even ambiguous acceptance keeps its source checkpoint owned until
        // canonical startup recovery proves publication and cleans the WAL.
        result.commit_recovery_required = true;
        result.commit_recovery_reason = L"VolumeRenameRequiresRecovery";
        result.commit_status_code = static_cast<int>(Store::CommitStatus::InvariantFailed);
        std::vector<std::uint64_t> pins{rename.checkpoint}; std::string error;
        for (const auto& entry : owner.CheckpointCensusSnapshot())
            if (entry.volume_object_id == rename.volume) pins.insert(pins.end(), entry.required_checkpoint_xids.begin(), entry.required_checkpoint_xids.end());
        (void)owner.UpdateRequiredCheckpointXids(rename.volume, pins, error, true);
    }
    return result;
}

static std::optional<bool> ReplayVolumeMetadata(Owner& owner, TransactionManager& journal, std::uint64_t oid, std::string& error, bool limits)
{
    std::vector<TransactionManager::AcceptedTransaction> transactions;
    if (!journal.LoadAcceptedTransactionsSinceCleanup(transactions, &error)) return false;
    bool found = false;
    for (const auto& tx : transactions) for (const auto& record : tx.mutations)
        found |= record.operation == (limits ? WriteAheadLog::OperationKind::SetVolumeQuotaReserve : WriteAheadLog::OperationKind::RenameVolume);
    if (!found) return std::nullopt;
    if (!owner.CheckpointCensusRequired() || transactions.size() != 1 || transactions[0].mutations.size() != 1)
        return Fail(error, "VolumeRenameReplayNotIsolated");
    const auto& tx = transactions[0];
    Store::MutationRequest request; NativeVolumeRename rename;
    if (!VolumeMetadataFromWal(tx.mutations[0], request) || !DecodeNativeVolumeMetadata(request.inline_payload, rename) ||
        rename.volume != oid || rename.checkpoint != tx.preimage_checkpoint_xid) return Fail(error, "VolumeRenameReplayIdentityInvalid");
    std::vector<std::uint64_t> pins;
    if (!journal.LoadRequiredCheckpointXidsSinceCleanup(pins, &error) ||
        !owner.UpdateRequiredCheckpointXids(oid, pins, error, true) || !owner.RefreshSessionForRecovery(oid, error)) return false;
    auto* store = owner.FindSessionStore(oid);
    if (!store) return Fail(error, "VolumeRenameReplaySessionMissing");
    if (store->CheckpointXid() == rename.checkpoint)
    {
        const auto result = owner.Commit(oid, {request}, {}, {}, {}, true, rename.checkpoint, {},
            [&](const Store& live, std::uint64_t, std::string& why) { return VerifyPublishedVolumeRename(live, rename, why); });
        if (!result.committed || result.commit_recovery_required || result.commit_status_code != static_cast<int>(Store::CommitStatus::Committed))
        { error = result.error; return false; }
    }
    else if (!owner.InspectCurrentSession(oid,
        [&](const Store& live, std::string& why) { return VerifyPublishedVolumeRename(live, rename, why); },
        error, true)) return false;
    return Finalize(owner, journal, oid, tx.accepted_sequence, error);
}
bool PrepareVolumeRename(Owner& owner, std::uint64_t oid, std::string_view label, VolumeRenamePlan& out, std::string& error)
{ return PrepareVolumeMetadata(owner, oid, label, {}, out, error); }
bool PrepareVolumeQuotaReserve(Owner& owner, std::uint64_t oid, std::uint64_t quota, std::uint64_t reserve, VolumeQuotaReservePlan& out, std::string& error)
{ return PrepareVolumeMetadata(owner, oid, {}, {{reserve, quota}}, out, error); }
bool ValidateVolumeRenameMutation(const Store& store, const Store::MutationRequest& request, std::string& error)
{ return request.operation == Store::MutationOperation::RenameVolume && ValidateVolumeMetadataMutation(store, request, error); }
bool PlanVolumeRenameCheckpoint(const catalog::RandomAccessSource& source, const catalog::AppleCheckpointView& cp,
    const NativeVolumeRename& rename, const std::vector<std::uint64_t>& pins, AppleVolumeTransactionPlan& out, std::string& error)
{ return !rename.quota_reserve && PlanVolumeMetadataCheckpoint(source, cp, rename, pins, out, error); }
bool VolumeRenameFromWal(const WriteAheadLog::Record& record, Store::MutationRequest& out)
{ return record.operation == WriteAheadLog::OperationKind::RenameVolume && VolumeMetadataFromWal(record, out); }
Result ApplyVolumeRename(Owner& owner, TransactionManager& journal, VolumeRenamePlan& plan, VolumeRenameObserver observer)
{ if (plan.request.operation != Store::MutationOperation::RenameVolume) { plan.consumed=true; Result r; r.error="VolumeRenamePlanKindMismatch"; return r; } return ApplyVolumeMetadata(owner, journal, plan, observer); }
Result ApplyVolumeQuotaReserve(Owner& owner, TransactionManager& journal, VolumeQuotaReservePlan& plan)
{ if (plan.request.operation != Store::MutationOperation::SetVolumeQuotaReserve) { plan.consumed=true; Result r; r.error="VolumeQuotaReservePlanKindMismatch"; return r; } return ApplyVolumeMetadata(owner, journal, plan); }
std::optional<bool> ReplayVolumeRename(Owner& owner, TransactionManager& journal, std::uint64_t oid, std::string& error)
{ return ReplayVolumeMetadata(owner, journal, oid, error, false); }
std::optional<bool> ReplayVolumeQuotaReserve(Owner& owner, TransactionManager& journal, std::uint64_t oid, std::string& error)
{ return ReplayVolumeMetadata(owner, journal, oid, error, true); }

}
