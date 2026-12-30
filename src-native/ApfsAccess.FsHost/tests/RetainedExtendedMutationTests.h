#pragma once

#include "RetainedGenerationPressureTests.h"

// Include after DirectorySymlinkFixture in FsHostSemanticsTests.cpp.
namespace RetainedExtendedMutationTests
{
using namespace RetainedGenerationPressureTests;
using Operation = Store::MutationOperation;

bool CheckAttribute(Store& store, std::uint64_t object, const std::string& name,
    const std::vector<std::byte>& expected, bool external)
{
    const auto attribute = store.LookupCommittedExtendedAttribute(object, name);
    std::vector<std::byte> bytes(expected.size() + 1);
    std::size_t read = 0;
    if (!Require(attribute && attribute->flags == (external ? apfsaccess::rw::kAppleXattrDataStream :
            apfsaccess::rw::kAppleXattrDataEmbedded) &&
            store.ReadCommittedExtendedAttributeRange(object, name, 0, bytes, read) && read == expected.size(),
            "W09 extended canonical attribute storage kind and exact EOF")) return false;
    bytes.resize(read);
    return Require(bytes == expected && (external || attribute->data == expected),
        "W09 extended canonical attribute bytes equal the original logical input");
}

bool CheckLink(Store& store, const std::wstring& path, std::uint64_t object, const std::wstring& target)
{
    const auto inode = store.LookupCommittedInodeByPath(path);
    const auto utf8 = WideToUtf8(target);
    const std::vector<std::byte> bytes(reinterpret_cast<const std::byte*>(utf8.data()),
        reinterpret_cast<const std::byte*>(utf8.data() + utf8.size()));
    return Require(inode && inode->object_id == object && inode->node_type == Store::NodeType::SymbolicLink &&
        !inode->is_directory && inode->symlink_target_utf8 == utf8 && inode->logical_size == bytes.size(),
        "W09 extended symlink preserves exact UTF-8 target and byte length") &&
        CheckAttribute(store, object, "com.apple.fs.symlink", bytes, false);
}

bool RunReplayIdReservations()
{
    constexpr auto maximum = 0x0fffffffffffffffull;
    for (unsigned scenario = 0; scenario != 5; ++scenario)
    {
        DirectorySymlinkFixture fixture(true);
        auto spec = TwoProjectableVolumeStore();
        spec.volumes.resize(1); spec.authoritative_checkpoint = true; spec.dual_checkpoint = false; spec.xid = 20;
        spec.block_count = 512; spec.authoritative_checkpoint_ring_blocks = 32;
        spec.authoritative_internal_pool_blocks = 64; spec.authoritative_main_free_blocks = 180;
        if (!WriteFileBytes(fixture.image.path, apfsaccess::testfixture::BuildStoreImage(spec)) || !fixture.Initialize(true)) return false;
        auto& store = *fixture.context->metadata_store;
        const auto original = ReadFileBytes(fixture.image.path);
        const auto floor = store.AuthoritativeAppleCheckpointView()->volumes.front().superblock.next_object_id;
        const auto create = [&](const std::wstring& path, std::uint64_t id = 0) {
            Store::MutationRequest request;
            request.operation = Operation::CreateFile; request.path = path; request.object_id = id;
            request.generation = id ? store.CheckpointXid().value_or(0) + 1 : 0;
            return request;
        };
        const auto generated = [&](const std::wstring& path, std::uint64_t expected) {
            Store::PayloadIdentity identity;
            return Require(store.StageMutation(create(path), &identity) == Store::MutationStatus::Applied && identity.object_id == expected,
                "W09 generated ID follows the exact successful replay reservation cursor");
        };
        if (scenario == 0)
        {
            for (const auto id : {maximum + 1, UINT64_MAX})
                if (!Require(store.StageMutation(create(L"\\invalid", id)) != Store::MutationStatus::Applied &&
                        !store.PendingMutationCount() && !store.LookupWorkingInodeByPath(L"\\invalid"),
                        "W09 replay ID outside the 60-bit namespace leaves no staged mutation")) return false;
            if (!generated(L"\\after-invalid", floor)) return false;
        }
        if (scenario == 1)
        {
            if (!Require(store.StageMutation(create(L"\\gap", floor + 100)) == Store::MutationStatus::Applied,
                    "W09 replay ID gap stages") ||
                !Require(store.StageMutation(create(L"\\below-cursor", floor + 50)) == Store::MutationStatus::Applied,
                    "W09 lower replay ID does not lower the cursor")) return false;
            Store::MutationRequest remove;
            remove.operation = Operation::Delete; remove.path = L"\\gap";
            if (!Require(store.StageMutation(remove) == Store::MutationStatus::Applied,
                    "W09 newly created replay inode is deleted in the same batch") ||
                !generated(L"\\after-delete", floor + 101)) return false;
        }
        if (scenario == 2)
        {
            if (!Require(store.StageMutation(create(L"\\near-limit", maximum - 1)) == Store::MutationStatus::Applied,
                    "W09 highest replay reservation advances without integer wrap") ||
                !generated(L"\\last-id", maximum) ||
                !Require(store.StageMutation(create(L"\\exhausted")) != Store::MutationStatus::Applied &&
                        !store.LookupWorkingInodeByPath(L"\\exhausted"),
                        "W09 exhausting the 60-bit namespace refuses another generated ID") ||
                !Require(store.StageMutation(create(L"\\lower-after-exhaustion", floor + 10)) == Store::MutationStatus::Applied &&
                        store.StageMutation(create(L"\\still-exhausted")) != Store::MutationStatus::Applied &&
                        !store.LookupWorkingInodeByPath(L"\\still-exhausted"),
                        "W09 a lower bound ID never revives an exhausted allocator")) return false;
        }
        if (scenario == 3)
        {
            const std::array requests{create(L"\\preview-first", floor + 100), create(L"\\missing-parent\\preview-second", floor + 101)};
            if (!Require(store.PreflightNativeCapacityMutations(requests) != Store::MutationStatus::Applied &&
                    !store.PendingMutationCount() && !store.LookupWorkingInodeByPath(L"\\preview-first") &&
                    !store.LookupWorkingInodeByPath(L"\\missing-parent\\preview-second"),
                    "W09 failed multi-create preview rolls back the earlier ID reservation and namespace") ||
                !generated(L"\\after-failed-preview", floor)) return false;
        }
        if (scenario == 4)
        {
            if (!Require(store.StageMutation(create(L"\\bound-last-id", maximum)) == Store::MutationStatus::Applied &&
                    store.StageMutation(create(L"\\exhausted-after-bound")) != Store::MutationStatus::Applied &&
                    !store.LookupWorkingInodeByPath(L"\\exhausted-after-bound"),
                    "W09 direct maximum bound ID consumes the last allocator identity") ||
                !Require(store.StageMutation(create(L"\\lower-after-bound-maximum", floor + 10)) == Store::MutationStatus::Applied &&
                    store.StageMutation(create(L"\\still-exhausted-after-bound")) != Store::MutationStatus::Applied &&
                    !store.LookupWorkingInodeByPath(L"\\still-exhausted-after-bound"),
                    "W09 direct maximum bound reservation cannot be revived by a lower bound ID")) return false;
        }
        if (!Require(ReadFileBytes(fixture.image.path) == original,
                "W09 ID reservation and exhaustion tests perform no image publication")) return false;
    }
    return true;
}

bool RunPendingCreateAttribute()
{
    DirectorySymlinkFixture fixture(true);
    auto spec = TwoProjectableVolumeStore();
    spec.volumes.resize(1); spec.authoritative_checkpoint = true; spec.dual_checkpoint = false; spec.xid = 20;
    spec.block_count = 512; spec.authoritative_checkpoint_ring_blocks = 32;
    spec.authoritative_internal_pool_blocks = 64; spec.authoritative_main_free_blocks = 180;
    if (!Require(WriteFileBytes(fixture.image.path, apfsaccess::testfixture::BuildStoreImage(spec)) &&
            fixture.Initialize(true), "W09 pending create attribute canonical image initializes")) return false;
    auto& c = *fixture.context;
    const auto xid = c.metadata_store->CheckpointXid().value_or(0);
    const auto floor = c.metadata_store->AuthoritativeAppleCheckpointView()->volumes.front().superblock.next_object_id;
    Store::MutationRequest preview;
    preview.operation = Operation::CreateFile; preview.path = L"\\preview-reservation";
    preview.object_id = floor + 100; preview.generation = xid + 1;
    if (!Require(c.metadata_store->PreflightNativeCapacityMutation(preview) == Store::MutationStatus::Applied &&
            !c.metadata_store->PendingMutationCount() && !c.metadata_store->LookupWorkingInodeByPath(preview.path),
            "W09 explicit create capacity preview restores namespace and pending state")) return false;
    auto invalid = preview;
    invalid.object_id = 0x1000000000000000ull;
    if (!Require(c.metadata_store->StageMutation(invalid) != Store::MutationStatus::Applied &&
            !c.metadata_store->PendingMutationCount() && !c.metadata_store->LookupWorkingInodeByPath(invalid.path),
            "W09 out-of-range replay create refuses without staging or reserving an ID")) return false;
    const auto stage = [&](Store::MutationRequest request, Store::PayloadIdentity& identity) {
        if (!Require(c.metadata_store->StageMutation(request, &identity) == Store::MutationStatus::Applied,
                "W09 pending create attribute original mutation stages")) return false;
        const auto kind = ManifestJournalKindForOperation(request.operation);
        c.pending_native_writes = true;
        return kind && RecordForTest(&c, *kind, request.path, request.secondary_path, request.offset,
            request.length, request.replace_if_exists, 0, request.timestamp_utc, &identity, nullptr, request.inline_payload);
    };
    if (!c.tx_manager->Begin()) return false;
    Store::MutationRequest directory;
    directory.operation = Operation::CreateDirectory; directory.path = L"\\pending-dir";
    Store::PayloadIdentity directory_id, file_id, attribute_id;
    if (!stage(directory, directory_id) || !Require(directory_id.object_id == floor,
            "W09 create preview and refused replay identity do not advance the real allocator")) return false;
    Store::MutationRequest file;
    file.operation = Operation::CreateFile; file.path = L"\\pending-dir\\payload";
    if (!stage(file, file_id)) return false;
    const auto external = BuildPatternPayloadForTest(2 * Block + 83, 0x68);
    Store::MutationRequest attribute;
    attribute.operation = Operation::SetExtendedAttribute; attribute.path = file.path;
    attribute.secondary_path = L"com.apple.ResourceFork";
    attribute.inline_payload = external; attribute.length = external.size();
    if (!stage(attribute, attribute_id)) return false;
    std::uint64_t accepted = 0;
    if (!c.payload_spool->FlushDirtyState() ||
        !AcceptStagedByHand(c, L"W09PendingCreateAttribute", &accepted)) return false;
    const auto original = ReadFileBytes(fixture.image.path);
    const auto wal = ReadFileBytes(c.session_root / "accepted.wal");
    if (!Reopen(fixture, true)) return false;
    auto& r = *fixture.context;
    unsigned publications = 0;
    r.metadata_store->SetCommitStageHook([&](std::string_view point) {
        if (point == "before-apple-publish") ++publications;
        return true;
    });
    const auto valid = [&](Store& store) {
        const auto parent = store.LookupCommittedInodeByPath(directory.path);
        const auto child = store.LookupCommittedInodeByPath(file.path);
        const auto fork = store.LookupCommittedExtendedAttribute(file_id.object_id, "com.apple.ResourceFork");
        const auto stream = fork ? apfsaccess::catalog::ReadU64LE(fork->data, 0).value_or(0) : 0;
        return Require(parent && parent->is_directory && parent->object_id == directory_id.object_id &&
            child && child->object_id == file_id.object_id && file_id.object_id == floor + 1 && child->logical_size == 0 &&
            stream == floor + 2 && stream != directory_id.object_id,
            "W09 pending create replay reserves exact inode IDs before external stream allocation") &&
            CheckAttribute(store, file_id.object_id, "com.apple.ResourceFork", external, true);
    };
    if (!Require(RecoverForTest(r) && publications == 1 &&
            r.tx_manager->Watermarks().accepted_sequence == accepted &&
            r.tx_manager->Watermarks().apfs_durable_sequence == accepted &&
            r.tx_manager->Watermarks().cleanup_sequence == accepted,
            "W09 original pending create plus external xattr publishes exactly once after restart") ||
        !valid(*r.metadata_store)) return false;
    std::vector<std::byte> stable;
    if (!r.metadata_store->Device().ReadForVerification(0, original.size(), stable)) return false;
    const auto completed = ReadFileBytes(r.tx_journal_file);
    if (!Require(stable != original && completed.size() > wal.size() &&
            std::equal(wal.begin(), wal.end(), completed.begin()) &&
            RecoverForTest(r) && publications == 1 &&
            completed == ReadFileBytes(r.tx_journal_file),
            "W09 pending create replay appends receipts and repeated recovery preserves original WAL")) return false;
    std::vector<std::byte> repeated;
    if (!Require(r.metadata_store->Device().ReadForVerification(0, stable.size(), repeated) && stable == repeated,
            "W09 repeated pending create recovery preserves all committed image bytes")) return false;
    CloseSession(r);
    Store fresh(fixture.volume);
    return Require(fresh.PrepareNativeWritePath(), "W09 pending create independent canonical reopen") && valid(fresh);
}
}
