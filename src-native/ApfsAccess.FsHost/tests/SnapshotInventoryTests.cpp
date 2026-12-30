// The snapshot list of a mounted drive: real host handlers and engine, no WinFsp mount.
#define APFSACCESS_FSHOST_UNIT_TEST 1
#include "../src/main.cpp"
namespace { using BtreeRecord = apfsaccess::catalog::BtreeRecord; }
#define SNAPSHOT_RUNTIME_TEST_HELPERS_ONLY
#include "SnapshotRuntimeTests.cpp"
#include <future>

namespace {
struct HostSnapshots
{
    std::unique_ptr<Owner> owner;
    std::vector<std::unique_ptr<MountContext>> contexts;
    HostSnapshots(const std::string& image, std::uint64_t base)
    {
        std::string error;
        owner = Owner::Open(std::filesystem::absolute(image).string(), base, error,
            CatalogLoadPolicy::StrictApple, true, true);
        Check(!!owner, "host owner: " + error);
        for (auto oid : {101ull, 102ull})
        {
            auto context = std::make_unique<MountContext>();
            auto& c = *context;
            c.args.device = std::filesystem::absolute(image).wstring();
            c.args.device_offset_bytes = base;
            c.args.container_id = Utf8ToWide(owner->ContainerUuidHex());
            c.args.recovery_identity = L"apfs-vol:" + c.args.container_id + L":" + std::to_wstring(oid);
            c.args.volume_object_id = oid;
            c.args.volume = L"Data";
            c.args.container_manifest = L"test-manifest";
            c.args.readwrite = true;
            c.args.write_backend = L"Native";
            c.native_write_enabled = true;
            c.tx_journal_file = std::filesystem::absolute(image + "." + std::to_string(oid) + ".wal");
            c.tx_manager = std::make_unique<Tx>(L"Strict");
            c.tx_manager->SetJournalPath(c.tx_journal_file.wstring());
            c.tx_manager->SetVolumeIdentity(c.args.recovery_identity);
            Check(c.tx_manager->AcquireJournalOwnership(error), "journal lease: " + error);
            std::wstring mount_error;
            Check(MountManifestSession(*owner, c.args, c, mount_error), "host session: " + WideToUtf8(mount_error));
            contexts.push_back(std::move(context));
        }
        Check(InitializeManifestCheckpointCensus(*owner, contexts, error), "host census: " + error);
    }
    MountContext& Context() { return *contexts.front(); }
    ContainerControlRequest Request(ContainerControlAction action)
    {
        ContainerControlRequest request;
        request.request_id = std::string(32, 'a');
        request.volume_object_id = 101;
        request.action = action;
        return request;
    }
};

void HostWire()
{
    const auto token = std::string(64, 'b');
    const auto envelope = "APFS-CONTROL/1\n" + std::string(32, 'a') + "\n" + token + "\nsnapshot-list\n101\n";
    ContainerControlRequest request;
    std::string error, bytes;
    Check(ParseContainerControlRequestContents(envelope, token, request, error) &&
        request.action == ContainerControlAction::SnapshotList, "list authenticated parser");
    Check(!ParseContainerControlRequestContents(envelope, std::string(64, 'c'), request, error), "wrong token");
    Check(!ParseContainerControlRequestContents(envelope + "extra\n", token, request, error), "list trailing data");
    Check(ParseContainerControlRequestContents(envelope, token, request, error), "parse reset");
    for (bool success : {false, true})
    {
        Check(BuildContainerControlResponse(request, {success, "LegacyCode"}, bytes), "legacy encode");
        Check(bytes == "APFS-CONTROL/1\n" + std::string(32, 'a') + "\n" +
            (success ? "ok\n" : "error\n") + "LegacyCode\n", "legacy bytes unchanged");
    }
    std::cout << "PASS authenticated questions and answers\n";
}

void SeedSnapshot(const std::string& image, std::uint64_t oid, const char* name)
{
    const auto suffix = std::to_string(oid);
    Tx journal(L"Strict");
    journal.SetJournalPath(std::filesystem::absolute(image + "." + suffix + ".seed.wal").wstring());
    journal.SetVolumeIdentity(L"apfs-vol:" + std::wstring(32, L'a') + L":" + Utf8ToWide(suffix));
    const auto owner = Open(image, journal);
    Create(*owner, journal, name, oid);
}

// Two mounted volumes; one gets snapshots while the other, and it too, still have changes to save.
void ListWhileMounted()
{
    const std::string image = "mounted.img";
    Fresh(image);
    SeedSnapshot(image, 101, "Before \"the\" trip");
    HostSnapshots host(image, 0);
    const auto list = [&](std::size_t which) {
        auto request = host.Request(ContainerControlAction::SnapshotList);
        std::string bytes;
        const auto result = SnapshotListForControl(*host.contexts[which], *host.owner);
        Check(BuildContainerControlResponse(request, result, bytes) && result.success, "the list: " + result.code);
        return bytes.substr(bytes.find("answer-json/1"));
    };
    const auto one = list(0);
    Check(one.starts_with("answer-json/1\n{\"snapshots\":[{\"xid\":\"") && one.ends_with("\"createTimeNs\":\"1700000000000000000\"}]}\n") &&
        one.find("\"name\":\"Before \\\"the\\\" trip\"") != std::string::npos, "one snapshot: " + one);
    Check(list(1) == "answer-json/1\n{\"snapshots\":[]}\n", "the other volume has none");
    // What waits to be saved neither hinders the list nor shows in it.
    host.Context().pending_native_writes = true;
    host.Context().recovery_active = true;
    Check(list(0) == one, "a busy volume answers too");
    host.Context().pending_native_writes = host.Context().recovery_active = false;
    // More than one page of the snapshot list.
    host.contexts.clear(); host.owner.reset();
    for (int i = 0; i < 70; ++i) SeedSnapshot(image, 102, ("Day " + std::to_string(i)).c_str());
    HostSnapshots again(image, 0);
    std::vector<AppleSnapshotRecord> all; std::string error;
    Check(again.owner->ReadSnapshots(102, all, error) && all.size() == 70 && all.back().name_utf8 == "Day 69", "seventy snapshots: " + error);
    Check(!again.owner->ReadSnapshots(999, all, error) && error == "SnapshotVolumeMissing", "an unknown volume");
    std::cout << "PASS snapshot lists of mounted volumes\n";
}
}

int main()
{
    try
    {
        const auto root = std::filesystem::current_path() / ("snapshot-list-" + std::to_string(GetCurrentProcessId()));
        Check(root.wstring().starts_with(L"D:"), "D: test root required");
        Check(std::filesystem::create_directory(root), "fresh private test directory");
        std::filesystem::current_path(root);
        HostWire(); ListWhileMounted();
        return 0;
    }
    catch (const std::exception& error) { std::cerr << "FAIL " << error.what() << '\n'; return 1; }
}
