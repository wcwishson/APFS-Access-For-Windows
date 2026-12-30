#pragma once

bool TestNativeSparseReinitializationReplay()
{
    using Store = apfsaccess::rw::MetadataStore;
    HostNativeSparse340Fixture owned;
    if (!Require(owned.Initialize(), "native replay fixture initializes")) return false;
    const auto before = ReadFileBytes(owned.fixture.image.path);
    for (unsigned restart = 0; restart < 3; ++restart)
    {
        Store fresh(owned.fixture.volume);
        if (!Require(fresh.PrepareNativeWritePath(), "native restart preparation succeeds")) return false;
        const bool replayed = fresh.ReplayOrRecover();
        if (!replayed) std::wcerr << L"Sparse startup replay: " << fresh.RecoveryReason() << L'\n';
        if (!Require(replayed && fresh.ReplayOrRecover() && fresh.VerifyIntegrity(),
                "native startup replay retains complete sparse projection and is idempotent")) return false;
        const auto original = fresh.LookupCommittedInodeByPath(L"\\original");
        const auto alias = fresh.LookupCommittedInodeByPath(L"\\alias");
        std::vector<std::byte> bytes;
        if (!Require(original && alias && original->object_id == alias->object_id &&
                original->logical_size == owned.tail + 12288 && original->allocation_size == 24576 &&
                fresh.ReadCommittedFileRange(L"\\original", 0, 12288, bytes) &&
                bytes == std::vector<std::byte>(12288, std::byte{0x31}) &&
                fresh.ReadCommittedFileRange(L"\\alias", 12288, 8192, bytes) &&
                bytes == std::vector<std::byte>(8192) &&
                fresh.ReadCommittedFileRange(L"\\original", owned.tail, 12288, bytes) &&
                bytes == std::vector<std::byte>(12288, std::byte{0xa7}),
                "restart preserves native names, hardlink identity, mapped canaries, holes and allocation")) return false;
    }
    return Require(before == ReadFileBytes(owned.fixture.image.path),
        "startup reconstruction does not publish or modify the image");
}
