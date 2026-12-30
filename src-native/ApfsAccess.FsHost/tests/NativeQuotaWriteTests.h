#pragma once

bool TestQuotaCallbacksPreserveWritableRetry()
{
    for (const bool manifest : {true})
    {
        DirectorySymlinkFixture fixture(manifest);
        auto spec = TwoProjectableVolumeStore();
        if (!manifest) spec.volumes.resize(1);
        spec.authoritative_checkpoint = true;
        spec.authoritative_checkpoint_ring_blocks = 16;
        spec.authoritative_internal_pool_blocks = 16;
        spec.volumes[0].quota_block_count = 8;
        if (!Require(WriteFileBytes(fixture.image.path, apfsaccess::testfixture::BuildStoreImage(spec)) &&
                fixture.Initialize(manifest), "quota callback fixture initializes")) return false;
        auto& c = *fixture.context;
        auto fs = BuildFileSystem(&c);
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        ScopeExit close{[&] { if (handle) CB_Close(&fs, handle); }};
        if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\quota.bin"), FILE_NON_DIRECTORY_FILE,
                GENERIC_READ | GENERIC_WRITE, FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &handle, &info) == STATUS_SUCCESS && handle,
                "quota callbacks create an empty file within quota")) return false;
        const std::vector<std::byte> payload(16384, std::byte{0x5a});
        ULONG done = 999;
        const auto written = CB_Write(&fs, handle, const_cast<std::byte*>(payload.data()), 0,
            static_cast<ULONG>(payload.size()), FALSE, FALSE, &done, &info);
        const auto flushed = written == STATUS_SUCCESS ? CB_Flush(&fs, handle, &info) : written;
        if (flushed != STATUS_DISK_FULL || c.write_degraded || c.recovery_active)
            std::wcerr << L"[DETAIL] quota manifest=" << manifest << L" write=" << FormatNtStatus(written)
                << L" flush=" << FormatNtStatus(flushed) << L" recovery=" << c.runtime_recovery_reason << std::endl;
        if (!Require(flushed == STATUS_DISK_FULL && c.native_write_enabled && !c.write_degraded && !c.recovery_active,
                "quota callback reports disk-full while retaining write access")) return false;
        if (written == STATUS_SUCCESS)
        {
            std::vector<std::byte> actual(payload.size());
            ULONG read = 0;
            if (!Require(done == payload.size() && CB_Read(&fs, handle, actual.data(), 0,
                    static_cast<ULONG>(actual.size()), &read) == STATUS_SUCCESS && read == actual.size() && actual == payload,
                    "acknowledged bytes remain readable after a full-volume flush")) return false;
        }
        if (!Require(CB_SetFileSize(&fs, handle, 0, FALSE, &info) == STATUS_SUCCESS &&
                CB_Flush(&fs, handle, &info) == STATUS_SUCCESS && !c.write_degraded && !c.recovery_active,
                "explicit truncate recovers from quota pressure through normal callbacks")) return false;
        apfsaccess::rw::MetadataStore reopened(fixture.volume);
        if (!Require(reopened.LoadCanonicalState(), "quota callbacks reopen their final checkpoint")) return false;
        const auto inode = reopened.LookupCommittedInodeByPath(L"\\quota.bin");
        if (!Require(inode && inode->logical_size == 0, "quota callback retry persists the explicit empty result")) return false;
    }
    return true;
}
