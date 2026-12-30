#pragma once
// One small file on a one- or two-volume image, opened through the host callbacks. No mount.
struct SingleFileImageFixture
{
    DirectorySymlinkFixture fixture{false};
    std::vector<std::byte> original = std::vector<std::byte>(16384);
    FSP_FILE_SYSTEM fs{};
    PVOID source = nullptr, directory = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    bool Initialize(bool quota = false, bool windows_acl = false, std::uint64_t raw_padding = 0,
        bool case_alias = false, bool flagged_size = false, bool manifest = false)
    {
        using namespace apfsaccess::rw;
        auto builder = TwoProjectableVolumeStore();
        builder.volumes.resize(manifest ? 2 : 1); builder.block_count = 1024;
        builder.authoritative_checkpoint = true; builder.dual_checkpoint = false; builder.xid = 20;
        builder.authoritative_internal_pool_blocks = 16; builder.authoritative_checkpoint_ring_blocks = 16;
        auto& v = builder.volumes.front(); v.incompat = case_alias ? 1 : 0; v.next_object_id = 1000;
        v.additional_file_system_allocated_blocks = 4;
        auto& records = v.filesystem_records; records.clear(); v.extentref_records.clear();
        apfsaccess::catalog::BtreeRecord encoded; std::string error;
        auto add = [&](bool ok) { if (ok) records.push_back(encoded); return ok; };
        AppleInodeRecord root; root.object_id = root.private_id = root.parent_id = 2;
        root.mode = 0040755; root.children_or_links = 1;
        if (!add(EncodeAppleInodeRecord(root, encoded, error))) return false;
        AppleInodeRecord inode; inode.object_id = inode.private_id = 17; inode.parent_id = 2;
        inode.mode = 0100640; inode.owner = 501; inode.group = 20; inode.children_or_links = 1;
        inode.uncompressed_size = raw_padding;
        if (flagged_size) inode.internal_flags |= kAppleInodeHasUncompressedSize;
        inode.create_time = inode.modification_time = inode.change_time = inode.access_time = 1700000000000000000ULL;
        AppleExtendedField stream; stream.type = 8; stream.data.resize(40);
        apfsaccess::testfixture::PutU64LE(stream.data, 0, original.size());
        apfsaccess::testfixture::PutU64LE(stream.data, 8, original.size()); inode.extended_fields.push_back(stream);
        AppleDirectoryRecord link; link.parent_id = 2; link.file_id = 17; link.flags = 8; link.name_utf8 = "source";
        if (!add(EncodeAppleInodeRecord(inode, encoded, error)) || !add(EncodeAppleDirectoryRecord(link, encoded, error)) ||
            !add(EncodeAppleDataStreamIdRecord({17, 1}, encoded, error)) ||
            !add(EncodeAppleFileExtentRecord({17, 0, 16384, 128, 0, 4096}, encoded, error))) return false;
        for (const auto name : {"user.keep", "com.apple.ResourceFork"})
            if (!add(EncodeAppleXattrRecord({17, name, kAppleXattrDataEmbedded,
                std::vector<std::byte>(quota && std::string_view(name) == "user.keep" ? 2300 : 12, std::byte{0x61})}, encoded, error))) return false;
        AppleSecurityRecord mac_acl; mac_acl.acl_flags = 0x100; mac_acl.entries.push_back({{}, 1, 3});
        std::vector<std::byte> security;
        if (!ApfsExtendedRecordCodec::EncodeSecurity(mac_acl, security, error) ||
            !add(EncodeAppleXattrRecord({17, "com.apple.system.Security", kAppleXattrDataEmbedded, security}, encoded, error))) return false;
        if (windows_acl && !add(EncodeAppleXattrRecord({2, kWindowsSecurityName, kAppleXattrDataEmbedded,
                {std::byte{1}}}, encoded, error))) return false;
        if (!EncodeApplePhysicalExtentRecord({128, 4, kApplePhysicalExtentKindNew, 17, 1}, encoded, error)) return false;
        v.extentref_records.push_back(encoded);
        for (std::size_t i = 0; i < original.size(); ++i) original[i] = std::byte((i * 13 + i / 4096 * 47) % 251);
        for (unsigned i = 0; i < 4; ++i)
            builder.authoritative_seeded_main_blocks.push_back({128 + i,
                std::vector<std::byte>(original.begin() + i * 4096, original.begin() + (i + 1) * 4096)});
        if (case_alias)
        {
            AppleInodeRecord folder = root; folder.object_id = folder.private_id = 18;
            folder.children_or_links = 0;
            AppleDirectoryRecord folder_link; folder_link.parent_id = 2; folder_link.file_id = 18;
            folder_link.flags = 4; folder_link.name_utf8 = "Folder";
            if (!add(EncodeAppleInodeRecord(folder, encoded, error)) ||
                !add(EncodeAppleDirectoryRecord(folder_link, encoded, error))) return false;
        }
        if (!SortAppleBtreeRecords(records, case_alias ? AppleBtreeKeyOrder::FileSystemHashedDirectory :
                AppleBtreeKeyOrder::FileSystemCaseSensitive, error)) return false;
        if (manifest)
        {
            auto& sibling = builder.volumes[1];
            sibling.incompat = v.incompat; sibling.next_object_id = 1000;
            sibling.additional_file_system_allocated_blocks = 4;
            sibling.filesystem_records = records;
            for (auto& record : sibling.filesystem_records)
                if ((apfsaccess::catalog::ReadU64LE(record.key, 0).value_or(0) >> 60) == 8)
                    if (!EncodeAppleFileExtentRecord({17, 0, 16384, 132, 0, 4096}, record, error)) return false;
            sibling.extentref_records.clear();
            if (!EncodeApplePhysicalExtentRecord({132, 4, kApplePhysicalExtentKindNew, 17, 1}, encoded, error)) return false;
            sibling.extentref_records.push_back(encoded);
            for (unsigned i = 0; i != 4; ++i)
                builder.authoritative_seeded_main_blocks.push_back({132 + i, std::vector<std::byte>(4096, std::byte{0x39})});
        }
        auto image = apfsaccess::testfixture::BuildStoreImage(builder);
        if (quota)
        {
            apfsaccess::catalog::VectorRandomAccessSource bytes(image);
            auto view = apfsaccess::catalog::LoadAppleCheckpointView(bytes, 0, bytes.SizeBytes(), error);
            if (!view) return false;
            v.quota_block_count = view->volumes.front().superblock.space.allocated_block_count;
            image = apfsaccess::testfixture::BuildStoreImage(builder);
        }
        if (!WriteFileBytes(fixture.image.path, image) || !fixture.Initialize(manifest)) return false;
        fs = BuildFileSystem(fixture.context.get());
        return true;
    }
    bool Open(UINT32 source_access = FILE_READ_DATA, UINT32 directory_access = FILE_ADD_FILE)
    {
        return CB_Open(&fs, const_cast<PWSTR>(L"\\source"), FILE_OPEN << 24, source_access, &source, &info) == STATUS_SUCCESS &&
            CB_Open(&fs, const_cast<PWSTR>(L"\\"), FILE_DIRECTORY_FILE, directory_access, &directory, &info) == STATUS_SUCCESS;
    }
    ~SingleFileImageFixture() { if (source) CB_Close(&fs, source); if (directory) CB_Close(&fs, directory); }
};

