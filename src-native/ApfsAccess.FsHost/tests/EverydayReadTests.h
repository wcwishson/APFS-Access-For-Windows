#pragma once
// What makes everyday work quick must never show old or foreign bytes: small reads that are read ahead, reads
// while the drive is being saved, and programs that save a document by swapping names.

struct OpenedFile
{
    FSP_FILE_SYSTEM& fs;
    PVOID handle = nullptr;
    OpenedFile(FSP_FILE_SYSTEM& f, const wchar_t* path, UINT32 access, UINT32 kind = FILE_NON_DIRECTORY_FILE) : fs(f)
    {
        FSP_FSCTL_FILE_INFO info{};
        if (CB_Open(&fs, const_cast<PWSTR>(path), kind | (FILE_OPEN << 24), access, &handle, &info) != STATUS_SUCCESS)
            handle = nullptr;
    }
    ~OpenedFile() { if (handle) CB_Close(&fs, handle); }
    bool Reads(std::span<const std::byte> expected, std::uint64_t offset)
    {
        std::vector<std::byte> bytes(expected.size() + 1); // never without a buffer
        ULONG done = 0;
        return CB_Read(&fs, handle, bytes.data(), offset, static_cast<ULONG>(expected.size()), &done) == STATUS_SUCCESS &&
            done == expected.size() && std::equal(expected.begin(), expected.end(), bytes.begin());
    }
    bool Writes(std::span<const std::byte> bytes, std::uint64_t offset)
    {
        ULONG done = 0;
        FSP_FSCTL_FILE_INFO info{};
        return CB_Write(&fs, handle, const_cast<std::byte*>(bytes.data()), offset, static_cast<ULONG>(bytes.size()), FALSE, FALSE,
            &done, &info) == STATUS_SUCCESS && done == bytes.size();
    }
};

bool TestSmallReadsSeeEveryChange()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    constexpr std::size_t kPiece = 4096;
    auto now = BuildPatternPayloadForTest(1024 * 1024, 5);
    if (!Require(SaveSmallFile(fs, L"\\film", now) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "small reads: the file is saved")) return false;
    OpenedFile reader(fs, L"\\film", FILE_READ_DATA), writer(fs, L"\\film", FILE_WRITE_DATA);
    if (!Require(reader.handle && writer.handle, "small reads: two programs have it open")) return false;
    std::minstd_rand random(17);
    std::uint64_t at = 0;
    for (int step = 0; step < 1500; ++step)
    {
        // Mostly the next piece; now and then somewhere else, a change just ahead of the reader, a save.
        const auto what = random() % 40;
        if (what == 0) at = random() % (now.size() / kPiece) * kPiece;
        if (what <= 2)
        {
            const auto offset = (std::min)(static_cast<std::size_t>(at + random() % (64 * 1024)), now.size() - 5000);
            const auto change = BuildPatternPayloadForTest(1 + random() % 5000, static_cast<std::uint8_t>(step));
            if (!Require(writer.Writes(change, offset), "small reads: another program writes"))
            {
                std::wcerr << L"  step " << step << L", " << change.size() << L" bytes at " << offset << L": " << c.last_native_mutation_failure_status
                    << L" / " << c.last_native_mutation_failure_reason << L" / " << c.runtime_recovery_reason << L"\n";
                return false;
            }
            std::ranges::copy(change, now.begin() + static_cast<std::ptrdiff_t>(offset));
        }
        if ((what == 3 || what == 4) && !Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "small reads: the drive is saved")) return false;
        if (!Require(reader.Reads(std::span(now).subspan(static_cast<std::size_t>(at), kPiece), at), "small reads: every read shows the file as it is now")) return false;
        at = (at + kPiece) % now.size();
    }
    return Require(!c.write_degraded, "small reads: the drive stays healthy");
}

bool TestReadsDuringSavesAreRight()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto music = BuildPatternPayloadForTest(200000, 1);
    auto film = BuildPatternPayloadForTest(400000, 2);
    if (!Require(SaveSmallFile(fs, L"\\music", music) && SaveSmallFile(fs, L"\\film", film) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS,
            "during saves: two files are there")) return false;
    OpenedFile writer(fs, L"\\film", FILE_WRITE_DATA);
    for (int save = 0; save < 25; ++save)
    {
        const auto change = BuildPatternPayloadForTest(120000, static_cast<std::uint8_t>(10 + save));
        const std::size_t offset = static_cast<std::size_t>(save) * 11003;
        if (!Require(writer.handle && writer.Writes(change, offset), "during saves: a change is accepted")) return false;
        std::ranges::copy(change, film.begin() + static_cast<std::ptrdiff_t>(offset));
        std::atomic<bool> saved{false};
        std::atomic<int> wrong{0};
        std::thread other([&] {
            OpenedFile a(fs, L"\\music", FILE_READ_DATA), b(fs, L"\\film", FILE_READ_DATA);
            for (std::size_t at = 0; !wrong && (at == 0 || !saved); at += 30011)
            {
                const auto m = at % (music.size() - 4096), f = at % (film.size() - 70000);
                if (!a.handle || !b.handle || !a.Reads(std::span(music).subspan(m, 4096), m) || !b.Reads(std::span(film).subspan(f, 70000), f)) ++wrong;
            }
        });
        const bool done = CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS;
        saved = true;
        other.join();
        if (!Require(done && wrong == 0, "during saves: another program reads exactly what is in the files")) return false;
    }
    return Require(!c.write_degraded, "during saves: the drive stays healthy");
}

bool TestDocumentSavedBySwappingNames()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto rename = [&](const wchar_t* from, const wchar_t* to) {
        OpenedFile file(fs, from, DELETE);
        return file.handle && CB_Rename(&fs, file.handle, const_cast<PWSTR>(from), const_cast<PWSTR>(to), TRUE) == STATUS_SUCCESS;
    };
    auto text = BuildPatternPayloadForTest(70000, 3);
    if (!Require(SaveSmallFile(fs, L"\\letter.docx", text) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "document: it is there")) return false;
    for (int time = 1; time <= 12; ++time)
    {
        const auto last = text;
        text = BuildPatternPayloadForTest(static_cast<std::size_t>(70000 + time * 997), static_cast<std::uint8_t>(3 + time));
        if (!Require(SaveSmallFile(fs, L"\\~new.tmp", text) && rename(L"\\letter.docx", L"\\~old.tmp") && rename(L"\\~new.tmp", L"\\letter.docx"),
                "document: the names are swapped")) return false;
        {
            OpenedFile letter(fs, L"\\letter.docx", FILE_READ_DATA), old(fs, L"\\~old.tmp", FILE_READ_DATA | DELETE);
            if (!Require(letter.handle && letter.Reads(text, 0) && old.handle && old.Reads(last, 0), "document: each name shows its own contents")) return false;
            CB_Cleanup(&fs, old.handle, const_cast<PWSTR>(L"\\~old.tmp"), FspCleanupDelete);
        }
        if (time % 5 == 0 && !Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "document: the drive is saved in between")) return false;
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "document: everything is saved")) return false;
    apfsaccess::rw::MetadataStore again(fixture.volume);
    std::vector<std::byte> actual;
    return Require(again.LoadCanonicalState() && again.ReadCommittedFileRange(L"\\letter.docx", 0, text.size() + 1, actual) && actual == text &&
        !again.LookupCommittedInodeByPath(L"\\~old.tmp") && !again.LookupCommittedInodeByPath(L"\\~new.tmp"),
        "document: the drive holds the last version and no leftovers");
}

// A few bytes changed in a file larger than the free space: that needs a few blocks, not a second copy of the file.
bool TestSmallChangesOnANearlyFullDrive()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    auto film = BuildPatternPayloadForTest(1000001, 5);
    if (!Require(SaveSmallFile(fs, L"\\film", film) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "nearly full: the file is saved")) return false;
    FSP_FSCTL_VOLUME_INFO space{};
    const auto filler = BuildPatternPayloadForTest(100000, 6);
    for (int i = 0; i < 40; ++i)
    {
        if (!Require(CB_GetVolumeInfo(&fs, &space) == STATUS_SUCCESS, "nearly full: free space is known")) return false;
        if (space.FreeSize < 700000) break;
        if (!Require(SaveSmallFile(fs, (L"\\filler" + std::to_wstring(i)).c_str(), filler) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS,
                "nearly full: other files fill the drive")) return false;
    }
    if (!Require(space.FreeSize < 700000, "nearly full: less is free than the file is long")) return false;
    OpenedFile writer(fs, L"\\film", FILE_WRITE_DATA | FILE_READ_DATA);
    std::minstd_rand random(23);
    int refused = 0;
    for (int step = 0; step < 400; ++step)
    {
        const auto change = BuildPatternPayloadForTest(1 + random() % 5000, static_cast<std::uint8_t>(step));
        const auto offset = step % 50 == 7 ? film.size() - change.size() : random() % (film.size() - change.size());
        if (writer.Writes(change, offset)) std::ranges::copy(change, film.begin() + static_cast<std::ptrdiff_t>(offset));
        else ++refused;
        if (c.write_degraded)
        {
            std::wcerr << L"  step " << step << L", " << change.size() << L" bytes at " << offset << L": " << c.last_native_mutation_failure_status
                << L" / " << c.last_native_mutation_failure_reason << L" / " << c.runtime_recovery_reason << L"\n";
            return Require(false, "nearly full: a write never locks the drive");
        }
        if (step % 60 == 59 && !Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "nearly full: the drive is saved")) return false;
    }
    if (refused) std::wcerr << L"  refused: " << refused << L", free " << space.FreeSize << L"\n";
    return Require(refused == 0, "nearly full: small changes fit") &&
        Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && writer.Reads(film, 0), "nearly full: the file holds every change");
}

// If the estimate of the free space is ever wrong: only the change that does not fit is refused.
bool TestAChangeThatDoesNotFitHarmsNothing()
{
    using Store = apfsaccess::rw::MetadataStore;
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto film = BuildPatternPayloadForTest(1000001, 5);
    auto note = BuildPatternPayloadForTest(20000, 6);
    if (!Require(SaveSmallFile(fs, L"\\film", film) && SaveSmallFile(fs, L"\\note", note) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS,
            "does not fit: two files are saved")) return false;
    OpenedFile writer(fs, L"\\note", FILE_WRITE_DATA | FILE_READ_DATA), reader(fs, L"\\film", FILE_READ_DATA);
    for (int round = 0; round < 3; ++round)
    {
        const auto change = BuildPatternPayloadForTest(3000, static_cast<std::uint8_t>(40 + round));
        if (!Require(writer.Writes(change, 1000) && HasPendingNativeMutations(&c), "does not fit: a change waits to be saved")) return false;
        std::ranges::copy(change, note.begin() + 1000);
        Store::MutationRequest huge{};
        huge.operation = Store::MutationOperation::SetFileSize;
        huge.path = L"\\film";
        huge.length = 64ull << 20;
        {
            MutationCallbackScope scope(&c);
            if (!Require(AcceptManifestBatchWithWalBestEffort(&c, {huge}, 0, L"Test") == ManifestWriteBatchResult::Failed,
                    "does not fit: the change is refused")) return false;
            const auto status = BlockNativeMutationAfterStagingFailure(&c, L"Test");
            if (status != STATUS_DISK_FULL) std::wcerr << L"  status " << std::hex << status << std::dec << L" " << c.runtime_recovery_reason << L"\n";
            if (!Require(status == STATUS_DISK_FULL && !c.write_degraded, "does not fit: the program hears that the drive is full")) return false;
        }
        if (!Require(writer.Reads(note, 0) && reader.Reads(film, 0), "does not fit: every file is as it was")) return false;
    }
    return Require(writer.Writes(BuildPatternPayloadForTest(10, 1), 0) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded,
        "does not fit: the drive goes on working");
}

bool TestTheSizeOfASaveFollowsTheDrive()
{
    constexpr std::uint64_t mb = 1024 * 1024;
    auto part = kFirstSavePartBytes;
    for (int i = 0; i < 12; ++i) part = NextSavePart(part, part, part / mb * 1000 / 50); // a stick with 50 MB/s
    const bool slow = part >= 64 * mb && part <= 80 * mb;
    for (int i = 0; i < 12; ++i) part = NextSavePart(part, part, part / mb * 1000 / 2000); // a fast drive
    const bool fast = part == 512 * mb;
    return slow && fast && NextSavePart(part, 1 * mb, 5000) == part && NextSavePart(part, 100 * mb, 0) == 512 * mb;
}

// A program deletes a file with unsaved contents; before the deletion is complete, another one makes the drive save.
bool TestSavingWhileAFileIsBeingDeleted()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    auto old_text = BuildPatternPayloadForTest(50000, 8);
    if (!Require(SaveSmallFile(fs, L"\\old", old_text) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "being deleted: one file is saved")) return false;
    const auto fresh_text = BuildPatternPayloadForTest(47198, 9), change = BuildPatternPayloadForTest(700, 10);
    for (const bool goes : {false, true})
    {
        const std::wstring fresh_name = goes ? L"\\fresh2" : L"\\fresh1";
        if (!Require(SaveSmallFile(fs, fresh_name.c_str(), fresh_text), "being deleted: a new file waits to be saved")) return false;
        OpenedFile fresh(fs, fresh_name.c_str(), DELETE | FILE_READ_DATA), old(fs, L"\\old", DELETE | FILE_READ_DATA | FILE_WRITE_DATA);
        if (!Require(fresh.handle && old.handle && old.Writes(change, 5001), "being deleted: a change waits to be saved")) return false;
        std::ranges::copy(change, old_text.begin() + 5001);
        if (!Require(CB_SetDelete(&fs, fresh.handle, const_cast<PWSTR>(fresh_name.c_str()), TRUE) == STATUS_SUCCESS &&
                CB_SetDelete(&fs, old.handle, const_cast<PWSTR>(L"\\old"), TRUE) == STATUS_SUCCESS, "being deleted: both are marked")) return false;
        const auto saved = CB_Flush(&fs, nullptr, nullptr);
        if (saved != STATUS_SUCCESS || c.write_degraded) std::wcerr << L"  " << c.runtime_recovery_reason << L" / " << c.last_payload_range_provider_failure << L"\n";
        if (!Require(saved == STATUS_SUCCESS && !c.write_degraded, "being deleted: the drive saves all the same")) return false;
        if (!goes)
        {
            if (!Require(CB_SetDelete(&fs, fresh.handle, const_cast<PWSTR>(fresh_name.c_str()), FALSE) == STATUS_SUCCESS &&
                    CB_SetDelete(&fs, old.handle, const_cast<PWSTR>(L"\\old"), FALSE) == STATUS_SUCCESS &&
                    fresh.Reads(fresh_text, 0) && old.Reads(old_text, 0), "being deleted: a file that stays after all is complete")) return false;
            continue;
        }
        CB_Cleanup(&fs, fresh.handle, const_cast<PWSTR>(fresh_name.c_str()), FspCleanupDelete);
        CB_Cleanup(&fs, old.handle, const_cast<PWSTR>(L"\\old"), FspCleanupDelete);
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "being deleted: everything is saved")) return false;
    apfsaccess::rw::MetadataStore again(fixture.volume);
    std::vector<std::byte> actual;
    return Require(again.LoadCanonicalState() && !again.LookupCommittedInodeByPath(L"\\old") && !again.LookupCommittedInodeByPath(L"\\fresh2") &&
        again.ReadCommittedFileRange(L"\\fresh1", 0, fresh_text.size() + 1, actual) && actual == fresh_text, "being deleted: the drive holds what stayed");
}

// Programs that write a file anew delete it first. What is left to save then can be nothing at all.
bool TestAFileThatComesAndGoesBetweenSaves()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    std::vector<std::byte> text;
    for (unsigned round = 0; round < 4; ++round)
    {
        text = BuildPatternPayloadForTest(20000 + round, round + 1);
        if (!Require(SaveSmallFile(fs, L"\\one", text), "comes and goes: written")) return false;
        if (round == 3) break;
        OpenedFile one(fs, L"\\one", DELETE);
        if (!Require(one.handle && CB_SetDelete(&fs, one.handle, const_cast<PWSTR>(L"\\one"), TRUE) == STATUS_SUCCESS, "comes and goes: marked")) return false;
        CB_Cleanup(&fs, one.handle, const_cast<PWSTR>(L"\\one"), FspCleanupDelete);
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "comes and goes: saved")) return false;
    apfsaccess::rw::MetadataStore again(fixture.volume);
    std::vector<std::byte> actual;
    return Require(again.LoadCanonicalState() && again.ReadCommittedFileRange(L"\\one", 0, text.size() + 1, actual) && actual == text,
        "comes and goes: the drive holds the last one");
}

// The journal can be full, or a part of a long copy complete, at any change: then what waits is saved first.
// By that time the names already show the new state.
bool TestASaveCanComeBeforeAnyChange()
{
    const char* const from = std::getenv("SEED"); // to look at other sequences by hand
    const auto first = from ? static_cast<unsigned>(std::atoi(from)) : 1u;
    for (unsigned seed = first; seed < first + 6; ++seed)
    {
        DirectorySymlinkFixture fixture(true, true);
        if (!fixture.Initialize(true)) return false;
        auto& c = *fixture.context;
        c.args.write_max_dirty_transactions = 128;
        auto fs = BuildFileSystem(&c);
        c.test_only_late_saves = seed % 2 == 0; // the room for a change is only known once its size is
        std::minstd_rand random(seed);
        std::map<std::wstring, std::vector<std::byte>> files;
        std::wstring step;
        PVOID folder = nullptr;
        FSP_FSCTL_FILE_INFO folder_info{};
        if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\d"), FILE_DIRECTORY_FILE, FILE_READ_DATA, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &folder, &folder_info) == STATUS_SUCCESS, "a save first: a folder")) return false;
        CB_Close(&fs, folder);
        const auto fail = [&](const char* what) {
            std::wcerr << L"  seed " << seed << L" " << step << L": " << c.runtime_recovery_reason << L" / " << c.last_payload_range_provider_failure << L" / "
                << c.last_native_mutation_failure_reason << L"\n";
            return Require(false, what);
        };
        for (int i = 0; i < 160; ++i)
        {
            c.save_part_bytes.store(random() % 3 == 0 ? 0 : kFirstSavePartBytes);
            const auto name = L"\\d\\f" + std::to_wstring(random() % 9);
            const auto kind = random() % 10;
            step = std::to_wstring(i) + L" " + name + L" kind " + std::to_wstring(kind) + (c.save_part_bytes.load() ? L"" : L" with a save");
            if (std::getenv("STEPS")) std::wcerr << step << L"\n";
            const auto known = files.find(name);
            if (known == files.end())
            {
                const auto bytes = BuildPatternPayloadForTest(1 + random() % 40000, static_cast<std::uint8_t>(random()));
                if (!SaveSmallFile(fs, name.c_str(), bytes)) return fail("a save first: a new file");
                files[name] = bytes;
            }
            else if (kind == 0)
            {
                // Shorter, and longer again: what comes back is empty.
                OpenedFile file(fs, name.c_str(), FILE_WRITE_DATA | FILE_READ_DATA);
                FSP_FSCTL_FILE_INFO info{};
                const auto shorter = random() % (known->second.size() + 1), longer = shorter + random() % 20000;
                if (!file.handle || CB_SetFileSize(&fs, file.handle, shorter, FALSE, &info) != STATUS_SUCCESS ||
                    (random() % 2 && CB_SetFileSize(&fs, file.handle, longer, FALSE, &info) != STATUS_SUCCESS)) return fail("a save first: a new length");
                known->second.resize(shorter);
                known->second.resize(static_cast<std::size_t>(info.FileSize));
            }
            else if (kind < 3)
            {
                // Saved over, as editors do, while another program has it open. Only the end may be written.
                OpenedFile reader(fs, name.c_str(), FILE_READ_DATA), file(fs, name.c_str(), FILE_WRITE_DATA | FILE_READ_DATA);
                FSP_FSCTL_FILE_INFO info{};
                if (!reader.handle || !file.handle || (random() % 2 && !reader.Reads(known->second, 0)) ||
                    CB_Overwrite(&fs, file.handle, FILE_ATTRIBUTE_ARCHIVE, FALSE, 0, &info) != STATUS_SUCCESS || info.FileSize != 0) return fail("a save first: written over");
                known->second.clear();
                const auto bytes = BuildPatternPayloadForTest(1 + random() % 9000, static_cast<std::uint8_t>(random()));
                const auto offset = random() % 2 ? 0 : random() % 9000;
                if (random() % 5 && !file.Writes(bytes, offset)) return fail("a save first: the new contents");
                else if (static_cast<OpenContext*>(file.handle)->node->file_size)
                {
                    known->second.resize(offset + bytes.size());
                    std::ranges::copy(bytes, known->second.begin() + static_cast<std::ptrdiff_t>(offset));
                }
                if (!reader.Reads(known->second, 0) || !file.Reads(known->second, 0)) return fail("a save first: both see the new contents");
            }
            else if (kind < 5)
            {
                OpenedFile file(fs, name.c_str(), FILE_WRITE_DATA | FILE_READ_DATA);
                const auto bytes = BuildPatternPayloadForTest(1 + random() % 6000, static_cast<std::uint8_t>(random()));
                const auto offset = random() % (known->second.size() + 9000); // may leave a gap at the end
                if (!file.handle || !file.Writes(bytes, offset)) return fail("a save first: a change");
                if (known->second.size() < offset + bytes.size()) known->second.resize(offset + bytes.size());
                std::ranges::copy(bytes, known->second.begin() + static_cast<std::ptrdiff_t>(offset));
            }
            else if (kind < 8)
            {
                auto target = L"\\d\\f" + std::to_wstring(random() % 9);
                if (target == name) continue;
                if (std::getenv("STEPS")) std::wcerr << L"   -> " << target << (files.contains(target) ? L" (replaced)" : L"") << L"\n";
                OpenedFile file(fs, name.c_str(), DELETE);
                auto as_windows_says_it = target;
                as_windows_says_it[1] = L'D';
                if (!file.handle || CB_Rename(&fs, file.handle, const_cast<PWSTR>(name.c_str()), const_cast<PWSTR>(as_windows_says_it.c_str()), TRUE) != STATUS_SUCCESS)
                    return fail("a save first: a new name");
                files[target] = std::move(known->second);
                files.erase(name);
            }
            else
            {
                OpenedFile file(fs, name.c_str(), DELETE);
                if (!file.handle || CB_SetDelete(&fs, file.handle, const_cast<PWSTR>(name.c_str()), TRUE) != STATUS_SUCCESS) return fail("a save first: a deletion");
                if (kind == 8 && CB_Flush(&fs, nullptr, nullptr) != STATUS_SUCCESS) return fail("a save first: saved halfway through a deletion");
                CB_Cleanup(&fs, file.handle, const_cast<PWSTR>(name.c_str()), FspCleanupDelete);
                files.erase(name);
            }
            if (c.write_degraded) return fail("a save first: the drive stays healthy");
            for (const auto& [path, bytes] : files)
            {
                OpenedFile file(fs, path.c_str(), FILE_READ_DATA);
                if (!file.handle || !file.Reads(bytes, 0))
                {
                    std::vector<std::byte> seen(bytes.size() + 1);
                    ULONG count = 0;
                    const auto status = file.handle ? CB_Read(&fs, file.handle, seen.data(), 0, static_cast<ULONG>(seen.size()), &count) : -1;
                    std::size_t at = 0;
                    while (at < count && at < bytes.size() && seen[at] == bytes[at]) ++at;
                    step += L" -> " + path + (file.handle ? L" read " : L" not there ") + std::to_wstring(status) + L", " + std::to_wstring(count) + L" of " +
                        std::to_wstring(bytes.size()) + L", right up to " + std::to_wstring(at);
                    return fail("a save first: every file is right");
                }
            }
        }
        if (CB_Flush(&fs, nullptr, nullptr) != STATUS_SUCCESS || c.write_degraded) return fail("a save first: everything is saved");
        apfsaccess::rw::MetadataStore again(fixture.volume);
        if (!again.LoadCanonicalState()) return fail("a save first: the drive opens again");
        for (int n = 0; n < 9; ++n)
        {
            const auto path = L"\\d\\f" + std::to_wstring(n);
            const auto want = files.find(path);
            std::vector<std::byte> actual;
            step = path;
            if (want == files.end() ? again.LookupCommittedInodeByPath(path).has_value()
                    : !again.ReadCommittedFileRange(path, 0, want->second.size() + 1, actual) || actual != want->second)
                return fail("a save first: the drive holds exactly these files");
        }
    }
    return true;
}

// Windows writes the folders of a new name in capitals. The drive keeps the real spelling, and the save stays a small one.
bool TestCapitalsInTheFolderOfANewName()
{
    DirectorySymlinkFixture fixture(true, true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto text = BuildPatternPayloadForTest(3000, 4);
    const auto folder = [&](const wchar_t* name) {
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        if (CB_Create(&fs, const_cast<PWSTR>(name), FILE_DIRECTORY_FILE, FILE_READ_DATA, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &handle, &info) != STATUS_SUCCESS) return false;
        CB_Cleanup(&fs, handle, const_cast<PWSTR>(name), 0);
        CB_Close(&fs, handle);
        return true;
    };
    const auto rename = [&](const wchar_t* from, const wchar_t* to) {
        OpenedFile file(fs, from, DELETE, 0);
        const auto renamed = file.handle ? CB_Rename(&fs, file.handle, const_cast<PWSTR>(from), const_cast<PWSTR>(to), TRUE) : STATUS_NO_SUCH_FILE;
        const auto saved = CB_Flush(&fs, nullptr, nullptr);
        if (renamed || saved) std::wcerr << L"  " << to << std::hex << L" " << renamed << L" " << saved << std::dec << L" " << c.last_native_mutation_failure_reason << L" " << c.runtime_recovery_reason << L"\n";
        return renamed == STATUS_SUCCESS && saved == STATUS_SUCCESS;
    };
    if (!Require(folder(L"\\Photos") && folder(L"\\Photos\\May") && SaveSmallFile(fs, L"\\Photos\\May\\a.jpg", text) &&
            CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "capitals: folders and a file")) return false;
    if (!Require(rename(L"\\Photos\\May\\a.jpg", L"\\PHOTOS\\MAY\\b.jpg") && SaveSmallFile(fs, L"\\PHOTOS\\new.txt", text) &&
            rename(L"\\Photos\\May", L"\\PHOTOS\\June"), "capitals: new names")) return false;
    const auto spelled = [&](const wchar_t* path) {
        const auto inode = c.metadata_store->LookupCommittedInodeByPath(path);
        if (!inode || inode->full_path != path) std::wcerr << L"  " << (inode ? inode->full_path : L"not there") << L" instead of " << path << L"\n";
        return inode && inode->full_path == path;
    };
    return Require(spelled(L"\\Photos\\June\\b.jpg") && spelled(L"\\Photos\\new.txt") && spelled(L"\\Photos\\June") && !c.write_degraded,
        "capitals: the drive keeps the real spelling");
}

// Copying programs announce the whole length first. What a save in the middle writes is only what has arrived.
bool TestASaveInTheMiddleOfACopy()
{
    DirectorySymlinkFixture fixture(true, true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    auto bytes = BuildPatternPayloadForTest(600000, 5);
    const auto name = L"\\copy.bin";
    if (!Require(SaveSmallFile(fs, name, BuildPatternPayloadForTest(1, 5)), "a save in the middle: a file of one byte")) return false;
    OpenedFile file(fs, name, FILE_WRITE_DATA | FILE_READ_DATA), reader(fs, name, FILE_READ_DATA);
    FSP_FSCTL_FILE_INFO info{};
    if (!Require(file.handle && reader.handle && CB_SetFileSize(&fs, file.handle, bytes.size(), FALSE, &info) == STATUS_SUCCESS,
            "a save in the middle: the announced length")) return false;
    std::vector<std::byte> seen(bytes.size());
    c.save_part_bytes.store(0); // every change saves the ones before it
    std::uint64_t first_blocks = 0;
    for (std::size_t at = 0; at < bytes.size(); at += 60000)
    {
        const auto part = std::span(bytes).subspan(at, 60000);
        if (!Require(file.Writes(std::vector(part.begin(), part.end()), at), "a save in the middle: a part")) return false;
        std::ranges::copy(part, seen.begin() + static_cast<std::ptrdiff_t>(at));
        if (!Require(CB_GetFileInfo(&fs, reader.handle, &info) == STATUS_SUCCESS && info.FileSize == bytes.size() && reader.Reads(seen, 0),
                "a save in the middle: others see the announced length, zeros at its end, and what has arrived")) return false;
        const auto saved = c.metadata_store->LookupCommittedInodeByPath(name);
        if (!Require(saved && saved->logical_size <= (std::max<std::size_t>)(at, 1), "a save in the middle: the drive has only what has arrived")) return false;
        const auto plan = c.metadata_store->SnapshotCommittedFileReadPlan(name, saved->object_id);
        if (at < 120000 || !plan || (!plan->has_single_extent && (!plan->extents_snapshot || plan->extents_snapshot->empty()))) continue;
        const auto begins = plan->has_single_extent ? plan->single_extent.physical_address : plan->extents_snapshot->front().physical_address;
        if (first_blocks == 0) first_blocks = begins;
        if (!Require(begins == first_blocks, "a save in the middle: what is saved stays where it is")) return false;
    }
    if (!Require(CB_Flush(&fs, file.handle, &info) == STATUS_SUCCESS && info.FileSize == bytes.size() && reader.Reads(bytes, 0) && !c.write_degraded,
            "a save in the middle: the finished copy")) return false;
    const auto saved = c.metadata_store->LookupCommittedInodeByPath(name);
    return Require(saved && saved->logical_size == bytes.size(), "a save in the middle: the whole length is saved");
}

// A program can still hold files when a volume is taken away. Windows never reports those handles closed.
bool TestHandlesThatOutliveTheMountAreForgotten()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto text = BuildPatternPayloadForTest(9000, 7);
    PVOID made = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\Photos"), FILE_DIRECTORY_FILE, FILE_READ_DATA, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &made, &info) == STATUS_SUCCESS,
            "taken away: a folder")) return false;
    CB_Close(&fs, made);
    if (!Require(SaveSmallFile(fs, L"\\Photos\\a.jpg", text) && SaveSmallFile(fs, L"\\going", text), "taken away: two files")) return false;

    alignas(FSP_FSCTL_TRANSACT_REQ) static std::byte space[sizeof(FSP_FSCTL_TRANSACT_REQ)]{};
    auto& request = reinterpret_cast<FSP_FSCTL_TRANSACT_REQ&>(space);
    static FSP_FILE_SYSTEM_OPERATION_CONTEXT operation{};
    request.Kind = FspFsctlTransactCreateKind;
    request.Req.Create.AccessToken = 4321ull << 32;
    operation.Request = &request;
    c.api.OperationContext = [] { return &operation; };
    OpenedFile folder(fs, L"\\Photos", FILE_READ_DATA, FILE_DIRECTORY_FILE), photo(fs, L"\\Photos\\a.jpg", FILE_READ_DATA | FILE_WRITE_DATA), going(fs, L"\\going", DELETE);
    c.api.OperationContext = nullptr;
    if (!Require(folder.handle && photo.handle && going.handle && !c.open_programs.empty() &&
            CB_SetDelete(&fs, going.handle, const_cast<PWSTR>(L"\\going"), TRUE) == STATUS_SUCCESS, "taken away: a program holds all three")) return false;

    c.fs = &g_manifest_control_fs;
    c.manifest_mount_attached = c.mount_ready = true;
    c.winfsp_lifecycle_phase = WinFspLifecyclePhase::Dispatching;
    c.api.Stop = StopDispatcherForManifestPartialStartupTest;
    c.api.RemoveMount = RemoveMountForManifestPartialStartupTest;
    c.api.Delete = DeleteFileSystemForManifestPartialStartupTest;
    c.api.Create = CreateFileSystemForManifestControlTest;
    c.api.SetMount = SetMountForManifestControlTest;
    c.api.Start = StartDispatcherForManifestControlTest;
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const bool back = DetachManifestMountForControl(fixture.context).success && AttachManifestMountForControl(fixture.context, now).success;
    for (auto* each : {&folder, &photo, &going}) // as when WinFsp is gone: no Cleanup, no Close
    {
        auto* const context = static_cast<OpenContext*>(std::exchange(each->handle, nullptr));
        if (const auto file = context->file.exchange(INVALID_HANDLE_VALUE); file != INVALID_HANDLE_VALUE) CloseHandle(file);
        delete context;
    }
    if (!Require(back && c.open_programs.empty() && !HasOpenWriteHandles(&c), "taken away: the volume comes back and nothing is open")) return false;
    {
        OpenedFile again(fs, L"\\Photos", DELETE, FILE_DIRECTORY_FILE), stayed(fs, L"\\going", FILE_READ_DATA | DELETE);
        if (!Require(again.handle && CB_Rename(&fs, again.handle, const_cast<PWSTR>(L"\\Photos"), const_cast<PWSTR>(L"\\Pictures"), FALSE) == STATUS_SUCCESS,
                "taken away: the folder can get a new name")) return false;
        if (!Require(stayed.handle && stayed.Reads(text, 0), "taken away: a file whose deletion never happened is there")) return false;
        if (!Require(CB_SetDelete(&fs, stayed.handle, const_cast<PWSTR>(L"\\going"), TRUE) == STATUS_SUCCESS, "taken away: it can be deleted now")) return false;
        CB_Cleanup(&fs, stayed.handle, const_cast<PWSTR>(L"\\going"), FspCleanupDelete);
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "taken away: everything is saved")) return false;
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    std::vector<std::byte> actual;
    return Require(drive.LoadCanonicalState() && drive.ReadCommittedFileRange(L"\\Pictures\\a.jpg", 0, text.size() + 1, actual) && actual == text &&
        !drive.LookupCommittedInodeByPath(L"\\going"), "taken away: the drive holds the result");
}

// A long copy is saved in parts while the program goes on writing, and while another one already looks at the file.
bool TestALongCopyIsSavedInParts()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto film = BuildPatternPayloadForTest(600000, 9);
    PVOID made = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\film"), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA | FILE_WRITE_DATA, FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &made, &info) == STATUS_SUCCESS,
            "in parts: a new file")) return false;
    auto now = film;
    {
        OpenedFile writer(fs, L"\\film", FILE_READ_DATA | FILE_WRITE_DATA), reader(fs, L"\\film", FILE_READ_DATA);
        CB_Close(&fs, made);
        if (!Require(writer.handle && reader.handle, "in parts: two programs have it open")) return false;
        std::minstd_rand random(3);
        const auto before = c.metadata_store->CheckpointXid().value_or(0);
        std::uint64_t saved = before, parts = 0;
        for (std::size_t at = 0; at < film.size();)
        {
            c.save_part_bytes = 100000; // a save chooses the next one by the speed of the drive
            const auto piece = (std::min)(film.size() - at, static_cast<std::size_t>(1 + random() % 30000));
            if (!Require(writer.Writes(std::span(film).subspan(at, piece), at), "in parts: the next piece")) return false;
            at += piece;
            const auto look = random() % at;
            if (!Require(reader.Reads(std::span(now).subspan(look, (std::min)(at - look, std::size_t{50000})), look), "in parts: the other program sees what is written so far")) return false;
            if (random() % 4 == 0) // something in a part that may be on the drive already
            {
                const auto change = BuildPatternPayloadForTest(1 + random() % 3000, static_cast<std::uint8_t>(random()));
                const auto offset = random() % at;
                const auto fits = std::span(change).first((std::min)(change.size(), at - offset));
                if (!Require(writer.Writes(fits, offset), "in parts: an earlier piece again")) return false;
                std::ranges::copy(fits, now.begin() + static_cast<std::ptrdiff_t>(offset));
            }
            if (const auto xid = c.metadata_store->CheckpointXid().value_or(0); xid != saved)
            {
                saved = xid;
                ++parts;
                apfsaccess::rw::MetadataStore drive(fixture.volume);
                if (!Require(drive.LoadCanonicalState(), "in parts: the drive is complete after every part")) return false;
                const auto inode = drive.LookupCommittedInodeByPath(L"\\film");
                std::vector<std::byte> actual;
                if (!Require(inode && inode->logical_size <= at && (inode->logical_size == 0 ||
                        (drive.ReadCommittedFileRange(L"\\film", 0, inode->logical_size, actual) && actual.size() == inode->logical_size)), "in parts: the file on it can be read")) return false;
            }
        }
        if (!Require(parts >= 4, "in parts: it was saved several times on the way")) return false;
        if (!Require(reader.Reads(now, 0) && writer.Reads(now, 0), "in parts: both see all of it")) return false;
        CB_Cleanup(&fs, writer.handle, const_cast<PWSTR>(L"\\film"), 0);
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "in parts: the end is saved")) return false;
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    std::vector<std::byte> actual;
    return Require(drive.LoadCanonicalState() && drive.ReadCommittedFileRange(L"\\film", 0, now.size() + 1, actual) && actual == now,
        "in parts: the drive holds every byte");
}

// Data that comes in many small pieces, one after the other, with the drive saved somewhere in between.
bool TestStreamedPiecesWithASaveInBetween()
{
    for (const int save_at : {0, 1, 37, 119, 120}) // 120: after the last piece, before the file is closed
    {
        DirectorySymlinkFixture fixture(true);
        if (!fixture.Initialize(true)) return false;
        auto& c = *fixture.context;
        c.args.write_max_dirty_transactions = 128;
        auto fs = BuildFileSystem(&c);
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\stream"), FILE_NON_DIRECTORY_FILE, FILE_WRITE_DATA, FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &handle, &info) == STATUS_SUCCESS,
                "streamed: a new file")) return false;
        std::vector<std::byte> all;
        for (int piece = 0; piece <= 120; ++piece)
        {
            if (piece == save_at && !Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "streamed: the drive is saved in between")) return false;
            if (piece == 120) break;
            const auto bytes = BuildPatternPayloadForTest(1 + static_cast<std::size_t>(piece) * 53 % 4500, static_cast<std::uint8_t>(piece));
            ULONG done = 0;
            if (!Require(CB_Write(&fs, handle, const_cast<std::byte*>(bytes.data()), 0, static_cast<ULONG>(bytes.size()), TRUE, FALSE, &done, &info) == STATUS_SUCCESS &&
                    done == bytes.size() && info.FileSize == all.size() + done, "streamed: a piece at the end")) return false;
            all.insert(all.end(), bytes.begin(), bytes.end());
        }
        CB_Cleanup(&fs, handle, const_cast<PWSTR>(L"\\stream"), 0);
        CB_Close(&fs, handle);
        {
            OpenedFile reader(fs, L"\\stream", FILE_READ_DATA);
            if (!Require(reader.handle && reader.Reads(all, 0), "streamed: closed, and every byte is there")) return false;
        }
        if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "streamed: saved")) return false;
        apfsaccess::rw::MetadataStore drive(fixture.volume);
        std::vector<std::byte> actual;
        if (!Require(drive.LoadCanonicalState() && drive.ReadCommittedFileRange(L"\\stream", 0, all.size() + 1, actual) && actual == all,
                "streamed: the drive holds every byte")) return false;
    }
    return true;
}

// Windows may hold the last bytes of a closed file until it is asked for them. Ejecting has to wait for that.
// closes_late: the file is closed when ejecting has already waited for all others.
bool EjectWhileWindowsStillHolds(bool closes_late)
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    static FSP_FILE_SYSTEM fs{};
    fs = BuildFileSystem(&c);
    static std::vector<std::byte> text;
    static std::atomic<int> refusals;
    static std::vector<std::wstring> asked;
    static PVOID held;
    text = BuildPatternPayloadForTest(50000, 21);
    refusals = 5;
    asked.clear();
    held = nullptr;
    c.fs = &fs;
    c.manifest_mount_attached = c.mount_ready = true;
    c.winfsp_lifecycle_phase = WinFspLifecyclePhase::Dispatching;
    c.api.Stop = StopDispatcherForManifestPartialStartupTest;
    c.api.RemoveMount = RemoveMountForManifestPartialStartupTest;
    c.api.Delete = DeleteFileSystemForManifestPartialStartupTest;
    c.api.NotifyBegin = [](FSP_FILE_SYSTEM*, ULONG) -> NTSTATUS { return refusals-- > 0 ? STATUS_CANT_WAIT : STATUS_SUCCESS; };
    c.api.NotifyEnd = [](FSP_FILE_SYSTEM*) -> NTSTATUS { return STATUS_SUCCESS; };
    c.api.Notify = [](FSP_FILE_SYSTEM*, FSP_FSCTL_NOTIFY_INFO* info, SIZE_T) -> NTSTATUS {
        asked.emplace_back(info->FileNameBuf, (info->Size - sizeof(FSP_FSCTL_NOTIFY_INFO)) / sizeof(wchar_t));
        if (!held || asked.back() != L"\\letter") return STATUS_SUCCESS;
        ULONG done = 0;
        FSP_FSCTL_FILE_INFO now{};
        const auto status = CB_Write(&fs, held, text.data() + 20000, 20000, 30000, FALSE, TRUE, &done, &now); // what Windows held
        CB_Close(&fs, std::exchange(held, nullptr));
        return status;
    };
    if (!closes_late) StartDeferredCommitWorker(&c);
    PVOID handle = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    ULONG done = 0;
    if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\draft"), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA | FILE_WRITE_DATA | DELETE, FILE_ATTRIBUTE_ARCHIVE, nullptr, 0, &handle, &info) == STATUS_SUCCESS &&
            CB_SetFileSize(&fs, handle, text.size(), FALSE, &info) == STATUS_SUCCESS &&
            CB_Write(&fs, handle, text.data(), 0, 20000, FALSE, FALSE, &done, &info) == STATUS_SUCCESS &&
            CB_Rename(&fs, handle, const_cast<PWSTR>(L"\\draft"), const_cast<PWSTR>(L"\\letter"), FALSE) == STATUS_SUCCESS, "still held: a file is written and gets its name")) return false;
    held = handle;
    const auto node = static_cast<OpenContext*>(handle)->node;
    CB_Cleanup(&fs, handle, const_cast<PWSTR>(L"\\letter"), 0);
    std::thread late;
    if (closes_late)
    {
        StartDeferredCommitWorker(&c);
        c.mutation_admission_state.fetch_add(1); // the close is still running when nothing new is taken any more
        late = std::thread([&c, node] {
            while (!(c.mutation_admission_state.load() & kMutationAdmissionDrainFlag)) std::this_thread::yield();
            c.written_files.Note(node, {});
            c.mutation_admission_state.fetch_sub(1);
        });
    }
    const bool ejected = DetachManifestMountForControl(fixture.context).success;
    if (late.joinable()) late.join();
    if (!Require(ejected && !held && refusals < 0, "still held: ejecting asks until Windows gives it")) return false;
    if (!Require(asked == std::vector<std::wstring>{L"\\letter"}, "still held: by the name the file has now, once")) return false;
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    std::vector<std::byte> actual;
    return Require(drive.LoadCanonicalState() && drive.ReadCommittedFileRange(L"\\letter", 0, text.size() + 1, actual) && actual == text && !c.write_degraded,
        "still held: the drive holds every byte");
}

bool TestEjectingWaitsForWhatWindowsStillHolds()
{
    return EjectWhileWindowsStillHolds(false) && EjectWhileWindowsStillHolds(true);
}

// A program that keeps one file open and writes small pieces fills the journal several times over.
bool TestAFullJournalIsSavedWhileAFileIsOpen()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    constexpr std::uint64_t kLimit = 300000;
    c.tx_manager->SetJournalMaxBytesForTest(kLimit);
    auto fs = BuildFileSystem(&c);
    auto now = BuildPatternPayloadForTest(120000, 4);
    if (!Require(SaveSmallFile(fs, L"\\database", now), "full journal: a file")) return false;
    std::uint64_t written = 0, saves = 0;
    {
        OpenedFile file(fs, L"\\database", FILE_READ_DATA | FILE_WRITE_DATA);
        std::minstd_rand random(8);
        auto last = c.metadata_store->CheckpointXid();
        for (int step = 0; step < 600; ++step)
        {
            const auto change = BuildPatternPayloadForTest(1 + random() % 4000, static_cast<std::uint8_t>(step));
            const auto offset = random() % (now.size() - change.size());
            if (!Require(file.handle && file.Writes(change, offset), "full journal: every piece is accepted")) return false;
            std::ranges::copy(change, now.begin() + static_cast<std::ptrdiff_t>(offset));
            written += change.size();
            if (c.metadata_store->CheckpointXid() != last) { last = c.metadata_store->CheckpointXid(); ++saves; }
            if (!Require(c.tx_manager->UnsavedJournalBytes() <= kLimit, "full journal: it never holds more than fits")) return false;
        }
        if (!Require(file.Reads(now, 0) && written > 3 * kLimit && saves >= 3, "full journal: it was saved several times while the file was open")) return false;
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "full journal: the end is saved")) return false;
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    std::vector<std::byte> actual;
    return Require(drive.LoadCanonicalState() && drive.ReadCommittedFileRange(L"\\database", 0, now.size() + 1, actual) && actual == now,
        "full journal: the drive holds the last contents");
}

// Someone deletes a folder while a film in it still plays. The film plays on. A small one is kept to the side and
// the folder goes at once; with a large one the folder is not empty until the player closes it.
bool TestAFolderGoesWhileAFileInItIsOpen(bool large)
{
    const auto limit = kKeptForReadersBytes;
    ScopeExit restore{[&] { kKeptForReadersBytes = limit; }};
    if (large) kKeptForReadersBytes = 1;
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto text = BuildPatternPayloadForTest(9000, 5);
    PVOID made = nullptr;
    FSP_FSCTL_FILE_INFO info{};
    const auto remove = [&](OpenedFile& file, const wchar_t* path) {
        const auto status = file.handle ? CB_SetDelete(&fs, file.handle, const_cast<PWSTR>(path), TRUE) : STATUS_NOT_FOUND;
        CB_Cleanup(&fs, file.handle, const_cast<PWSTR>(path), NT_SUCCESS(status) ? FspCleanupDelete : 0);
        return status;
    };
    for (const bool on_close : {false, true}) // true: the folder was opened to be deleted when it is closed
    {
        if (!Require(CB_Create(&fs, const_cast<PWSTR>(L"\\Films"), FILE_DIRECTORY_FILE, FILE_READ_DATA, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &made, &info) == STATUS_SUCCESS,
                "a film plays: a folder")) return false;
        CB_Close(&fs, made);
        if (!Require(SaveSmallFile(fs, L"\\Films\\a", text) && SaveSmallFile(fs, L"\\Films\\b", text) && (on_close || CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS),
                "a film plays: two files")) return false;
        {
            OpenedFile player(fs, L"\\Films\\a", FILE_READ_DATA);
            {
                OpenedFile a(fs, L"\\Films\\a", DELETE), b(fs, L"\\Films\\b", DELETE);
                if (!Require(player.handle && remove(a, L"\\Films\\a") == STATUS_SUCCESS && remove(b, L"\\Films\\b") == STATUS_SUCCESS, "a film plays: both files are deleted")) return false;
            }
            {
                OpenedFile folder(fs, L"\\Films", DELETE, FILE_DIRECTORY_FILE);
                if (on_close) CB_Cleanup(&fs, folder.handle, const_cast<PWSTR>(L"\\Films"), FspCleanupDelete);
                else if (!Require(remove(folder, L"\\Films") == (large ? STATUS_DIRECTORY_NOT_EMPTY : STATUS_SUCCESS), "a film plays: the folder waits only for a large film")) return false;
            }
            if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "a film plays: the drive can still be saved")) return false;
            if (!Require(player.Reads(text, 0), "a film plays: it goes on")) return false;
            if (!Require(SaveSmallFile(fs, on_close ? L"\\other2" : L"\\other", text), "a film plays: other files are not affected")) return false;
        }
        OpenedFile folder(fs, L"\\Films", DELETE, FILE_DIRECTORY_FILE);
        if (!Require(on_close || !large ? !folder.handle : remove(folder, L"\\Films") == STATUS_SUCCESS, "a film plays: afterwards the folder goes")) return false;
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "a film plays: everything is saved")) return false;
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    return Require(drive.LoadCanonicalState() && !drive.LookupCommittedInodeByPath(L"\\Films") && drive.LookupCommittedInodeByPath(L"\\other"),
        "a film plays: the drive holds what is left");
}

// The Windows file cache can hold on to a file that every program has closed, for as long as the volume is
// mounted. The file, its folder and its name are free all the same, and the next file of that name is not mixed up with it.
bool TestTheFileCacheDoesNotHoldUpADelete(bool large)
{
    const auto limit = kKeptForReadersBytes;
    ScopeExit restore{[&] { kKeptForReadersBytes = limit; }};
    if (large) kKeptForReadersBytes = 1;
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto before = BuildPatternPayloadForTest(9000, 5), after = BuildPatternPayloadForTest(9000, 77);
    FSP_FSCTL_FILE_INFO info{};
    const auto folder = [&] {
        PVOID made = nullptr;
        const auto status = CB_Create(&fs, const_cast<PWSTR>(L"\\Old"), FILE_DIRECTORY_FILE, FILE_READ_DATA, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &made, &info);
        if (made) CB_Close(&fs, made);
        return status == STATUS_SUCCESS;
    };
    const auto remove = [&](const wchar_t* path, UINT32 options) {
        OpenedFile file(fs, path, DELETE, options);
        const auto status = file.handle ? CB_SetDelete(&fs, file.handle, const_cast<PWSTR>(path), TRUE) : STATUS_NOT_FOUND;
        if (file.handle) CB_Cleanup(&fs, file.handle, const_cast<PWSTR>(path), NT_SUCCESS(status) ? FspCleanupDelete : 0);
        return status == STATUS_SUCCESS;
    };
    for (const bool saved : {true, false})
    {
        if (!Require(folder() && SaveSmallFile(fs, L"\\Old\\a", before) && (!saved || CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS), "cache keeps a file: a folder with a file")) return false;
        OpenedFile cached(fs, L"\\Old\\a", FILE_READ_DATA);
        if (!Require(cached.Reads(before, 0), "cache keeps a file: it is read")) return false;
        CB_Cleanup(&fs, cached.handle, const_cast<PWSTR>(L"\\Old\\a"), 0);
        if (!Require(remove(L"\\Old\\a", 0) && remove(L"\\Old", FILE_DIRECTORY_FILE), "cache keeps a file: file and folder are deleted")) return false;
        if (!Require(folder() && SaveSmallFile(fs, L"\\Old\\a", after), "cache keeps a file: the names are free again")) return false;
        if (!Require(!cached.Reads(after, 0), "cache keeps a file: the new file is not taken for the old one")) return false;
        OpenedFile now(fs, L"\\Old\\a", FILE_READ_DATA);
        if (!Require(now.Reads(after, 0) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "cache keeps a file: the new one is saved")) return false;
        CB_Close(&fs, std::exchange(cached.handle, nullptr));
        if (!Require(now.Reads(after, 0), "cache keeps a file: letting go of the old one changes nothing")) return false;
        CB_Close(&fs, std::exchange(now.handle, nullptr));
        if (!Require(remove(L"\\Old\\a", 0) && remove(L"\\Old", FILE_DIRECTORY_FILE) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "cache keeps a file: everything goes")) return false;
    }
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    return Require(drive.LoadCanonicalState() && !drive.LookupCommittedInodeByPath(L"\\Old"), "cache keeps a file: the drive is empty");
}

// Windows fills and saves its file cache through the first handle it knows, whatever that one was opened for.
bool TestTheFileCacheMayUseAnyHandle()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    auto now = BuildPatternPayloadForTest(70000, 5);
    if (!Require(SaveSmallFile(fs, L"\\mapped", now) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS, "file cache: a file is saved")) return false;
    for (const UINT32 access : {FILE_READ_DATA, FILE_APPEND_DATA})
    {
        OpenedFile first(fs, L"\\mapped", access);
        const auto change = BuildPatternPayloadForTest(4096, static_cast<std::uint8_t>(access + 40));
        const auto write = [&](std::uint64_t offset, BOOLEAN from_cache, ULONG& done) {
            FSP_FSCTL_FILE_INFO info{};
            return CB_Write(&fs, first.handle, const_cast<std::byte*>(change.data()), offset, static_cast<ULONG>(change.size()), FALSE, from_cache, &done, &info);
        };
        ULONG done = 0;
        if (!Require(first.handle && write(8192, TRUE, done) == STATUS_SUCCESS && done == change.size(), "file cache: a change is saved through this handle")) return false;
        std::ranges::copy(change, now.begin() + 8192);
        if (access == FILE_READ_DATA && !Require(write(0, FALSE, done) == STATUS_ACCESS_DENIED, "file cache: a program still may not write through it")) return false;
        if (!Require(first.Reads(now, 0), "file cache: pages are read through this handle")) return false;
    }
    if (!Require(CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "file cache: the drive is saved")) return false;
    apfsaccess::rw::MetadataStore drive(fixture.volume);
    std::vector<std::byte> actual;
    return Require(drive.LoadCanonicalState() && drive.ReadCommittedFileRange(L"\\mapped", 0, now.size() + 1, actual) && actual == now,
        "file cache: the drive holds every change");
}

// One file with a name that the drive cannot hold must not cost the write access to everything else.
bool TestANameThatDoesNotFitIsOnlyRefused()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    const auto text = BuildPatternPayloadForTest(3000, 5);
    if (!Require(SaveSmallFile(fs, L"\\a", text) && SaveSmallFile(fs, L"\\" + std::wstring(85, L'\x8a9e'), text), "odd names: 85 Chinese letters fit")) return false;
    const auto create = [&](std::wstring path) {
        PVOID made = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        const auto status = CB_Create(&fs, path.data(), FILE_NON_DIRECTORY_FILE, FILE_WRITE_DATA, FILE_ATTRIBUTE_NORMAL, nullptr, 0, &made, &info);
        if (made) CB_Close(&fs, made);
        return status;
    };
    const std::wstring too_long = L"\\" + std::wstring(86, L'\x8a9e'), half_letter = L"\\half \xd83d.txt";
    OpenedFile a(fs, L"\\a", DELETE);
    if (!Require(create(too_long) == STATUS_NAME_TOO_LONG && create(half_letter) == STATUS_OBJECT_NAME_INVALID, "odd names: they are refused") ||
        !Require(CB_Rename(&fs, a.handle, const_cast<PWSTR>(L"\\a"), const_cast<PWSTR>(too_long.c_str()), TRUE) == STATUS_NAME_TOO_LONG, "odd names: also when renaming")) return false;
    FSP_FSCTL_FILE_INFO info{};
    OpenedFile old(fs, L"\\a", FILE_WRITE_ATTRIBUTES);
    using Patch = apfsaccess::rw::InodeMetadataPatch;
    const std::uint64_t in_1900 = 94354848000000000ULL, in_2800 = 378429408000000000ULL;
    if (!Require(CB_SetBasicInfo(&fs, old.handle, INVALID_FILE_ATTRIBUTES, in_1900, 0, in_2800, 0, &info) == STATUS_SUCCESS &&
            info.CreationTime == Patch::UnixEpochTicks && info.LastWriteTime == Patch::MaxTime, "odd dates: they become the nearest one a drive can hold")) return false;
    return Require(SaveSmallFile(fs, L"\\b", text) && CB_Flush(&fs, nullptr, nullptr) == STATUS_SUCCESS && !c.write_degraded, "odd names: writing goes on");
}

// Explorer merges folders, asks, or makes missing folders by the exact answers it knows from Windows.
bool TestRefusalsAreWordedAsOnWindows()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    if (!Require(SaveSmallFile(fs, L"\\file", BuildPatternPayloadForTest(3000, 5)), "answers: a file is saved")) return false;
    const auto look = [&](std::wstring path) {
        UINT32 attributes = 0;
        SIZE_T size = 0;
        return CB_GetSecurityByName(&fs, path.data(), &attributes, nullptr, &size);
    };
    if (!Require(look(L"\\none") == STATUS_OBJECT_NAME_NOT_FOUND, "answers: only the file is missing") ||
        !Require(look(L"\\none\\below") == STATUS_OBJECT_PATH_NOT_FOUND && look(L"\\file\\below") == STATUS_OBJECT_PATH_NOT_FOUND,
            "answers: a folder on the way is missing")) return false;

    fs.EnterOperation = fs.LeaveOperation = [](FSP_FILE_SYSTEM*, FSP_FSCTL_TRANSACT_REQ*, FSP_FSCTL_TRANSACT_RSP*) -> NTSTATUS { return STATUS_SUCCESS; };
    fs.Operations[FspFsctlTransactCreateKind] = [](FSP_FILE_SYSTEM*, FSP_FSCTL_TRANSACT_REQ* request, FSP_FSCTL_TRANSACT_RSP* response) -> NTSTATUS {
        response->IoStatus.Information = FILE_OVERWRITTEN;
        response->Rsp.Create.Opened.FileInfo.FileAttributes = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE;
        return request->Req.Create.NamedStream ? STATUS_SUCCESS : STATUS_NOT_A_DIRECTORY;
    };
    InstallOperationDiagnostics(&fs);
    UINT32 attributes = 0;
    const auto create = [&](std::wstring_view path, UINT32 how, UINT16 note = 0) {
        std::vector<std::uint64_t> storage((sizeof(FSP_FSCTL_TRANSACT_REQ) + (path.size() + 1) * sizeof(wchar_t)) / 8 + 1);
        auto& request = *reinterpret_cast<FSP_FSCTL_TRANSACT_REQ*>(storage.data());
        std::memcpy(request.Buffer, path.data(), path.size() * sizeof(wchar_t));
        request.Kind = FspFsctlTransactCreateKind;
        request.Req.Create.CreateOptions = how << 24 | FILE_DIRECTORY_FILE;
        request.Req.Create.NamedStream = note;
        std::array<std::uint64_t, sizeof(FSP_FSCTL_TRANSACT_RSP) / 8 + 1> storage_back{};
        auto& response = *reinterpret_cast<FSP_FSCTL_TRANSACT_RSP*>(storage_back.data());
        const auto status = fs.Operations[FspFsctlTransactCreateKind](&fs, &request, &response);
        attributes = response.Rsp.Create.Opened.FileInfo.FileAttributes;
        return status;
    };
    // A hidden file must take its "downloaded from the Internet" note, or it cannot be copied to the drive.
    if (!Require(create(L"\\file:note", FILE_OVERWRITE_IF, 10) == STATUS_SUCCESS && attributes == FILE_ATTRIBUTE_ARCHIVE,
            "answers: the driver does not see that the file of a note is hidden")) return false;
    return Require(create(L"\\file", FILE_CREATE) == STATUS_OBJECT_NAME_COLLISION, "answers: the name of a new folder is taken by a file") &&
        Require(create(L"\\file", FILE_OPEN) == STATUS_NOT_A_DIRECTORY, "answers: a file is no folder") &&
        Require(create(L"\\file\\below", FILE_CREATE) == STATUS_OBJECT_PATH_NOT_FOUND, "answers: nothing can be made below a file");
}

// A note on a file comes only when it is made, and is made only when it is new.
bool TestNotesAreMadeOnce()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    if (!Require(SaveSmallFile(fs, L"\\file", BuildPatternPayloadForTest(3000, 5)), "notes: a file is saved")) return false;
    const auto use = [&](bool make) {
        std::wstring note = L"\\file:Zone.Identifier";
        PVOID handle = nullptr;
        FSP_FSCTL_FILE_INFO info{};
        const auto status = make
            ? CB_Create(&fs, note.data(), FILE_NON_DIRECTORY_FILE, FILE_WRITE_DATA, FILE_ATTRIBUTE_NORMAL, nullptr, 0, &handle, &info)
            : CB_Open(&fs, note.data(), FILE_NON_DIRECTORY_FILE, FILE_WRITE_DATA, &handle, &info);
        if (handle) CB_Close(&fs, handle);
        return status;
    };
    return Require(use(false) == STATUS_OBJECT_NAME_NOT_FOUND, "notes: opening does not make one") &&
        Require(use(true) == STATUS_SUCCESS && use(false) == STATUS_SUCCESS, "notes: a new one can be opened") &&
        Require(use(true) == STATUS_OBJECT_NAME_COLLISION, "notes: the same one is not made twice");
}

// WinFsp does not always throw a kept list away in time, so a renamed or deleted file stayed visible.
bool TestFolderListsAreNotKept()
{
    MountContext c;
    FSP_FSCTL_VOLUME_PARAMS params{};
    ConfigureVolumeParamsForExplorer(c, {}, params);
    return Require(params.DirInfoTimeoutValid && params.DirInfoTimeout == 0, "lists: a folder is listed anew each time");
}

// A folder is moved onto one with the same name while a file in that one is open, such as a photo in a viewer.
// "Already there" makes Explorer move the contents; the driver alone would say "denied" and nothing would move.
bool TestFolderGoesOntoOneInUse()
{
    DirectorySymlinkFixture fixture(true);
    if (!fixture.Initialize(true)) return false;
    auto& c = *fixture.context;
    c.args.write_max_dirty_transactions = 128;
    auto fs = BuildFileSystem(&c);
    FSP_FSCTL_FILE_INFO info{};
    PVOID folder = nullptr, photo = nullptr, renamed = nullptr;
    std::wstring name = L"\\Photos", file = L"\\Photos\\one.jpg";
    if (!Require(CB_Create(&fs, name.data(), FILE_DIRECTORY_FILE, FILE_LIST_DIRECTORY, FILE_ATTRIBUTE_DIRECTORY, nullptr, 0, &folder, &info) == STATUS_SUCCESS,
            "onto: a folder is made")) return false;
    CB_Close(&fs, folder);
    if (!Require(SaveSmallFile(fs, file, BuildPatternPayloadForTest(3000, 5)), "onto: a photo is saved")) return false;
    c.original_create_operation = [](FSP_FILE_SYSTEM*, FSP_FSCTL_TRANSACT_REQ*, FSP_FSCTL_TRANSACT_RSP*) -> NTSTATUS { return STATUS_SUCCESS; };
    const auto onto = [&](std::wstring_view path) {
        alignas(FSP_FSCTL_TRANSACT_REQ) std::array<std::byte, sizeof(FSP_FSCTL_TRANSACT_REQ) + 200> space{};
        auto& request = reinterpret_cast<FSP_FSCTL_TRANSACT_REQ&>(space);
        alignas(FSP_FSCTL_TRANSACT_RSP) std::array<std::byte, sizeof(FSP_FSCTL_TRANSACT_RSP)> back{};
        request.Req.Create.OpenTargetDirectory = 1;
        std::memcpy(request.Buffer, path.data(), path.size() * sizeof(wchar_t));
        return CreateWithWindowsAnswers(&fs, &request, reinterpret_cast<FSP_FSCTL_TRANSACT_RSP*>(back.data()));
    };
    if (!Require(onto(L"\\Photos") == STATUS_SUCCESS, "onto: a folder that nobody uses is left to the rename itself") ||
        !Require(CB_Open(&fs, file.data(), FILE_NON_DIRECTORY_FILE, FILE_READ_DATA, &photo, &info) == STATUS_SUCCESS, "onto: the photo is looked at")) return false;
    bool ok = Require(onto(L"\\Photos") == STATUS_OBJECT_NAME_COLLISION, "onto: the folder in use is already there") &&
        Require(onto(L"\\Photos\\one.jpg") == STATUS_SUCCESS && onto(L"\\New") == STATUS_SUCCESS, "onto: files and new names are left alone");
    // Its own new name, such as other capitals, is no folder in the way.
    ok = ok && Require(CB_Open(&fs, name.data(), FILE_DIRECTORY_FILE, DELETE, &renamed, &info) == STATUS_SUCCESS &&
        onto(L"\\Photos") == STATUS_SUCCESS, "onto: a folder that gets another name itself");
    if (renamed) CB_Cleanup(&fs, renamed, nullptr, 0), CB_Close(&fs, renamed);
    ok = ok && Require(onto(L"\\Photos") == STATUS_OBJECT_NAME_COLLISION, "onto: there again once that is over");
    // The viewer is closed, but Windows keeps the photo in its cache for a while.
    CB_Cleanup(&fs, photo, nullptr, 0);
    ok = ok && Require(onto(L"\\Photos") == STATUS_OBJECT_NAME_COLLISION, "onto: just closed is still in use");
    CB_Close(&fs, photo);
    return ok && Require(onto(L"\\Photos") == STATUS_SUCCESS, "onto: free again when Windows let go");
}
