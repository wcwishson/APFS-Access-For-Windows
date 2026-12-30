#include "EncryptedImageRuntime.h"
#include "ApfsFormat.h"
#include "ApfsSoftwareKeybagMaintenance.h"
#include "ApfsTransactionWriter.h"
#include "OldEncryptedJournal.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <mutex>
#include <stdexcept>
#include <utility>

namespace apfsaccess::catalog
{
namespace
{
using Phase = EncryptedImagePhase;
using Error = EncryptedReadError;
struct Handle
{
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h) : value(h) {}
    Handle(Handle&& other) noexcept : value(std::exchange(other.value, INVALID_HANDLE_VALUE)) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
bool OrdinaryPath(const std::wstring& path)
{
    if (path.size() < 4 || !((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) ||
        path[1] != L':' || path[2] != L'\\' ||
        path.find_first_of(L":*?\"<>|/", 3) != path.npos ||
        std::any_of(path.begin(), path.end(), [](wchar_t c) { return c < 32; })) return false;
    for (std::size_t begin = 3; begin < path.size();)
    {
        auto end = path.find(L'\\', begin);
        if (end == path.npos) end = path.size();
        auto part = path.substr(begin, end - begin);
        if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ') return false;
        auto stem = part.substr(0, part.find(L'.'));
        std::transform(stem.begin(), stem.end(), stem.begin(), [](wchar_t c) -> wchar_t {
            return c >= L'a' && c <= L'z' ? static_cast<wchar_t>(c - 32) : c; });
        if (stem == L"CON" || stem == L"PRN" || stem == L"AUX" || stem == L"NUL" ||
            stem == L"CONIN$" || stem == L"CONOUT$" ||
            (stem.size() == 4 && (stem.starts_with(L"COM") || stem.starts_with(L"LPT")))) return false;
        begin = end + 1;
    }
    return path.back() != L'\\';
}
struct ImageIo
{
    std::vector<Handle> directories;
    HANDLE file = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION identity{};
    std::uint64_t offset = 0, bytes = 0;
    mutable std::mutex mutex;
    ~ImageIo() { if (file != INVALID_HANDLE_VALUE) CloseHandle(file); }
    bool Valid() const
    {
        BY_HANDLE_FILE_INFORMATION now{};
        return file != INVALID_HANDLE_VALUE && GetFileInformationByHandle(file, &now) &&
            now.dwVolumeSerialNumber == identity.dwVolumeSerialNumber &&
            now.nFileIndexHigh == identity.nFileIndexHigh && now.nFileIndexLow == identity.nFileIndexLow &&
            now.nFileSizeHigh == identity.nFileSizeHigh && now.nFileSizeLow == identity.nFileSizeLow;
    }
    bool Seek(std::uint64_t at, std::size_t size) const
    {
        LARGE_INTEGER position{}; position.QuadPart = static_cast<LONGLONG>(offset + at);
        return at <= bytes && size <= bytes - at && size <= MAXDWORD && offset + at <= INT64_MAX &&
            SetFilePointerEx(file, position, nullptr, FILE_BEGIN);
    }
    bool Read(std::uint64_t at, std::size_t size, std::vector<std::byte>& out) const
    {
        std::lock_guard lock(mutex);
        out.clear();
        if (!Seek(at, size)) return false;
        out.resize(size); DWORD got = 0;
        if (::ReadFile(file, out.data(), static_cast<DWORD>(size), &got, nullptr) && got == size) return true;
        out.clear(); return false;
    }
    bool Write(std::uint64_t at, std::span<const std::byte> data)
    {
        std::lock_guard lock(mutex);
        DWORD put = 0;
        return Seek(at, data.size()) &&
            ::WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &put, nullptr) && put == data.size();
    }
    bool Flush() { std::lock_guard lock(mutex); return Valid() && FlushFileBuffers(file); }
};
// What a reader sees of the image: one checkpoint. It is switched off before the next write.
struct ImageView final : ImmutableEncryptedReadSource
{
    std::shared_ptr<ImageIo> io;
    std::string identity;
    std::uint64_t revision = 0;
    std::atomic<bool> active{true};
    std::shared_ptr<const std::atomic<bool>> cancellation;
    std::shared_ptr<ApfsReadBudget> budget = std::make_shared<ApfsReadBudget>(100000, 256ULL << 20, 1000000, 256ULL << 20);
    std::string SourceIdentity() const override { return identity; }
    std::uint64_t Revision() const override { return revision; }
    std::uint64_t SizeBytes() const override { return io->bytes; }
    std::shared_ptr<ApfsReadBudget> ReadBudget() const override { return budget; }
    std::optional<EncryptedRuntimeReadLimits> RuntimeReadLimits() const override { return EncryptedRuntimeReadLimits{}; }
    bool Fetch(std::uint64_t at, std::size_t size, std::vector<std::byte>& out) const
    {
        const auto usable = [&] { return active.load() && !cancellation->load(); };
        if (usable() && io->Read(at, size, out) && usable()) return true;
        out.clear(); return false;
    }
    bool Read(std::uint64_t at, std::size_t size, std::vector<std::byte>& out) const override
    { out.clear(); return budget->Read(size) && Fetch(at, size, out); }
    bool ReadRuntime(const RuntimeRead& request, std::vector<std::byte>& out) const override
    { out.clear(); return request.IsFor(*this) && Fetch(request.Offset(), request.Size(), out); }
};
// The folders above the image stay open too, so that the path keeps naming this file.
bool HoldImage(const EncryptedImageRuntime::Image& image, ImageIo& io, std::string& error)
{
    const auto windows = [&](const char* what) { error = std::string(what) + ":win32=" + std::to_string(GetLastError()); return false; };
    if (!OrdinaryPath(image.path) || !image.bytes || !image.volume_oid ||
        image.offset > INT64_MAX || image.bytes > INT64_MAX - image.offset)
    { error = "EncryptedImagePathOrPlaceInvalid"; return false; }
    if (GetDriveTypeW(image.path.substr(0, 3).c_str()) != DRIVE_FIXED)
    { error = "EncryptedImageLocalDriveRequired"; return false; }
    for (std::size_t end = 2; end != std::wstring::npos; end = image.path.find(L'\\', end + 1))
    {
        const auto prefix = image.path.substr(0, end == 2 ? 3 : end);
        Handle directory(CreateFileW(prefix.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        FILE_ATTRIBUTE_TAG_INFO info{};
        if (directory.value == INVALID_HANDLE_VALUE ||
            !GetFileInformationByHandleEx(directory.value, FileAttributeTagInfo, &info, sizeof(info)))
            return windows("EncryptedImageFolderOpen");
        if (!(info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        { error = "EncryptedImageOrdinaryFolderRequired"; return false; }
        io.directories.push_back(std::move(directory));
    }
    for (DWORD attempt = 1; ; ++attempt)
    {
        io.file = CreateFileW(image.path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_RANDOM_ACCESS, nullptr);
        if (io.file != INVALID_HANDLE_VALUE) break;
        const auto code = GetLastError();
        if (code != ERROR_SHARING_VIOLATION && code != ERROR_LOCK_VIOLATION) return windows("EncryptedImageFileOpen");
        if (attempt == 4) { error = "EncryptedImageInUse"; return false; }
        Sleep(25UL << (attempt - 1));
    }
    FILE_STANDARD_INFO standard{};
    if (GetFileType(io.file) != FILE_TYPE_DISK || !GetFileInformationByHandle(io.file, &io.identity) ||
        !GetFileInformationByHandleEx(io.file, FileStandardInfo, &standard, sizeof(standard)))
        return windows("EncryptedImageFileIdentity");
    if ((io.identity.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) ||
        standard.DeletePending || standard.NumberOfLinks != 1)
    { error = "EncryptedImageOrdinaryFileRequired"; return false; }
    const auto length = static_cast<std::uint64_t>(standard.EndOfFile.QuadPart);
    if (image.offset > length || image.bytes > length - image.offset)
    { error = "EncryptedImagePlaceOutsideFile"; return false; }
    io.offset = image.offset; io.bytes = image.bytes;
    return true;
}
}

struct EncryptedImageRuntime::ReadInode::State
{
    std::weak_ptr<const int> owner;
    std::uint64_t inode = 0;
    // Once its name is gone: the image as it was before. Its data blocks stay unused meanwhile.
    std::shared_ptr<ApfsEncryptedReadSession> view;
    bool deleted = false;
};
EncryptedImageRuntime::ReadInode::ReadInode(std::shared_ptr<State> state) : state_(std::move(state)) {}
EncryptedImageRuntime::ReadInode::~ReadInode() = default;
std::uint64_t EncryptedImageRuntime::ReadInode::Inode() const noexcept { return state_->inode; }

struct EncryptedImageRuntime::Impl
{
    Image image;
    std::shared_ptr<ImageIo> io = std::make_shared<ImageIo>();
    std::string identity, uuid, volume_uuid;
    mutable std::mutex gate, status_gate;
    Status status;
    PasswordUnlockResult key;
    PasswordUnlockRequest admitted;
    const std::shared_ptr<std::atomic<bool>> cancelled = std::make_shared<std::atomic<bool>>(false);
    std::shared_ptr<ImageView> current_source;
    std::shared_ptr<ApfsEncryptedReadSession> current;
    struct View { std::weak_ptr<ApfsEncryptedReadSession> session; std::shared_ptr<ImageView> source; };
    std::vector<View> views;
    // Files that are open; replaced at Lock so that nobody uses one from before.
    std::shared_ptr<const int> epoch = std::make_shared<const int>();
    std::vector<std::weak_ptr<ReadInode::State>> read_inodes;

    Status Snapshot() const noexcept { std::lock_guard lock(status_gate); return status; }
    void PhaseTo(Phase phase) noexcept { std::lock_guard lock(status_gate); status.phase = phase; }
    bool Usable(std::string& error) const
    {
        if (cancelled->load()) error = "EncryptedImageCancelled";
        else if (Snapshot().phase != Phase::Ready || !key || !current) error = "EncryptedImageUnlockedRequired";
        else return true;
        return false;
    }
    std::vector<std::shared_ptr<ReadInode::State>> OpenInodes()
    {
        std::vector<std::shared_ptr<ReadInode::State>> open;
        std::erase_if(read_inodes, [&](const auto& row) {
            if (auto value = row.lock()) { open.push_back(std::move(value)); return false; }
            return true;
        });
        return open;
    }
    std::shared_ptr<ImageView> NewSource()
    {
        auto view = std::make_shared<ImageView>(); view->io = io; view->identity = identity;
        view->cancellation = cancelled;
        if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&view->revision), sizeof(view->revision),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) throw std::runtime_error("EncryptedImageRandomFailed");
        return view;
    }
    void Revoke() noexcept
    {
        for (auto& view : views) if (auto session = view.session.lock()) session->Cancel();
        if (current) current->Cancel();
        for (auto& view : views)
        {
            if (auto session = view.session.lock()) session->Close();
            view.source->active.store(false);
        }
        views.clear();
        if (current) current->Close();
        if (current_source) current_source->active.store(false);
        current.reset(); current_source.reset();
    }
    // Reads the newest checkpoint of the image again with the key at hand.
    bool Refresh(std::string& error)
    {
        auto source = NewSource(); Error read_error{};
        auto reader = ApfsEncryptedReadSession::OpenImageWriterView(source, key, admitted, read_error, cancelled);
        if (!reader) { error = "EncryptedImageReopenFailed:" + std::to_string(static_cast<int>(read_error)); return false; }
        auto context = reader->CreateMetadataReadContext(read_error);
        auto canonical = context ? LoadAppleCheckpointView(*source, 0, io->bytes, error, *context) : std::nullopt;
        if (!canonical) { reader->Close(); return false; }
        const auto& nx = canonical->container.superblock;
        if (nx.uuid_hex != uuid || nx.block_size != 4096 || nx.block_count * nx.block_size != io->bytes)
        { error = "EncryptedImageGeometryChanged"; reader->Close(); return false; }
        std::uint64_t free = 0;
        for (const auto& device : canonical->spaceman.devices) free += device.free_count;
        current_source = std::move(source); current = std::move(reader);
        std::lock_guard lock(status_gate);
        status.checkpoint_xid = nx.xid; status.free_bytes = free * nx.block_size; status.free_space_valid = true;
        return true;
    }
    struct Target final : rw::AppleCheckpointWriteTarget
    {
        Impl& owner;
        explicit Target(Impl& value) : owner(value) {}
        bool ReadBlock(std::uint64_t block, std::uint32_t size, std::vector<std::byte>& out) override
        { return block <= UINT64_MAX / size && owner.io->Read(block * size, size, out); }
        bool ReadBlockRange(std::uint64_t block, std::uint32_t size, std::size_t most, std::vector<std::byte>& out) override
        { return block <= UINT64_MAX / size && owner.io->Read(block * size, size * (std::min<std::size_t>)(most, 256), out); }
        bool WriteBlock(std::uint64_t block, std::span<const std::byte> bytes) override
        { return !owner.cancelled->load() && block <= UINT64_MAX / 4096 && owner.io->Write(block * 4096, bytes); }
        bool WriteBlocks(std::span<const rw::AppleCheckpointPlannedWrite> writes) override
        {
            std::vector<std::byte> run;
            for (std::size_t i = 0; i < writes.size(); ++i) {
                run.insert(run.end(), writes[i].bytes.begin(), writes[i].bytes.end());
                if (i + 1 < writes.size() && writes[i + 1].physical_block == writes[i].physical_block + 1 && run.size() < (1u << 20)) continue;
                if (!WriteBlock(writes[i].physical_block + 1 - run.size() / 4096, run)) return false;
                run.clear();
            }
            return true;
        }
        bool Flush() override { return !owner.cancelled->load() && owner.io->Flush(); }
    };
    // Nobody reads while this writes. After a failure the image has to be opened again: it then
    // shows the state before or after this change, whichever is complete.
    bool Publish(const rw::AppleCheckpointPublicationPlan& plan, std::string& error, const rw::AppleCheckpointStageHook& hook)
    {
        PhaseTo(Phase::Writing); Revoke();
        Target target(*this);
        if (rw::ExecuteAppleCheckpointPublication(target, plan, error, [&](std::string_view stage) {
                return !cancelled->load() && (!hook || hook(stage)); }))
        {
            std::lock_guard lock(status_gate);
            status.checkpoint_xid = plan.transaction_xid; ++status.commits;
            return true;
        }
        if (cancelled->load()) error = "EncryptedImageCancelled";
        PhaseTo(Phase::Failed); return false;
    }
    void Forget() noexcept
    {
        for (const auto& row : read_inodes) if (const auto inode = row.lock(); inode && inode->view) { inode->view->Close(); inode->view.reset(); }
        Revoke(); key.xts_key.Clear(); admitted = {}; read_inodes.clear(); epoch = std::make_shared<const int>();
        std::lock_guard lock(status_gate); status.free_space_valid = false; status.free_bytes = 0;
    }
    std::shared_ptr<ApfsEncryptedReadSession> NewView(Error& error)
    {
        std::erase_if(views, [](const auto& view) { return view.session.expired(); });
        if (views.size() >= 4) { error = Error::ResourceLimit; return {}; }
        auto source = NewSource();
        std::shared_ptr<ApfsEncryptedReadSession> session =
            ApfsEncryptedReadSession::OpenImageWriterView(source, key, admitted, error, cancelled);
        if (session) views.push_back({session, std::move(source)});
        return session;
    }
};

EncryptedImageRuntime::EncryptedImageRuntime(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
EncryptedImageRuntime::~EncryptedImageRuntime() { Close(); }
std::unique_ptr<EncryptedImageRuntime> EncryptedImageRuntime::Open(const Options& options, std::string& error)
{
    error.clear();
    try
    {
        const auto& image = options.image;
        auto impl = std::make_unique<Impl>(); impl->image = image;
        auto& io = *impl->io;
        if (!HoldImage(image, io, error)) return {};
        const auto pair = [](std::uint64_t high, std::uint32_t low) { return std::to_string((high << 32) | low); };
        impl->identity = "image-writer-v1:" + std::to_string(io.identity.dwVolumeSerialNumber) + ":" +
            pair(io.identity.nFileIndexHigh, io.identity.nFileIndexLow) + ":" +
            pair(io.identity.nFileSizeHigh, io.identity.nFileSizeLow) + ":" +
            std::to_string(image.offset) + ":" + std::to_string(image.bytes);
        auto source = impl->NewSource();
        auto checkpoint = LoadContainerCheckpointView(*source, 0, io.bytes, error);
        if (!checkpoint) return {};
        if (checkpoint->superblock.block_size != 4096 || checkpoint->superblock.block_count * 4096 != io.bytes)
        { error = "EncryptedImageGeometryUnsupported"; return {}; }
        impl->uuid = checkpoint->superblock.uuid_hex;
        auto volumes = LoadAppleReadOnlyVolumeView(*source, *checkpoint, error);
        if (!volumes) return {};
        const auto selected = std::find_if(volumes->volumes.begin(), volumes->volumes.end(),
            [&](const auto& volume) { return volume.superblock.object_id == image.volume_oid; });
        if (selected == volumes->volumes.end() || selected->superblock.uuid_hex.empty())
        { error = "EncryptedImageVolumeMissing"; return {}; }
        impl->volume_uuid = selected->superblock.uuid_hex;
        if (OldKeyChangeUnfinished(options.recovery_directory, impl->identity, impl->uuid, impl->volume_uuid, image.volume_oid))
        { error = "EncryptedImageOldKeyChangeUnfinished"; return {}; }
        impl->status.container_bytes = io.bytes; impl->status.checkpoint_xid = checkpoint->superblock.xid;
        return std::unique_ptr<EncryptedImageRuntime>(new EncryptedImageRuntime(std::move(impl)));
    }
    catch (const std::exception& ex) { error = ex.what(); return {}; }
}
bool EncryptedImageRuntime::Unlock(const crypto::SecureBytes& password, PasswordUnlockBudget& attempts, std::string& error)
{
    std::lock_guard lock(impl_->gate); error.clear();
    if (impl_->cancelled->load()) { error = "EncryptedImageCancelled"; return false; }
    if (impl_->Snapshot().phase != Phase::Locked || !password.IsLocked()) { error = "EncryptedImageLockedRequired"; return false; }
    try
    {
        auto source = impl_->NewSource(); UnlockError unlock_error{};
        auto metadata = InspectPasswordKeybagMetadata(*source, impl_->image.volume_oid, impl_->image.keybag_length, unlock_error);
        if (!metadata || metadata->users.size() != 1) { error = "EncryptedImageSinglePasswordRequired"; return false; }
        auto selection = metadata->selection; selection.user_uuid = metadata->users.front(); Error read_error{};
        auto reader = ApfsEncryptedReadSession::Unlock(source, impl_->identity, source->revision,
            selection, password.Bytes(), attempts, read_error, unlock_error, impl_->cancelled);
        if (!reader) { error = "EncryptedImageUnlockFailed:" + std::to_string(static_cast<int>(unlock_error)); return false; }
        impl_->key = reader->CopyKeyForImageWriter(read_error);
        reader->Close(); source->active.store(false);
        if (!impl_->key) { error = "EncryptedImageKeyCopyFailed"; return false; }
        impl_->admitted = selection;
        if (!impl_->Refresh(error)) { impl_->key.xts_key.Clear(); return false; }
        impl_->PhaseTo(Phase::Ready); return true;
    }
    catch (const std::exception& ex) { impl_->key.xts_key.Clear(); error = ex.what(); return false; }
}
bool EncryptedImageRuntime::CanChange(std::string& error)
{
    std::lock_guard lock(impl_->gate); error.clear();
    if (!impl_->Usable(error)) return false;
    EncryptedMutationRequest request;
    request.kind = EncryptedMutationKind::Create; request.parent = 2; request.name = ".apfs-access-never-written";
    // A full image still lets files go.
    return impl_->current->PrepareMutation(*impl_->current_source, request, error) || error == EncryptedImageFull;
}
bool EncryptedImageRuntime::ChangePassword(const crypto::SecureBytes& old_password,
    const crypto::SecureBytes& new_password, PasswordUnlockBudget& budget, std::string& error,
    const rw::AppleCheckpointStageHook& hook)
{
    std::lock_guard lock(impl_->gate); error.clear();
    if (!impl_->Usable(error)) return false;
    if (!impl_->OpenInodes().empty()) { error = "EncryptedImageFilesOpen"; return false; }
    try {
        UnlockError unlock{};
        auto rewrap = SoftwareKeybagRewrap::Prepare(impl_->current_source, impl_->identity,
            impl_->current_source->Revision(), impl_->image.volume_oid, impl_->image.keybag_length,
            old_password, new_password, budget, unlock);
        if (!rewrap) { error = "EncryptedImagePasswordRefused:" + std::to_string(static_cast<int>(unlock)); return false; }
        rw::AppleCheckpointPublicationPlan plan;
        if (!rewrap->PlanPublication(new_password, plan, error)) return false;
        rewrap.reset();
        impl_->Forget();
        if (!impl_->Publish(plan, error, hook)) return false;
        impl_->PhaseTo(Phase::Locked); return true;
    }
    catch (const std::exception& ex) { error = ex.what(); return false; }
}
bool EncryptedImageRuntime::Apply(const EncryptedMutationRequest& request, std::uint64_t& result_inode,
    std::string& error, const rw::AppleCheckpointStageHook& hook)
{
    std::lock_guard lock(impl_->gate); error.clear(); result_inode = 0;
    if (!impl_->Usable(error)) return false;
    if (request.data.size() > MaxWriteBytes) { error = "EncryptedImageChangeTooLarge"; return false; }
    try {
        const auto open = impl_->OpenInodes();
        auto removed = request.kind == EncryptedMutationKind::Unlink ? request.inode : 0;
        if (request.kind == EncryptedMutationKind::ReplaceRename && !open.empty()) {
            EncryptedDirectoryEntry target;
            if (impl_->current->Lookup(request.destination_parent, request.destination_name, target) == Error::None)
                removed = target.inode_id;
        }
        // A file that is still open but loses its name now stays readable.
        std::shared_ptr<ApfsEncryptedReadSession> before;
        const bool lose = removed && std::any_of(open.begin(), open.end(), [&](const auto& inode) { return !inode->deleted && inode->inode == removed; });
        if (lose) {
            Error ignored{};
            before = ApfsEncryptedReadSession::OpenImageWriterView(impl_->NewSource(), impl_->key, impl_->admitted, ignored, impl_->cancelled);
        }
        const bool keep = before || std::any_of(open.begin(), open.end(), [](const auto& inode) { return bool(inode->view); });
        auto change = impl_->current->PrepareMutation(*impl_->current_source, request, error, keep);
        const bool give_up = !change && keep;
        // Saving goes before reading files that are deleted.
        if (give_up) { error.clear(); change = impl_->current->PrepareMutation(*impl_->current_source, request, error); }
        if (!change) return false;
        for (const auto& inode : open) {
            if (lose && inode->inode == removed && !inode->deleted) { inode->deleted = true; inode->view = before; }
            if (give_up && inode->view) { inode->view->Close(); inode->view.reset(); }
        }
        if (!impl_->Publish(change->publication, error, hook)) return false;
        if (!impl_->Refresh(error)) { impl_->PhaseTo(Phase::Failed); return false; }
        impl_->PhaseTo(Phase::Ready);
        result_inode = change->inode; return true;
    }
    catch (const std::exception& ex) {
        error = ex.what();
        if (impl_->Snapshot().phase == Phase::Writing) impl_->PhaseTo(Phase::Failed);
        return false;
    }
}
bool EncryptedImageRuntime::Write(std::uint64_t inode, std::uint64_t offset,
    std::span<const std::byte> bytes, std::size_t& completed, std::string& error,
    const rw::AppleCheckpointStageHook& hook)
{
    completed = 0; error.clear();
    if (offset > UINT64_MAX - bytes.size()) { error = "EncryptedImageWriteRangeInvalid"; return false; }
    while (completed < bytes.size()) {
        EncryptedMutationRequest request;
        request.inode = inode; request.offset = offset + completed;
        // Pieces end on block edges, so that no block is written twice.
        const auto edge = MaxWriteBytes - static_cast<std::size_t>(request.offset % 4096);
        request.data = bytes.subspan(completed, (std::min)(edge, bytes.size() - completed));
        std::uint64_t result = 0;
        if (!Apply(request, result, error, hook)) return false;
        completed += request.data.size();
    }
    return true;
}
std::shared_ptr<ApfsEncryptedReadSession> EncryptedImageRuntime::OpenReadView(Error& error)
{
    std::lock_guard lock(impl_->gate); error = Error::Closed; std::string detail;
    try { return impl_->Usable(detail) ? impl_->NewView(error) : nullptr; }
    catch (const std::exception&) { error = Error::ResourceLimit; return {}; }
}
std::shared_ptr<ApfsEncryptedReadSession> EncryptedImageRuntime::OpenReadView(const ReadInode& inode, Error& error)
{
    std::lock_guard lock(impl_->gate); error = Error::Closed; std::string detail;
    const auto& state = *inode.state_;
    if (!impl_->Usable(detail) || state.owner.lock() != impl_->epoch) return {};
    if (state.deleted) { if (state.view) error = Error::None; return state.view; }
    try {
        auto view = impl_->NewView(error);
        EncryptedNodeInfo node;
        if (view && view->GetMetadata(inode.Inode(), node) == Error::None) return view;
        if (view) error = Error::MetadataIntegrityFailure;
    } catch (const std::exception&) { error = Error::ReadFailure; }
    return {};
}
std::shared_ptr<EncryptedImageRuntime::ReadInode> EncryptedImageRuntime::RetainReadInode(std::uint64_t inode, std::string& error)
{
    std::lock_guard lock(impl_->gate); error.clear();
    if (!impl_->Usable(error)) return {};
    try {
        (void)impl_->OpenInodes();
        EncryptedNodeInfo node;
        if (impl_->current->GetMetadata(inode, node) != Error::None || (node.mode & 0170000) != 0100000 ||
            node.children_or_links != 1 || node.private_id != inode)
        { error = "EncryptedImageOpenFileUnsupported"; return {}; }
        auto state = std::make_shared<ReadInode::State>(); state->owner = impl_->epoch; state->inode = inode;
        impl_->read_inodes.push_back(state);
        return std::shared_ptr<ReadInode>(new ReadInode(std::move(state)));
    } catch (const std::exception& ex) { error = ex.what(); return {}; }
}
EncryptedImageRuntime::Status EncryptedImageRuntime::CachedStatus() const noexcept { return impl_->Snapshot(); }
const std::string& EncryptedImageRuntime::SourceIdentity() const noexcept { return impl_->identity; }
const std::string& EncryptedImageRuntime::ContainerUuid() const noexcept { return impl_->uuid; }
const std::string& EncryptedImageRuntime::VolumeUuid() const noexcept { return impl_->volume_uuid; }
std::uint64_t EncryptedImageRuntime::VolumeObjectId() const noexcept { return impl_->image.volume_oid; }
std::optional<PasswordUnlockRequest> EncryptedImageRuntime::UnlockedSelection() const
{
    std::lock_guard lock(impl_->gate); std::string detail;
    return impl_->Usable(detail) ? std::optional(impl_->admitted) : std::nullopt;
}
void EncryptedImageRuntime::Cancel() noexcept { impl_->cancelled->store(true); }
void EncryptedImageRuntime::Lock() noexcept
{
    std::lock_guard lock(impl_->gate);
    impl_->Forget();
    if (impl_->Snapshot().phase == Phase::Ready) impl_->PhaseTo(Phase::Locked);
}
void EncryptedImageRuntime::Close() noexcept
{
    std::lock_guard lock(impl_->gate);
    if (impl_->Snapshot().phase == Phase::Closed) return;
    impl_->Forget(); impl_->PhaseTo(Phase::Closed);
    { std::lock_guard io_lock(impl_->io->mutex); CloseHandle(impl_->io->file); impl_->io->file = INVALID_HANDLE_VALUE; }
    impl_->io->directories.clear();
}
}
