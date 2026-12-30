#pragma once
#include "ApfsEncryptedReadSession.h"
#include "AppleCheckpointPublisher.h"
#include <filesystem>
#include <memory>
#include <optional>

namespace apfsaccess::catalog
{
enum class EncryptedImagePhase { Locked, Ready, Writing, Failed, Closed };

// One encrypted volume in an image file, for reading and changing. The file is held alone until
// Close. Every change is one new checkpoint: it is written beside the old state and becomes
// valid with the last block, so an interruption leaves the state before or after it.
class EncryptedImageRuntime final
{
    struct Impl;
public:
    static constexpr std::size_t MaxWriteBytes = 1u << 20;
    static constexpr std::size_t MaxEmbeddedXattrBytes = 3804;
    struct Image
    {
        std::wstring path;
        std::uint64_t offset = 0, bytes = 0, volume_oid = 0;
        KeybagLength keybag_length = KeybagLength::IncludesHeader;
    };
    struct Options
    {
        Image image;
        // Where version 1.0.7 kept its journal of this image; may be missing.
        std::filesystem::path recovery_directory;
    };
    struct Status
    {
        EncryptedImagePhase phase = EncryptedImagePhase::Locked;
        std::uint64_t checkpoint_xid = 0, container_bytes = 0, free_bytes = 0, commits = 0;
        bool free_space_valid = false;
    };
    // Keeps the bytes of an open file readable after its name is gone.
    class ReadInode final
    {
    public:
        ~ReadInode();
        std::uint64_t Inode() const noexcept;
        ReadInode(const ReadInode&) = delete;
        ReadInode& operator=(const ReadInode&) = delete;
    private:
        friend class EncryptedImageRuntime;
        friend struct Impl;
        struct State;
        explicit ReadInode(std::shared_ptr<State>);
        const std::shared_ptr<State> state_;
    };

    static std::unique_ptr<EncryptedImageRuntime> Open(const Options&, std::string& error);
    ~EncryptedImageRuntime();
    EncryptedImageRuntime(const EncryptedImageRuntime&) = delete;
    EncryptedImageRuntime& operator=(const EncryptedImageRuntime&) = delete;

    bool Unlock(const crypto::SecureBytes& password, PasswordUnlockBudget&, std::string& error);
    // Plans a small change without writing it: tells whether this image can be changed at all.
    bool CanChange(std::string& error);
    // Leaves the image locked; unlock it again with the new password.
    bool ChangePassword(const crypto::SecureBytes& old_password, const crypto::SecureBytes& new_password,
        PasswordUnlockBudget&, std::string& error, const rw::AppleCheckpointStageHook& hook = {});
    // One change of at most MaxWriteBytes, on the disk when this returns true. If it returns
    // false and the image is still Ready, nothing was written.
    bool Apply(const EncryptedMutationRequest&, std::uint64_t& result_inode,
        std::string& error, const rw::AppleCheckpointStageHook& hook = {});
    // Any size, piece by piece; completed_bytes counts what is on the disk.
    bool Write(std::uint64_t inode, std::uint64_t offset, std::span<const std::byte>,
        std::size_t& completed_bytes, std::string& error, const rw::AppleCheckpointStageHook& hook = {});
    // Views end with the next change.
    std::shared_ptr<ApfsEncryptedReadSession> OpenReadView(EncryptedReadError& error);
    std::shared_ptr<ApfsEncryptedReadSession> OpenReadView(const ReadInode&, EncryptedReadError& error);
    std::shared_ptr<ReadInode> RetainReadInode(std::uint64_t inode, std::string& error);
    Status CachedStatus() const noexcept;
    const std::string& SourceIdentity() const noexcept;
    const std::string& ContainerUuid() const noexcept;
    const std::string& VolumeUuid() const noexcept;
    std::uint64_t VolumeObjectId() const noexcept;
    std::optional<PasswordUnlockRequest> UnlockedSelection() const;
    // Stops reads and writes from any thread without waiting for them.
    void Cancel() noexcept;
    void Lock() noexcept;
    void Close() noexcept;

private:
    explicit EncryptedImageRuntime(std::unique_ptr<Impl>);
    std::unique_ptr<Impl> impl_;
};
}
