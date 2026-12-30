#pragma once

#include "ApfsTransactionWriter.h"

#include <array>
#include <span>
#include <string>
#include <string_view>

namespace apfsaccess::rw
{

constexpr std::uint32_t kAppleBsdCompressedFlag = 0x00000020;
constexpr std::uint64_t kAppleInodeSparseFlag = 0x00000200;
constexpr std::uint64_t kAppleInodeHasUncompressedSize = 0x00040000;
// Apple sets exactly one of these on every inode (apfsck checks it).
constexpr std::uint64_t kAppleInodeHasResourceFork = 0x00004000;
constexpr std::uint64_t kAppleInodeNoResourceFork = 0x00008000;
constexpr std::uint64_t kAppleInodeHasSecurityEa = 0x00000040;
// These follow from the attributes an inode has, so they never make a file special.
constexpr std::uint64_t kAppleInodeAttributeFlags =
    kAppleInodeHasResourceFork | kAppleInodeNoResourceFork | kAppleInodeHasSecurityEa;
// x_flags Apple writes on the primary name and data-stream xfields (apfsck checks both).
constexpr std::uint8_t kAppleXfieldDoNotCopy = 0x02;
constexpr std::uint8_t kAppleXfieldSystemField = 0x20;
constexpr std::uint8_t kAppleInodeSparseBytesField = 13;

// Fork/compression mutation requires an owner-aware policy. These names
// cannot enter the ordinary attribute writer through a lower-level caller.
constexpr bool IsOrdinaryAppleXattrName(std::string_view name)
{
    return !name.starts_with("com.apple.fs.") &&
        name != "com.apple.decmpfs" && name != "com.apple.ResourceFork";
}

// Both trees must supply an admitted inode. A missing original is allowed only
// for a genuinely new owner; a missing requested inode only for final deletion.
// Keep this independent of projected NodeType so raw planner callers use modes.
constexpr bool IsUncompressedAppleResourceForkOwner(
    std::uint64_t object_id, std::uint64_t private_id, std::uint16_t mode,
    std::uint32_t bsd_flags, bool has_decmpfs)
{
    return object_id > 2 && object_id < 0x0fffffffffffffffULL &&
        private_id != 0 && private_id < 0x0fffffffffffffffULL &&
        (mode & 0170000) == 0100000 &&
        (bsd_flags & kAppleBsdCompressedFlag) == 0 && !has_decmpfs;
}

struct AppleSecurityAce
{
    std::array<std::byte, 16> applicable{};
    std::uint32_t flags = 0;
    std::uint32_t rights = 0;
};

enum class ProjectedAceKind { Allow, Deny };

struct AppleSecurityRecord
{
    std::array<std::byte, 16> owner{};
    std::array<std::byte, 16> group{};
    bool no_acl = false;
    std::uint32_t acl_flags = 0; // Only meaningful when no_acl is false.
    // XNU skips swapping these bytes for NOACL; their semantic meaning is undefined.
    // Preserve them unchanged, never interpret them as acl_flags or update them.
    std::array<std::byte, 4> no_acl_flags{};
    std::vector<AppleSecurityAce> entries;
};

struct AppleDataStreamRecord
{
    std::uint64_t size = 0, allocated_size = 0, default_crypto_id = 0;
    std::uint64_t total_bytes_written = 0, total_bytes_read = 0;
};

class ApfsExtendedRecordCodec
{
public:
    [[nodiscard]] static bool DecodeDataStream(const AppleExtendedField& field,
        AppleDataStreamRecord& out_stream, std::string& out_error);

    // Structural com.apple.system.Security codec only: no permission or capability decisions.
    // Exactly 44 + 24 * count bytes, count <= 128; NOACL is distinct from an empty ACL.
    [[nodiscard]] static bool DecodeSecurity(
        std::span<const std::byte> bytes, AppleSecurityRecord& out_security,
        std::string& out_error);
    [[nodiscard]] static bool EncodeSecurity(
        const AppleSecurityRecord& security, std::vector<std::byte>& out_bytes,
        std::string& out_error);

    [[nodiscard]] static bool DecodeInode(
        const catalog::BtreeRecord& record,
        AppleInodeRecord& out_inode,
        std::string& out_error);

    // Observational entry point; both entry points require complete, bounded
    // extended fields, including older descriptor-excluding length encodings.
    [[nodiscard]] static bool DecodeInodeReadOnly(const catalog::BtreeRecord& record,
        AppleInodeRecord& out_inode, std::string& out_error);

    // Canonical directory envelope and xfields; name/hash use the selected APSB policy.
    [[nodiscard]] static bool DecodeDirectory(
        const catalog::BtreeRecord& record, const ApfsNamePolicy& policy,
        AppleDirectoryRecord& out_directory, std::string& out_error);

    [[nodiscard]] static bool DecodeSiblingLink(
        const catalog::BtreeRecord& record,
        AppleSiblingLinkRecord& out_link,
        std::string& out_error);

    [[nodiscard]] static bool DecodeSiblingMap(
        const catalog::BtreeRecord& record,
        AppleSiblingMapRecord& out_map,
        std::string& out_error);

    [[nodiscard]] static bool DecodeXattr(
        const catalog::BtreeRecord& record,
        AppleXattrRecord& out_xattr,
        std::string& out_error);
};

} // namespace apfsaccess::rw
