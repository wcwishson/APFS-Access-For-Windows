#include "ApfsObjectMapStore.h"
#include "ApfsSpacemanStore.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace
{
constexpr std::size_t kCheckpointHeaderBytes = 32;
constexpr std::size_t kCheckpointChecksumOffset = 28;
constexpr std::uint32_t kCheckpointChecksumSeed = 2166136261u;
constexpr std::uint32_t kCheckpointChecksumPrime = 16777619u;

void WriteLe32(std::vector<std::byte>& buffer, std::size_t offset, std::uint32_t value)
{
    if (offset + sizeof(std::uint32_t) > buffer.size())
    {
        return;
    }

    buffer[offset + 0] = static_cast<std::byte>(value & 0xffu);
    buffer[offset + 1] = static_cast<std::byte>((value >> 8) & 0xffu);
    buffer[offset + 2] = static_cast<std::byte>((value >> 16) & 0xffu);
    buffer[offset + 3] = static_cast<std::byte>((value >> 24) & 0xffu);
}

void WriteLe64(std::vector<std::byte>& buffer, std::size_t offset, std::uint64_t value)
{
    if (offset + sizeof(std::uint64_t) > buffer.size())
    {
        return;
    }

    for (int i = 0; i < 8; ++i)
    {
        buffer[offset + static_cast<std::size_t>(i)] =
            static_cast<std::byte>((value >> (i * 8)) & 0xffu);
    }
}

std::uint32_t UpdateFnv1a(std::uint32_t hash, const std::byte* bytes, std::size_t length)
{
    for (std::size_t index = 0; index < length; ++index)
    {
        hash ^= static_cast<std::uint32_t>(std::to_integer<unsigned char>(bytes[index]));
        hash *= kCheckpointChecksumPrime;
    }
    return hash;
}

std::uint32_t ComputeCheckpointChecksum(const std::vector<std::byte>& block, std::size_t payload_bytes)
{
    if (block.size() < kCheckpointHeaderBytes || payload_bytes > (block.size() - kCheckpointHeaderBytes))
    {
        return 0;
    }

    auto hash = UpdateFnv1a(kCheckpointChecksumSeed, block.data(), kCheckpointChecksumOffset);
    if (payload_bytes > 0)
    {
        hash = UpdateFnv1a(hash, block.data() + kCheckpointHeaderBytes, payload_bytes);
    }
    return hash;
}

std::vector<std::byte> BuildObjectMapCheckpointV3Block(
    const std::vector<apfsaccess::rw::ApfsObjectMapEntry>& entries,
    std::uint64_t xid)
{
    constexpr std::array<char, 12> kMagic =
    {
        'A', 'P', 'F', 'S', 'R', 'W', 'O', 'M', 'A', 'P', '3', '\0'
    };

    constexpr std::size_t kRecordBytes = 32;
    const auto payload_bytes = entries.size() * kRecordBytes;
    std::vector<std::byte> block(kCheckpointHeaderBytes + payload_bytes, std::byte{0});

    for (std::size_t index = 0; index < kMagic.size(); ++index)
    {
        block[index] = static_cast<std::byte>(kMagic[index]);
    }
    WriteLe64(block, 12, xid);
    WriteLe32(block, 20, static_cast<std::uint32_t>(entries.size()));
    WriteLe32(block, 24, static_cast<std::uint32_t>(payload_bytes));

    std::size_t cursor = kCheckpointHeaderBytes;
    for (const auto& entry : entries)
    {
        WriteLe64(block, cursor + 0, entry.object_id);
        WriteLe64(block, cursor + 8, entry.physical_address);
        WriteLe64(block, cursor + 16, entry.logical_size);
        WriteLe64(block, cursor + 24, entry.xid);
        cursor += kRecordBytes;
    }

    WriteLe32(block, kCheckpointChecksumOffset, ComputeCheckpointChecksum(block, payload_bytes));
    return block;
}

std::vector<std::byte> BuildSpacemanCheckpointV3Block(
    const std::vector<apfsaccess::rw::ApfsExtent>& allocations,
    const std::vector<apfsaccess::rw::ApfsExtent>& free_extents,
    std::uint64_t xid)
{
    constexpr std::array<char, 12> kMagic =
    {
        'A', 'P', 'F', 'S', 'R', 'W', 'S', 'P', 'M', '3', '\0', '\0'
    };

    constexpr std::size_t kRecordBytes = 16;
    const auto total_records = allocations.size() + free_extents.size();
    const auto payload_bytes = total_records * kRecordBytes;
    std::vector<std::byte> block(kCheckpointHeaderBytes + payload_bytes, std::byte{0});

    for (std::size_t index = 0; index < kMagic.size(); ++index)
    {
        block[index] = static_cast<std::byte>(kMagic[index]);
    }
    WriteLe64(block, 12, xid);
    WriteLe32(block, 20, static_cast<std::uint32_t>(allocations.size()));
    WriteLe32(block, 24, static_cast<std::uint32_t>(free_extents.size()));

    std::size_t cursor = kCheckpointHeaderBytes;
    for (const auto& extent : allocations)
    {
        WriteLe64(block, cursor + 0, extent.physical_address);
        WriteLe64(block, cursor + 8, extent.bytes);
        cursor += kRecordBytes;
    }
    for (const auto& extent : free_extents)
    {
        WriteLe64(block, cursor + 0, extent.physical_address);
        WriteLe64(block, cursor + 8, extent.bytes);
        cursor += kRecordBytes;
    }

    WriteLe32(block, kCheckpointChecksumOffset, ComputeCheckpointChecksum(block, payload_bytes));
    return block;
}

bool Require(bool condition, const std::string& message)
{
    if (!condition)
    {
        std::cerr << "[FAIL] " << message << std::endl;
        return false;
    }
    return true;
}

bool TestObjectMapValidatorRejectsAliasedPhysicalAddress()
{
    apfsaccess::rw::ApfsObjectMapStore store;
    std::vector<apfsaccess::rw::ApfsObjectMapEntry> entries =
    {
        { 301, 16384, 4096, 31 },
        { 302, 16384, 4096, 31 },
    };

    return Require(!store.ValidateEntries(entries), "ObjectMap validator should reject aliased physical extents");
}

bool TestSpacemanValidatorRejectsOverlap()
{
    apfsaccess::rw::ApfsSpacemanStore store;
    std::vector<apfsaccess::rw::ApfsExtent> allocations =
    {
        { 4096, 4096 },
        { 6144, 4096 },
    };

    return Require(
        !store.ValidateState(allocations, {}),
        "Spaceman validator should reject overlapping allocations");
}

bool TestSpacemanValidatorRejectsAllocationFreeOverlap()
{
    apfsaccess::rw::ApfsSpacemanStore store;
    std::vector<apfsaccess::rw::ApfsExtent> allocations =
    {
        { 16384, 4096 },
    };
    std::vector<apfsaccess::rw::ApfsExtent> free_extents =
    {
        { 18432, 4096 },
    };

    return Require(
        !store.ValidateState(allocations, free_extents),
        "Spaceman validator should reject allocation/free overlap");
}

} // namespace

int main()
{
    bool ok = true;
    ok &= TestObjectMapValidatorRejectsAliasedPhysicalAddress();
    ok &= TestSpacemanValidatorRejectsOverlap();
    ok &= TestSpacemanValidatorRejectsAllocationFreeOverlap();

    if (!ok)
    {
        return 1;
    }

    std::cout << "[PASS] CanonicalStoreTests" << std::endl;
    return 0;
}
