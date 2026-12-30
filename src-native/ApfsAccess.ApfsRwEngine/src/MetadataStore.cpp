#include "MetadataStore.h"
#include "Sha256Digest.h"
#include "ApfsCompression.h"
#include "CompressionRewrite.h"
#include "VolumeMetadata.h"
#include "VolumeMetadata.h"
#include "TransactionManager.h"
#include "PayloadSpool.h"
#include "CompressionAttributeDigest.h"
#include <stdexcept>
#include "ApfsExtendedRecordCodec.h"
#include "ApfsFormat.h"
#include "ApfsSharedSpace.h"
#include "ApfsNameCodec.h"
#include "ApfsObjectMapStore.h"
#include "ApfsSpacemanStore.h"
#include "ApfsTransactionWriter.h"
#include "AppleCheckpointPublisher.h"
#include "AppleTransactionCommit.h"
#include "AppleVolumeTransaction.h"
#include "ExtentAllocator.h"
#include "InodeMetadataPatch.h"
#include "NativeApfsReader.h"
#include "WriteAheadLog.h"

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <climits>
#include <cstring>
#include <cwctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <limits>
#include <memory>
#include <memory_resource>
#include <span>
#include <sstream>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <Windows.h>

namespace apfsaccess::rw
{
namespace
{
constexpr std::uint64_t kApfsRootDirectoryObjectId = 2;
constexpr std::size_t kCheckpointHeaderBytes = 32;
constexpr std::size_t kCheckpointChecksumOffset = 28;
constexpr std::uint32_t kCheckpointChecksumSeed = 2166136261u;
constexpr std::uint32_t kCheckpointChecksumPrime = 16777619u;
constexpr std::uint64_t kNativeCheckpointBandBlocks = 128;
constexpr std::uint64_t kNativeObjectMapCheckpointOffset = 0;
constexpr std::uint64_t kNativeSpacemanCheckpointOffset = 4;
constexpr std::uint64_t kNativeInodeCheckpointOffset = 8;
constexpr std::uint64_t kNativeBtreeCheckpointOffset = 24;
constexpr std::uint64_t kNativeReplayCheckpointOffset = 64;
constexpr std::uint64_t kNativeOverflowCheckpointOffset = kNativeReplayCheckpointOffset + 2;
constexpr std::uint64_t kNativeObjectMapOverflowBlocks = 48;
constexpr std::uint64_t kNativeInodeOverflowOffset = kNativeOverflowCheckpointOffset + kNativeObjectMapOverflowBlocks;
constexpr std::uint64_t kNativeSpacemanExtensionBlocks = 32;
constexpr std::uint64_t kNativeInodeExtensionBlocks = 192;
constexpr std::uint64_t kNativeBtreeExtensionBlocks = 384;
constexpr std::uint64_t kNativeMetadataExtensionBlocks =
    kNativeInodeExtensionBlocks + kNativeBtreeExtensionBlocks;
constexpr std::uint64_t kNativeCheckpointExtensionBlocks =
    kNativeSpacemanExtensionBlocks + kNativeMetadataExtensionBlocks;
constexpr std::uint64_t kNativeMinimumSpacemanExtensionStartBlock = 1024;
constexpr std::uint64_t kNativeMinimumMetadataExtensionStartBlock = 1024;
constexpr std::uint64_t kNativeSpacemanExtensionOffset = 0;
constexpr std::uint64_t kNativeInodeExtensionOffset = 0;
constexpr std::uint64_t kNativeBtreeExtensionOffset = kNativeInodeExtensionBlocks;
constexpr std::size_t kPayloadBatchContiguousStorageLimit = 64ull * 1024ull * 1024ull;
constexpr std::size_t kPayloadRangeMaterializationChunkBytes = 1024ull * 1024ull;
constexpr std::size_t kPayloadRangeMaterializationWindowBytes = 8ull * 1024ull * 1024ull;
constexpr std::size_t kPayloadTailZeroPadReferenceCopyLimit = 256ull * 1024ull;
constexpr std::size_t kCommittedReadExtentSnapshotCacheMaxEntries = 128;
constexpr std::uint64_t kCommittedReadExtentSnapshotCacheMaxBytes = 4ull * 1024ull * 1024ull;
constexpr std::size_t kCommitBlobBaseHeaderBytes = 13 + 8 + 8 + 4 + 4 + 4 + 4 + 4;
constexpr std::size_t kCommitBlobChecksumOffset = kCommitBlobBaseHeaderBytes;
constexpr std::size_t kCommitBlobIdentityOffset =
    kCommitBlobChecksumOffset + sizeof(std::uint32_t);
constexpr std::size_t kCommitBlobIdentityHexBytes = 32;
constexpr std::size_t kCommitBlobIdentityBytes =
    sizeof(std::uint64_t) + (2 * kCommitBlobIdentityHexBytes);
constexpr std::size_t kCommitBlobPayloadOffsetV3 = kCommitBlobIdentityOffset;
constexpr std::size_t kCommitBlobPayloadOffsetV4 =
    kCommitBlobIdentityOffset + kCommitBlobIdentityBytes;

bool IsCanonicalContentTimeMutation(const MetadataStore::MutationRequest& request)
{
    InodeMetadataPatch patch;
    constexpr auto content_times = InodeMetadataPatch::ModificationTime | InodeMetadataPatch::ChangeTime;
    return request.operation == MetadataStore::MutationOperation::SetInodeMetadata &&
        DecodeInodeMetadataPatch(request.inline_payload, patch) && (patch.mask & ~content_times) == 0 &&
        request.offset == 0 && request.length == request.inline_payload.size() &&
        request.timestamp_utc == 0 && !request.replace_if_exists && request.secondary_path.empty();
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

std::optional<std::uint64_t> ComputeApfsObjectChecksum(std::span<const std::byte> block)
{
    constexpr std::uint64_t kModulus = std::numeric_limits<std::uint32_t>::max();
    constexpr std::size_t kChecksumBytes = sizeof(std::uint64_t);
    if (block.size() < kChecksumBytes + sizeof(std::uint32_t) ||
        ((block.size() - kChecksumBytes) % sizeof(std::uint32_t)) != 0)
    {
        return std::nullopt;
    }

    std::uint64_t sum1 = 0;
    std::uint64_t sum2 = 0;
    for (std::size_t offset = kChecksumBytes; offset < block.size(); offset += sizeof(std::uint32_t))
    {
        const auto value =
            static_cast<std::uint32_t>(std::to_integer<unsigned char>(block[offset + 0])) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(block[offset + 1])) << 8) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(block[offset + 2])) << 16) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(block[offset + 3])) << 24);
        sum1 = (sum1 + value) % kModulus;
        sum2 = (sum2 + sum1) % kModulus;
    }

    const auto low = kModulus - ((sum1 + sum2) % kModulus);
    const auto high = kModulus - ((sum1 + low) % kModulus);
    return (high << 32) | low;
}

bool IsReadTraceEnabled()
{
    static const bool enabled = []()
    {
        wchar_t value[8]{};
        const auto chars = GetEnvironmentVariableW(L"APFSACCESS_TRACE_READS", value, static_cast<DWORD>(std::size(value)));
        return chars > 0 && value[0] != L'\0' && value[0] != L'0';
    }();
    return enabled;
}

void TraceReadFailure(
    std::wstring_view path,
    std::uint64_t object_id,
    std::uint64_t offset,
    std::uint64_t bytes,
    std::wstring_view reason)
{
    if (!IsReadTraceEnabled())
    {
        return;
    }

    std::wcerr << L"[MetadataStore] ReadCommittedFileRange failed"
               << L" path=" << path
               << L" object=" << object_id
               << L" offset=" << offset
               << L" bytes=" << bytes
               << L" reason=" << reason
               << std::endl;
}

void TraceIntegrityFailure(std::wstring_view reason, std::uint64_t object_id = 0)
{
    if (!IsReadTraceEnabled())
    {
        return;
    }

    std::wcerr << L"[MetadataStore] VerifyIntegrity failed"
               << L" reason=" << reason
               << L" object=" << object_id
               << std::endl;
}

void TraceGraphFailure(std::wstring_view reason, std::uint64_t object_id = 0)
{
    if (!IsReadTraceEnabled())
    {
        return;
    }

    std::wcerr << L"[MetadataStore] ValidateInodeGraphState failed"
               << L" reason=" << reason
               << L" object=" << object_id
               << std::endl;
}

void TraceMutationFailure(
    std::wstring_view operation,
    std::wstring_view path,
    std::wstring_view secondary_path,
    std::wstring_view reason)
{
    if (!IsReadTraceEnabled())
    {
        return;
    }

    std::wcerr << L"[MetadataStore] ApplyMutation rejected"
               << L" operation=" << operation
               << L" path=" << path;
    if (!secondary_path.empty())
    {
        std::wcerr << L" secondary=" << secondary_path;
    }
    std::wcerr << L" reason=" << reason
               << std::endl;
}

bool IsPerfCountersEnabled()
{
    static const bool enabled = []()
    {
        wchar_t value[8]{};
        const auto chars = GetEnvironmentVariableW(L"APFSACCESS_PERF_COUNTERS", value, static_cast<DWORD>(std::size(value)));
        if (chars > 0 && value[0] != L'\0')
        {
            return value[0] != L'0';
        }

        std::error_code ec;
        auto marker = std::filesystem::temp_directory_path(ec);
        if (ec)
        {
            return false;
        }
        marker /= "ApfsAccess";
        marker /= "perf-counters.enabled";
        return std::filesystem::exists(marker, ec) && !ec;
    }();
    return enabled;
}

bool IsWorkingFreeExtentSanitizeCacheEnabled()
{
    static const bool enabled = []()
    {
        wchar_t value[8]{};
        const auto chars = GetEnvironmentVariableW(
            L"APFSACCESS_DISABLE_WORKING_FREE_SANITIZE_CACHE",
            value,
            static_cast<DWORD>(std::size(value)));
        return !(chars > 0 && value[0] != L'\0' && value[0] != L'0');
    }();
    return enabled;
}

std::uint64_t ElapsedMicroseconds(std::chrono::steady_clock::time_point started)
{
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - started).count());
}

bool PhysicalRangeContains(std::uint64_t container_start, std::uint64_t container_bytes, std::uint64_t physical_address, std::uint64_t required_bytes)
{
    if (container_start > physical_address ||
        container_start > (std::numeric_limits<std::uint64_t>::max() - container_bytes) ||
        physical_address > (std::numeric_limits<std::uint64_t>::max() - required_bytes))
    {
        return false;
    }

    const auto container_end = container_start + container_bytes;
    const auto requested_end = physical_address + required_bytes;
    return requested_end <= container_end;
}

bool HasPhysicalObjectMapping(const MetadataStore::ObjectMapUpdate& update) noexcept
{
    return update.object_id != 0 &&
           update.physical_address != 0 &&
           update.logical_size != 0;
}

bool HasLogicalExtentCoverage(
    const std::vector<MetadataStore::FileExtent>& extents,
    std::uint64_t logical_size)
{
    if (logical_size == 0)
    {
        return extents.empty();
    }
    if (extents.empty())
    {
        return false;
    }

    std::uint64_t covered_until = 0;
    for (const auto& extent : extents)
    {
        if (extent.bytes == 0 ||
            extent.physical_address == 0 ||
            extent.logical_offset != covered_until ||
            extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }

        covered_until = extent.logical_offset + extent.bytes;
        if (covered_until >= logical_size)
        {
            return true;
        }
    }

    return false;
}

std::vector<MetadataStore::FileExtent> SortFileExtents(std::vector<MetadataStore::FileExtent> extents)
{
    std::sort(extents.begin(), extents.end(), [](const MetadataStore::FileExtent& lhs, const MetadataStore::FileExtent& rhs)
    {
        if (lhs.logical_offset == rhs.logical_offset)
        {
            return lhs.physical_address < rhs.physical_address;
        }
        return lhs.logical_offset < rhs.logical_offset;
    });
    return extents;
}

bool FileExtentsAreSortedByLogicalOffset(const std::vector<MetadataStore::FileExtent>& extents)
{
    for (std::size_t index = 1; index < extents.size(); ++index)
    {
        const auto& previous = extents[index - 1];
        const auto& current = extents[index];
        if (current.logical_offset < previous.logical_offset)
        {
            return false;
        }
        if (current.logical_offset == previous.logical_offset &&
            current.physical_address < previous.physical_address)
        {
            return false;
        }
    }
    return true;
}

const std::vector<MetadataStore::FileExtent>* SortedOrCopiedFileExtents(
    const std::vector<MetadataStore::FileExtent>& extents,
    std::vector<MetadataStore::FileExtent>& scratch)
{
    if (FileExtentsAreSortedByLogicalOffset(extents))
    {
        return &extents;
    }

    scratch = SortFileExtents(extents);
    return &scratch;
}

bool ConservativePhysicalRangeContains(
    std::uint64_t extent_physical_address,
    std::uint64_t extent_bytes,
    std::uint64_t physical_address,
    std::uint64_t required_bytes,
    std::uint32_t block_size)
{
    if (block_size == 0 ||
        extent_physical_address == 0 ||
        extent_bytes == 0 ||
        physical_address == 0 ||
        required_bytes == 0)
    {
        return false;
    }

    const auto block_bytes = static_cast<std::uint64_t>(block_size);
    if (extent_physical_address > (std::numeric_limits<std::uint64_t>::max() - extent_bytes))
    {
        return false;
    }

    const auto aligned_start = extent_physical_address - (extent_physical_address % block_bytes);
    const auto extent_end = extent_physical_address + extent_bytes;
    if ((extent_end % block_bytes) != 0 &&
        extent_end > (std::numeric_limits<std::uint64_t>::max() - (block_bytes - (extent_end % block_bytes))))
    {
        return false;
    }
    const auto aligned_end = (extent_end % block_bytes) == 0
        ? extent_end
        : extent_end + (block_bytes - (extent_end % block_bytes));
    if (aligned_end <= aligned_start)
    {
        return false;
    }

    return PhysicalRangeContains(
        aligned_start,
        aligned_end - aligned_start,
        physical_address,
        required_bytes);
}

bool NormalizeSpacemanExtents(std::vector<MetadataStore::SpacemanAllocation>& extents);

// The list is in address order and its pieces neither overlap nor touch.
bool AllocationsCover(const std::vector<MetadataStore::SpacemanAllocation>& allocations,
    std::uint64_t physical_address, std::uint64_t bytes)
{
    const auto after = std::upper_bound(allocations.begin(), allocations.end(), physical_address,
        [](std::uint64_t address, const auto& allocation) { return address < allocation.physical_address; });
    if (after == allocations.begin()) return false;
    const auto& allocation = *std::prev(after);
    return bytes <= allocation.bytes && physical_address - allocation.physical_address <= allocation.bytes - bytes;
}

bool AddConservativeAllocationFromReadExtents(
    const std::vector<MetadataStore::FileExtent>& extents,
    std::vector<MetadataStore::SpacemanAllocation>& allocations,
    std::uint32_t block_size)
{
    if (block_size == 0)
    {
        return false;
    }

    const auto block_bytes = static_cast<std::uint64_t>(block_size);
    for (const auto& extent : extents)
    {
        if (extent.physical_address == 0 || extent.bytes == 0)
        {
            continue;
        }
        if (extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }

        const auto aligned_start = extent.physical_address - (extent.physical_address % block_bytes);
        const auto physical_end = extent.physical_address + extent.bytes;
        if ((physical_end % block_bytes) != 0 &&
            physical_end > (std::numeric_limits<std::uint64_t>::max() - (block_bytes - (physical_end % block_bytes))))
        {
            return false;
        }
        const auto aligned_end = (physical_end % block_bytes) == 0
            ? physical_end
            : physical_end + (block_bytes - (physical_end % block_bytes));
        if (aligned_end <= aligned_start)
        {
            return false;
        }

        const auto aligned_bytes = aligned_end - aligned_start;
        if (aligned_start == 0 || aligned_bytes == 0)
        {
            return false;
        }
        if (aligned_start > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
        {
            return false;
        }

        allocations.push_back({ aligned_start, aligned_bytes });
    }

    return NormalizeSpacemanExtents(allocations);
}

bool SpacemanExtentsAreSortedNonOverlapping(const std::vector<MetadataStore::SpacemanAllocation>& extents)
{
    std::uint64_t previous_end = 0;
    bool have_previous = false;
    for (const auto& extent : extents)
    {
        if (extent.physical_address == 0 ||
            extent.bytes == 0 ||
            extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }

        const auto extent_end = extent.physical_address + extent.bytes;
        if (have_previous && extent.physical_address < previous_end)
        {
            return false;
        }

        previous_end = extent_end;
        have_previous = true;
    }

    return true;
}

// Takes `removals` out of `extents`; both may overlap and come in any order.
bool SubtractExtents(std::vector<MetadataStore::SpacemanAllocation>& extents,
    std::vector<MetadataStore::SpacemanAllocation> removals)
{
    if (!NormalizeSpacemanExtents(extents) || !NormalizeSpacemanExtents(removals)) return false;
    std::vector<MetadataStore::SpacemanAllocation> left;
    left.reserve(extents.size());
    auto first = removals.begin();
    for (const auto& extent : extents)
    {
        auto cursor = extent.physical_address;
        const auto end = cursor + extent.bytes;
        while (first != removals.end() && first->physical_address + first->bytes <= cursor) ++first;
        for (auto at = first; at != removals.end() && at->physical_address < end; ++at)
        {
            if (at->physical_address > cursor) left.push_back({cursor, at->physical_address - cursor});
            cursor = at->physical_address + at->bytes;
        }
        if (cursor < end) left.push_back({cursor, end - cursor});
    }
    extents = std::move(left);
    return true;
}

bool NormalizeSpacemanExtents(std::vector<MetadataStore::SpacemanAllocation>& extents)
{
    if (extents.empty())
    {
        return true;
    }

    std::sort(
        extents.begin(),
        extents.end(),
        [](const MetadataStore::SpacemanAllocation& lhs, const MetadataStore::SpacemanAllocation& rhs)
        {
            if (lhs.physical_address == rhs.physical_address)
            {
                return lhs.bytes < rhs.bytes;
            }
            return lhs.physical_address < rhs.physical_address;
        });

    std::vector<MetadataStore::SpacemanAllocation> merged;
    merged.reserve(extents.size());
    for (const auto& extent : extents)
    {
        if (extent.physical_address == 0 || extent.bytes == 0)
        {
            continue;
        }
        if (extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }

        if (merged.empty())
        {
            merged.push_back(extent);
            continue;
        }

        auto& previous = merged.back();
        if (previous.physical_address > (std::numeric_limits<std::uint64_t>::max() - previous.bytes))
        {
            return false;
        }

        const auto previous_end = previous.physical_address + previous.bytes;
        const auto extent_end = extent.physical_address + extent.bytes;
        if (extent.physical_address <= previous_end)
        {
            if (extent_end > previous_end)
            {
                previous.bytes = extent_end - previous.physical_address;
            }
            continue;
        }

        merged.push_back(extent);
    }

    extents = std::move(merged);
    return true;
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

std::string BuildBtreeKeyBlob(const std::vector<std::byte>& key)
{
    if (key.empty())
    {
        return {};
    }

    return std::string(
        reinterpret_cast<const char*>(key.data()),
        reinterpret_cast<const char*>(key.data()) + static_cast<std::ptrdiff_t>(key.size()));
}

struct ScopeExit
{
    std::function<void()> callback;

    ~ScopeExit()
    {
        if (callback)
        {
            callback();
        }
    }
};

bool TryReadLe32(const std::vector<std::byte>& buffer, std::size_t offset, std::uint32_t& value)
{
    if (offset + sizeof(std::uint32_t) > buffer.size())
    {
        return false;
    }

    value = static_cast<std::uint32_t>(std::to_integer<unsigned char>(buffer[offset + 0])) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buffer[offset + 1])) << 8) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buffer[offset + 2])) << 16) |
            (static_cast<std::uint32_t>(std::to_integer<unsigned char>(buffer[offset + 3])) << 24);
    return true;
}

bool CanReportCanonicalCommitReady(
    bool canonical_state_loaded,
    bool commit_path_ready,
    bool recovery_required)
{
    return canonical_state_loaded &&
           commit_path_ready &&
           !recovery_required;
}

bool TryReadLe64(const std::vector<std::byte>& buffer, std::size_t offset, std::uint64_t& value)
{
    if (offset + sizeof(std::uint64_t) > buffer.size())
    {
        return false;
    }

    value = static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 0])) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 1])) << 8) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 2])) << 16) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 3])) << 24) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 4])) << 32) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 5])) << 40) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 6])) << 48) |
            (static_cast<std::uint64_t>(std::to_integer<unsigned char>(buffer[offset + 7])) << 56);
    return true;
}

bool TryReadWideStringWithLength(
    const std::vector<std::byte>& buffer,
    std::size_t& cursor,
    std::wstring& value)
{
    value.clear();

    std::uint32_t length = 0;
    if (!TryReadLe32(buffer, cursor, length))
    {
        return false;
    }
    cursor += sizeof(std::uint32_t);

    const auto required_bytes = static_cast<std::uint64_t>(length) * 2ull;
    if (required_bytes > (std::numeric_limits<std::size_t>::max() - cursor))
    {
        return false;
    }
    if (static_cast<std::size_t>(required_bytes) > (buffer.size() - cursor))
    {
        return false;
    }

    value.reserve(length);
    for (std::uint32_t index = 0; index < length; ++index)
    {
        const auto lo = static_cast<std::uint16_t>(std::to_integer<unsigned char>(buffer[cursor + 0]));
        const auto hi = static_cast<std::uint16_t>(std::to_integer<unsigned char>(buffer[cursor + 1]));
        const auto code_unit = static_cast<std::uint16_t>(lo | (hi << 8));
        value.push_back(static_cast<wchar_t>(code_unit));
        cursor += 2;
    }
    return true;
}

std::wstring BuildDirectoryEntryIndexKey(std::uint64_t parent_object_id, const std::wstring& entry_name)
{
    std::wstring key = std::to_wstring(parent_object_id);
    key.push_back(L'\x1f');
    key += entry_name;
    return key;
}

constexpr std::uint64_t kAppleFsObjectIdMask = (1ull << 60) - 1;
constexpr std::uint64_t kAppleFsRecordTypeShift = 60;
constexpr std::uint64_t kAppleFsRecordTypeInode = 3;
constexpr std::uint64_t kAppleFsRecordTypeXattr = 4;
constexpr std::uint64_t kAppleFsRecordTypeSiblingLink = 5;
constexpr std::uint64_t kAppleFsRecordTypeDstreamId = 6;
constexpr std::uint64_t kAppleFsRecordTypeCryptoState = 7;
constexpr std::uint64_t kAppleFsRecordTypeFileExtent = 8;
constexpr std::uint64_t kAppleFsRecordTypeDirectory = 9;
constexpr std::uint64_t kAppleFsRecordTypeDirectoryStats = 10;
constexpr std::uint64_t kAppleFsRecordTypeSiblingMap = 12;
constexpr std::uint64_t kAppleFsRecordTypeFileInfo = 13;
constexpr std::uint8_t kAppleInodeNameField = 4;
constexpr std::uint8_t kAppleInodeDataStreamField = 8;
constexpr std::uint16_t kAppleModeTypeMask = 0170000;
constexpr std::uint16_t kAppleModeFifo = 0010000;
constexpr std::uint16_t kAppleModeCharacterDevice = 0020000;
constexpr std::uint16_t kAppleModeDirectory = 0040000;
constexpr std::uint16_t kAppleModeBlockDevice = 0060000;
constexpr std::uint16_t kAppleModeRegular = 0100000;
constexpr std::uint16_t kAppleModeSymbolicLink = 0120000;
constexpr std::uint16_t kAppleModeSocket = 0140000;
constexpr std::uint16_t kAppleDirectoryTypeMask = 0x000f;
constexpr std::uint16_t kAppleDirectoryTypeFifo = 1;
constexpr std::uint16_t kAppleDirectoryTypeCharacterDevice = 2;
constexpr std::uint16_t kAppleDirectoryTypeDirectory = 4;
constexpr std::uint16_t kAppleDirectoryTypeBlockDevice = 6;
constexpr std::uint16_t kAppleDirectoryTypeRegular = 8;
constexpr std::uint16_t kAppleDirectoryTypeSymbolicLink = 10;
constexpr std::uint16_t kAppleDirectoryTypeSocket = 12;
constexpr std::size_t kMaximumAppleEmbeddedXattrBytes = 3804;
constexpr std::uint64_t kAppleMinimumUserObjectId = 16;
constexpr std::string_view kAppleSymbolicLinkXattr = "com.apple.fs.symlink";

std::uint16_t AppleModeTypeForNode(MetadataStore::NodeType node_type)
{
    switch (node_type)
    {
    case MetadataStore::NodeType::Directory:
        return kAppleModeDirectory;
    case MetadataStore::NodeType::SymbolicLink:
        return kAppleModeSymbolicLink;
    case MetadataStore::NodeType::Fifo:
        return kAppleModeFifo;
    case MetadataStore::NodeType::Socket:
        return kAppleModeSocket;
    case MetadataStore::NodeType::CharacterDevice:
        return kAppleModeCharacterDevice;
    case MetadataStore::NodeType::BlockDevice:
        return kAppleModeBlockDevice;
    case MetadataStore::NodeType::RegularFile:
    default:
        return kAppleModeRegular;
    }
}

std::uint16_t AppleDirectoryTypeForNode(MetadataStore::NodeType node_type)
{
    switch (node_type)
    {
    case MetadataStore::NodeType::Directory:
        return kAppleDirectoryTypeDirectory;
    case MetadataStore::NodeType::SymbolicLink:
        return kAppleDirectoryTypeSymbolicLink;
    case MetadataStore::NodeType::Fifo:
        return kAppleDirectoryTypeFifo;
    case MetadataStore::NodeType::Socket:
        return kAppleDirectoryTypeSocket;
    case MetadataStore::NodeType::CharacterDevice:
        return kAppleDirectoryTypeCharacterDevice;
    case MetadataStore::NodeType::BlockDevice:
        return kAppleDirectoryTypeBlockDevice;
    case MetadataStore::NodeType::RegularFile:
    default:
        return kAppleDirectoryTypeRegular;
    }
}
constexpr std::uint64_t kWindowsFileTimeUnixEpochTicks = 116444736000000000ull;

class MetadataStoreDeviceSource final : public catalog::RandomAccessSource
{
public:
    explicit MetadataStoreDeviceSource(const BlockDevice& device, catalog::KnownSpaceChunks known = {})
        : device_(device), known_(std::move(known)) {}

    catalog::KnownSpaceChunks KnownChunks() const override { return known_; }

    [[nodiscard]] std::uint64_t SizeBytes() const override
    {
        return device_.GetGeometry().total_bytes;
    }

    [[nodiscard]] bool Read(
        std::uint64_t offset,
        std::size_t size,
        std::vector<std::byte>& out_bytes) const override
    {
        out_bytes.clear();
        return size == 0 ||
            (device_.Read(offset, size, out_bytes) && out_bytes.size() == size);
    }

private:
    const BlockDevice& device_;
    const catalog::KnownSpaceChunks known_;
};

bool ParseAppleFsKey(
    const catalog::BtreeRecord& record,
    std::uint64_t& out_object_id,
    std::uint64_t& out_record_type)
{
    const auto key = catalog::ReadU64LE(record.key, 0);
    if (!key.has_value())
    {
        return false;
    }
    out_object_id = key.value() & kAppleFsObjectIdMask;
    out_record_type = key.value() >> kAppleFsRecordTypeShift;
    return out_object_id != 0 && out_record_type != 0;
}

std::size_t AlignAppleExtendedFieldBytes(std::size_t size)
{
    return (size + 7u) & ~std::size_t{7u};
}

bool DecodeAppleExtendedFields(
    const std::vector<std::byte>& value,
    std::size_t offset,
    std::vector<AppleExtendedField>& out_fields)
{
    out_fields.clear();
    if (offset == value.size())
    {
        return true;
    }
    if (offset > value.size() || value.size() - offset < 4)
    {
        return false;
    }

    const auto count_value = catalog::ReadU16LE(value, offset);
    const auto used_value = catalog::ReadU16LE(value, offset + 2);
    if (!count_value.has_value() || !used_value.has_value())
    {
        return false;
    }
    const auto count = static_cast<std::size_t>(count_value.value());
    const auto used = static_cast<std::size_t>(used_value.value());
    if (count == 0)
    {
        return used == 0 && offset + 4 == value.size();
    }
    if (count > 1024 || count > (std::numeric_limits<std::size_t>::max() / 4))
    {
        return false;
    }
    const auto descriptor_bytes = count * 4;
    // Apple counts only the padded values in xf_used_data; builds of this engine
    // before 2.0 also counted the descriptor table. Both must consume the
    // complete descriptor/value area.
    const auto remaining = value.size() - offset - 4;
    if (descriptor_bytes > remaining ||
        (used != remaining && used != remaining - descriptor_bytes))
    {
        return false;
    }

    const auto descriptors = offset + 4;
    auto data_cursor = descriptors + descriptor_bytes;
    const auto data_end = value.size();
    std::unordered_set<std::uint8_t> types;
    out_fields.reserve(count);
    for (std::size_t index = 0; index < count; ++index)
    {
        const auto descriptor = descriptors + index * 4;
        const auto type = std::to_integer<std::uint8_t>(value[descriptor]);
        const auto flags = std::to_integer<std::uint8_t>(value[descriptor + 1]);
        const auto size_value = catalog::ReadU16LE(value, descriptor + 2);
        if (type == 0 || !types.insert(type).second || !size_value.has_value())
        {
            return false;
        }
        const auto field_size = static_cast<std::size_t>(size_value.value());
        const auto padded_size = AlignAppleExtendedFieldBytes(field_size);
        if (padded_size < field_size || padded_size > data_end - data_cursor)
        {
            return false;
        }
        AppleExtendedField field;
        field.type = type;
        field.flags = flags;
        field.data.assign(
            value.begin() + static_cast<std::ptrdiff_t>(data_cursor),
            value.begin() + static_cast<std::ptrdiff_t>(data_cursor + field_size));
        out_fields.push_back(std::move(field));
        data_cursor += padded_size;
    }
    return data_cursor == data_end;
}

bool DecodeAppleInodeRecord(
    const catalog::BtreeRecord& record,
    AppleInodeRecord& out_inode)
{
    std::uint64_t object_id = 0;
    std::uint64_t record_type = 0;
    if (!ParseAppleFsKey(record, object_id, record_type) ||
        record_type != kAppleFsRecordTypeInode || record.value.size() < 0x5c)
    {
        return false;
    }
    const auto read64 = [&](std::size_t offset) {
        return catalog::ReadU64LE(record.value, offset);
    };
    const auto read32 = [&](std::size_t offset) {
        return catalog::ReadU32LE(record.value, offset);
    };
    const auto parent = read64(0x00);
    const auto private_id = read64(0x08);
    const auto create_time = read64(0x10);
    const auto modification_time = read64(0x18);
    const auto change_time = read64(0x20);
    const auto access_time = read64(0x28);
    const auto internal_flags = read64(0x30);
    const auto children = read32(0x38);
    const auto protection = read32(0x3c);
    const auto generation = read32(0x40);
    const auto bsd_flags = read32(0x44);
    const auto owner = read32(0x48);
    const auto group = read32(0x4c);
    const auto mode = catalog::ReadU16LE(record.value, 0x50);
    const auto uncompressed_size = read64(0x54);
    if (!parent.has_value() || !private_id.has_value() ||
        !create_time.has_value() || !modification_time.has_value() ||
        !change_time.has_value() || !access_time.has_value() ||
        !internal_flags.has_value() || !children.has_value() ||
        !protection.has_value() || !generation.has_value() ||
        !bsd_flags.has_value() || !owner.has_value() || !group.has_value() ||
        !mode.has_value() || !uncompressed_size.has_value() ||
        children.value() > static_cast<std::uint32_t>(
            std::numeric_limits<std::int32_t>::max()))
    {
        return false;
    }

    AppleInodeRecord decoded;
    decoded.object_id = object_id;
    decoded.parent_id = parent.value();
    decoded.private_id = private_id.value();
    decoded.create_time = create_time.value();
    decoded.modification_time = modification_time.value();
    decoded.change_time = change_time.value();
    decoded.access_time = access_time.value();
    decoded.internal_flags = internal_flags.value();
    decoded.children_or_links = static_cast<std::int32_t>(children.value());
    decoded.default_protection_class = protection.value();
    decoded.write_generation = generation.value();
    decoded.bsd_flags = bsd_flags.value();
    decoded.owner = owner.value();
    decoded.group = group.value();
    decoded.mode = mode.value();
    decoded.uncompressed_size = uncompressed_size.value();
    if (!DecodeAppleExtendedFields(
            record.value, 0x5c, decoded.extended_fields))
    {
        return false;
    }
    out_inode = std::move(decoded);
    return true;
}

bool DecodeAppleDirectoryRecord(
    const catalog::BtreeRecord& record,
    const ApfsNamePolicy& name_policy,
    AppleDirectoryRecord& out_directory)
{
    std::uint64_t parent_id = 0;
    std::uint64_t record_type = 0;
    if (!ParseAppleFsKey(record, parent_id, record_type) ||
        record_type != kAppleFsRecordTypeDirectory ||
        record.value.size() < 18)
    {
        return false;
    }
    const auto file_id = catalog::ReadU64LE(record.value, 0);
    const auto date_added = catalog::ReadU64LE(record.value, 8);
    const auto flags = catalog::ReadU16LE(record.value, 16);
    if (!file_id.has_value() || !date_added.has_value() || !flags.has_value())
    {
        return false;
    }

    std::size_t name_offset = 0;
    std::size_t length = 0;
    std::uint32_t name_length_and_hash = 0;
    if (name_policy.UsesHashedDirectoryKeys())
    {
        const auto packed = catalog::ReadU32LE(record.key, 8);
        if (!packed.has_value())
        {
            return false;
        }
        name_length_and_hash = packed.value();
        length = static_cast<std::size_t>(name_length_and_hash & 0x3ffu);
        name_offset = 12;
    }
    else
    {
        const auto serialized_length = catalog::ReadU16LE(record.key, 8);
        if (!serialized_length.has_value())
        {
            return false;
        }
        length = static_cast<std::size_t>(serialized_length.value());
        name_offset = 10;
    }
    if (length < 2 || name_offset > record.key.size() ||
        length > record.key.size() - name_offset ||
        name_offset + length != record.key.size() ||
        record.key[name_offset + length - 1] != std::byte{0})
    {
        return false;
    }
    for (std::size_t index = 0; index + 1 < length; ++index)
    {
        if (record.key[name_offset + index] == std::byte{0})
        {
            return false;
        }
    }

    AppleDirectoryRecord decoded;
    decoded.parent_id = parent_id;
    decoded.file_id = file_id.value();
    decoded.date_added = date_added.value();
    decoded.flags = flags.value();
    decoded.name_utf8.reserve(length - 1);
    for (std::size_t index = 0; index + 1 < length; ++index)
    {
        decoded.name_utf8.push_back(static_cast<char>(
            std::to_integer<unsigned char>(record.key[name_offset + index])));
    }
    const auto name_bytes = std::span(
        reinterpret_cast<const std::byte*>(decoded.name_utf8.data()),
        decoded.name_utf8.size());
    const auto decoded_name = ApfsNameCodec::Decode(name_bytes, name_policy);
    if (!decoded_name.ok() ||
        (name_policy.UsesHashedDirectoryKeys() &&
         !ApfsNameCodec::MatchesHashedDirectoryKey(
             *decoded_name.value, name_length_and_hash)))
    {
        return false;
    }
    if (!DecodeAppleExtendedFields(
            record.value, 18, decoded.extended_fields))
    {
        return false;
    }
    out_directory = std::move(decoded);
    return true;
}

bool DecodeAppleFileExtentRecord(
    const catalog::BtreeRecord& record,
    AppleFileExtentRecord& out_extent,
    std::uint32_t block_size)
{
    std::string error;
    return ::apfsaccess::rw::DecodeAppleFileExtentRecord(
        record, block_size, out_extent, error);
}

bool WideToUtf8Strict(std::wstring_view value, std::string& out_utf8)
{
    out_utf8.clear();
    if (value.empty() || value.size() > static_cast<std::size_t>(INT_MAX))
    {
        return false;
    }
    const auto required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0)
    {
        return false;
    }
    out_utf8.resize(static_cast<std::size_t>(required));
    return WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), out_utf8.data(), required,
        nullptr, nullptr) == required;
}

std::uint64_t WindowsFileTimeToAppleNanoseconds(std::uint64_t file_time)
{
    if (file_time <= kWindowsFileTimeUnixEpochTicks)
    {
        return 0;
    }
    const auto unix_ticks = file_time - kWindowsFileTimeUnixEpochTicks;
    if (unix_ticks > std::numeric_limits<std::uint64_t>::max() / 100)
    {
        return 0;
    }
    return unix_ticks * 100;
}

void WriteAppleFieldU64(
    std::vector<std::byte>& bytes,
    std::size_t offset,
    std::uint64_t value)
{
    if (bytes.size() < offset + sizeof(value))
    {
        bytes.resize(offset + sizeof(value), std::byte{0});
    }
    for (std::size_t index = 0; index < sizeof(value); ++index)
    {
        bytes[offset + index] = static_cast<std::byte>(
            (value >> (index * 8)) & 0xffu);
    }
}

AppleExtendedField* FindAppleExtendedField(
    std::vector<AppleExtendedField>& fields,
    std::uint8_t type)
{
    const auto found = std::find_if(fields.begin(), fields.end(),
        [type](const auto& field) { return field.type == type; });
    return found == fields.end() ? nullptr : &*found;
}

void RemoveAppleExtendedField(
    std::vector<AppleExtendedField>& fields,
    std::uint8_t type)
{
    std::erase_if(fields,
        [type](const auto& field) { return field.type == type; });
}

bool SameProjectedInode(
    const MetadataStore::InodeRecord& left,
    const MetadataStore::InodeRecord& right)
{
    return left.object_id == right.object_id &&
        left.parent_object_id == right.parent_object_id &&
        left.name == right.name &&
        left.name_utf8 == right.name_utf8 &&
        left.is_directory == right.is_directory &&
        left.logical_size == right.logical_size &&
        left.allocation_size == right.allocation_size &&
        left.timestamp_utc == right.timestamp_utc &&
        left.private_id == right.private_id &&
        left.create_time_utc == right.create_time_utc &&
        left.modification_time_utc == right.modification_time_utc &&
        left.change_time_utc == right.change_time_utc &&
        left.access_time_utc == right.access_time_utc &&
        left.internal_flags == right.internal_flags &&
        left.link_count == right.link_count &&
        left.directory_entry_count == right.directory_entry_count &&
        left.default_protection_class == right.default_protection_class &&
        left.write_generation == right.write_generation &&
        left.bsd_flags == right.bsd_flags &&
        left.owner == right.owner &&
        left.group == right.group &&
        left.mode == right.mode &&
        left.reserved_pad == right.reserved_pad &&
        left.node_type == right.node_type &&
        left.symlink_target_utf8 == right.symlink_target_utf8;
}

bool SameDirectoryLink(
    const MetadataStore::DirectoryLink& left,
    const MetadataStore::DirectoryLink& right)
{
    return left.parent_object_id == right.parent_object_id &&
        left.entry_name == right.entry_name &&
        left.entry_name_utf8 == right.entry_name_utf8 &&
        left.child_object_id == right.child_object_id &&
        left.sibling_id == right.sibling_id &&
        left.date_added == right.date_added &&
        left.flags == right.flags;
}

std::wstring WidenAppleError(std::string_view error)
{
    return std::wstring(error.begin(), error.end());
}

bool IsAppleCheckpointRetentionCapacityError(std::string_view error)
{
    return error == "AppleSpacemanBitmapRetentionExhausted" ||
        error == "AppleSpacemanInternalPoolRetentionExhausted" ||
        error == "AppleCheckpointDataRetentionExhausted" ||
        error == "AppleCheckpointDescriptorRetentionExhausted";
}

template <typename CanonicalPathKey>
bool BuildNativeProjectionInodeGraph(
    const NativeApfsVolumeProjection& projection,
    CanonicalPathKey&& canonical_path_key,
    std::unordered_map<std::uint64_t, MetadataStore::InodeRecord>& out_inodes,
    std::unordered_map<std::wstring, std::uint64_t>& out_path_index,
    std::vector<MetadataStore::DirectoryLink>& out_directory_links)
{
    out_inodes.clear();
    out_path_index.clear();
    out_directory_links.clear();
    out_inodes.reserve(projection.inodes.size());
    out_path_index.reserve(projection.directory_links.size() + 1);
    out_directory_links.reserve(projection.directory_links.size());

    for (const auto& inode : projection.inodes)
    {
        if (inode.object_id == 0 || inode.full_path.empty() ||
            !out_inodes.emplace(inode.object_id, inode).second)
        {
            return false;
        }

        const auto key = canonical_path_key(inode.full_path);
        if (key.empty())
        {
            return false;
        }
        auto [path_it, inserted] = out_path_index.emplace(key, inode.object_id);
        if (!inserted && path_it->second != inode.object_id)
        {
            return false;
        }
    }

    for (const auto& link : projection.directory_links)
    {
        const auto parent_it = out_inodes.find(link.parent_object_id);
        const auto child_it = out_inodes.find(link.child_object_id);
        if (link.entry_name.empty() ||
            parent_it == out_inodes.end() ||
            child_it == out_inodes.end() ||
            !parent_it->second.is_directory)
        {
            return false;
        }

        auto path = parent_it->second.full_path;
        if (path != L"\\")
        {
            path.push_back(L'\\');
        }
        path.append(link.entry_name);
        const auto key = canonical_path_key(path);
        if (key.empty())
        {
            return false;
        }
        auto [path_it, inserted] = out_path_index.emplace(key, link.child_object_id);
        if (!inserted && path_it->second != link.child_object_id)
        {
            return false;
        }
        out_directory_links.push_back(link);
    }

    return true;
}
} // namespace

MetadataStore::MetadataStore(VolumeContext context)
    : context_(std::move(context))
    , device_(std::make_shared<BlockDevice>(
          context_.device_path, context_.device_offset_bytes))
{
}

MetadataStore::MetadataStore(
    VolumeContext context, std::shared_ptr<BlockDevice> device)
    : context_(std::move(context))
    , device_(device != nullptr
            ? std::move(device)
            : std::make_shared<BlockDevice>(
                context_.device_path, context_.device_offset_bytes))
{
}

const MetadataStore::VolumeContext& MetadataStore::Context() const noexcept
{
    return context_;
}

const BlockDevice& MetadataStore::Device() const noexcept
{
    return *device_;
}

bool MetadataStore::LoadContainerState()
{
    if (immutable_snapshot_view_) return false;
    return LoadContainerSuperblocks();
}

bool MetadataStore::LoadVolumeState()
{
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    return LoadVolumeState(source);
}

bool MetadataStore::LoadVolumeState(const catalog::RandomAccessSource& source)
{
    if (immutable_snapshot_view_) return false;
    std::optional<BlockDevice::StableImageIdentity> image_identity;
    BlockDevice::StableImageIdentity identity;
    if (device_->QueryStableReadOnlyImageIdentity(identity) && device_->RevalidateStableReadOnlyImage())
        image_identity = identity;
    std::string raw_identity;
    if (context_.shared_container_session && device_->IsRawWriterAccepted())
    {
        const auto& raw_writer_identity = device_->RawWriterIdentity();
        const auto budget = source.ReadBudget();
        if (budget && !budget->Materialize(0, raw_writer_identity.size())) return false;
        raw_identity = raw_writer_identity;
    }
    if (!LoadContainerSuperblocks(source))
    {
        MarkRecoveryRequired(L"ContainerStateLoadFailed");
        return false;
    }

    // A member view alone never establishes freshness. This pointer is handed
    // down only after the loader above succeeded on this same held source.
    const auto* fresh_checkpoint = (image_identity || !raw_identity.empty()) &&
        authoritative_apple_checkpoint_view_ ? &*authoritative_apple_checkpoint_view_ : nullptr;
    if (!LoadObjectMap(&source, fresh_checkpoint, std::move(image_identity), std::move(raw_identity)))
    {
        if (recovery_reason_.empty())
        {
            MarkRecoveryRequired(L"ObjectMapLoadFailed");
        }
        return false;
    }

    if (!LoadSpacemanState())
    {
        if (recovery_reason_.empty())
        {
            MarkRecoveryRequired(L"SpacemanStateLoadFailed");
        }
        return false;
    }

    if (!EnsureRootState())
    {
        MarkRecoveryRequired(L"RootStateInvalid");
        return false;
    }

    if (context_.integrity_check_on_mount && !VerifyIntegrity(/*graph_checked=*/true)) // by EnsureRootState
    {
        MarkRecoveryRequired(ResolveIntegrityCheckFailureRecoveryReason());
        return false;
    }

    return true;
}

bool MetadataStore::LoadCanonicalState()
{
    if (immutable_snapshot_view_) return false;
    canonical_state_loaded_ = false;
    canonical_commit_ready_ = false;

    if (!LoadVolumeState())
    {
        if (recovery_reason_.empty())
        {
            MarkRecoveryRequired(L"CanonicalVolumeStateLoadFailed");
        }
        return false;
    }

    ApfsObjectMapStore object_map_store;
    std::vector<ApfsObjectMapEntry> object_map_entries;
    object_map_entries.reserve(committed_object_map_.size());
    for (const auto& [_, update] : committed_object_map_)
    {
        if (!HasPhysicalObjectMapping(update))
        {
            continue;
        }

        object_map_entries.push_back(
            {
                update.object_id,
                update.physical_address,
                update.logical_size,
                update.xid,
            });
    }
    if (!object_map_store.ValidateEntries(object_map_entries))
    {
        MarkRecoveryRequired(L"CanonicalObjectMapStateInvalid");
        return false;
    }

    ApfsSpacemanStore spaceman_store;
    std::vector<ApfsExtent> allocations;
    allocations.reserve(committed_spaceman_allocations_.size());
    for (const auto& allocation : committed_spaceman_allocations_)
    {
        allocations.push_back({ allocation.physical_address, allocation.bytes });
    }

    std::vector<ApfsExtent> free_extents;
    free_extents.reserve(committed_spaceman_free_extents_.size());
    for (const auto& extent : committed_spaceman_free_extents_)
    {
        free_extents.push_back({ extent.physical_address, extent.bytes });
    }
    if (!spaceman_store.ValidateState(allocations, free_extents))
    {
        MarkRecoveryRequired(L"CanonicalSpacemanStateInvalid");
        return false;
    }

    canonical_state_loaded_ = container_loaded_ &&
                              object_map_loaded_ &&
                              spaceman_loaded_;
    canonical_commit_ready_ = CanReportCanonicalCommitReady(
        canonical_state_loaded_,
        commit_path_ready_,
        recovery_required_);
    return canonical_state_loaded_;
}

bool MetadataStore::LoadContainerSuperblocks()
{
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    return LoadContainerSuperblocks(source);
}

bool MetadataStore::LoadContainerSuperblocks(const catalog::RandomAccessSource& source)
{
    if (!ReadContainerHeader(source)) return false;
    ForgetVolumeState();
    container_loaded_ = true;
    return true;
}

bool MetadataStore::ReadContainerHeader(const catalog::RandomAccessSource& source)
{
    if (immutable_snapshot_view_) return false;
    struct ParsedSuperblock
    {
        std::uint32_t block_size = 0;
        std::uint64_t total_blocks = 0;
        std::uint64_t checkpoint_xid = 0;
        std::uint64_t spaceman_object_id = 0;
        std::uint64_t container_omap_object_id = 0;
        std::uint64_t first_sb_block = 0;
        std::uint64_t first_meta_block = 0;
        std::uint32_t current_sb_map_index = 0;
        std::uint32_t next_meta_index = 0;
        std::uint32_t current_meta_index = 0;
    };

    ParsedSuperblock selected{};
    std::uint64_t selected_offset = 0;
    std::uint64_t secondary_offset = 0;
    std::vector<std::byte> selected_superblock_bytes;
    std::unordered_map<std::uint64_t, std::uint64_t> selected_ephemeral_map;
    std::vector<std::uint64_t> selected_checkpoint_map_blocks;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> selected_ephemeral_ranges;
    std::optional<catalog::AppleCheckpointView> selected_apple_checkpoint;
    authoritative_apple_checkpoint_view_.reset();

    std::string checkpoint_error;
    selected_apple_checkpoint = catalog::LoadAppleCheckpointView(source, 0, source.SizeBytes(), checkpoint_error);
    if (!selected_apple_checkpoint)
    {
        container_loaded_ = false;
        active_superblock_bytes_.clear();
        return false;
    }
    const auto* checkpoint = &selected_apple_checkpoint->container;
    {
        const auto& nxsb = checkpoint->superblock;
        selected.block_size = nxsb.block_size;
        selected.total_blocks = nxsb.block_count;
        selected.checkpoint_xid = nxsb.xid;
        selected.spaceman_object_id = nxsb.spaceman_oid;
        selected.container_omap_object_id = nxsb.omap_oid;
        selected.first_sb_block = nxsb.xp_desc_base_block;
        selected.first_meta_block = nxsb.xp_data_base_block;
        selected.current_sb_map_index = checkpoint->checkpoint_map_blocks.empty()
            ? nxsb.xp_desc_index
            : static_cast<std::uint32_t>(
                checkpoint->checkpoint_map_blocks.back() - nxsb.xp_desc_base_block);
        selected.next_meta_index = nxsb.xp_data_next;
        selected.current_meta_index = nxsb.xp_data_index;
        selected_offset = checkpoint->superblock_physical_block *
            static_cast<std::uint64_t>(nxsb.block_size);
        selected_superblock_bytes = checkpoint->superblock_bytes;
        selected_checkpoint_map_blocks = checkpoint->checkpoint_map_blocks;
        for (const auto& mapping : checkpoint->mappings)
        {
            selected_ephemeral_map[mapping.object_id] = mapping.physical_block;
            selected_ephemeral_ranges.emplace_back(
                mapping.physical_block,
                mapping.size_bytes / nxsb.block_size);
        }
    }

    if (selected.block_size == 0 || selected.total_blocks == 0)
    {
        container_loaded_ = false;
        active_superblock_bytes_.clear();
        return false;
    }

    block_size_ = selected.block_size;
    total_blocks_ = selected.total_blocks;
    checkpoint_xid_ = selected.checkpoint_xid;
    loaded_superblock_checkpoint_xid_ = selected.checkpoint_xid;
    active_superblock_offset_ = selected_offset;
    alternate_superblock_offset_ = secondary_offset;
    first_superblock_block_ = selected.first_sb_block;
    first_meta_block_ = selected.first_meta_block;
    current_superblock_map_index_ = selected.current_sb_map_index;
    next_meta_index_ = selected.next_meta_index;
    current_meta_index_ = selected.current_meta_index;
    spaceman_object_id_ = selected.spaceman_object_id;
    container_omap_object_id_ = selected.container_omap_object_id;
    root_directory_object_id_ = 0;
    active_superblock_bytes_ = std::move(selected_superblock_bytes);
    checkpoint_ephemeral_object_block_map_ = std::move(selected_ephemeral_map);
    active_checkpoint_map_blocks_ = std::move(selected_checkpoint_map_blocks);
    active_checkpoint_ephemeral_block_ranges_ = std::move(selected_ephemeral_ranges);
    known_chunks_ = std::make_shared<const std::vector<catalog::AppleSpacemanChunkView>>(selected_apple_checkpoint->spaceman.chunks);
    authoritative_apple_checkpoint_view_ = std::move(selected_apple_checkpoint);
    if (authoritative_apple_checkpoint_view_.has_value() &&
        context_.volume_object_id != 0)
    {
        const auto selected_volume = std::find_if(
            authoritative_apple_checkpoint_view_->volumes.begin(),
            authoritative_apple_checkpoint_view_->volumes.end(),
            [this](const auto& volume)
            {
                return volume.superblock.object_id == context_.volume_object_id;
            });
        if (selected_volume != authoritative_apple_checkpoint_view_->volumes.end())
        {
            context_.incompatible_features =
                selected_volume->superblock.incompatible_features;
        }
    }
    if (active_superblock_bytes_.size() > static_cast<std::size_t>(block_size_))
    {
        active_superblock_bytes_.resize(static_cast<std::size_t>(block_size_));
    }
    if (active_superblock_bytes_.size() < static_cast<std::size_t>(block_size_))
    {
        active_superblock_bytes_.clear();
    }
    checkpoint_anchor_block_ = ResolveObjectBlockIndex(container_omap_object_id_)
        .value_or(container_omap_object_id_);
    next_ephemeral_extent_ = static_cast<std::uint64_t>(block_size_) * 0x100ull;
    const auto metadata_cursor_index = static_cast<std::uint64_t>(
        std::max(current_meta_index_, next_meta_index_));
    if (first_meta_block_ != 0 && block_size_ != 0)
    {
        if (first_meta_block_ <=
            (std::numeric_limits<std::uint64_t>::max() - metadata_cursor_index))
        {
            const auto metadata_cursor_block = first_meta_block_ + metadata_cursor_index;
            if (metadata_cursor_block <=
                (std::numeric_limits<std::uint64_t>::max() /
                    static_cast<std::uint64_t>(block_size_)))
            {
                const auto metadata_cursor_bytes = metadata_cursor_block * static_cast<std::uint64_t>(block_size_);
                if (metadata_cursor_bytes > next_ephemeral_extent_)
                {
                    next_ephemeral_extent_ = metadata_cursor_bytes;
                }
            }
        }
    }
    working_next_ephemeral_extent_ = next_ephemeral_extent_;
    return true;
}

void MetadataStore::ForgetVolumeState()
{
    object_map_loaded_ = false;
    spaceman_loaded_ = false;
    native_write_ready_ = false;
    commit_path_ready_ = false;
    canonical_state_loaded_ = false;
    canonical_commit_ready_ = false;
    // A compatibility parser supplies only container geometry. Record legacy
    // fallback only when object-map or spaceman loading actually uses one.
    write_device_allowed_ = false;
    recovery_required_ = false;
    recovery_reason_.clear();
    last_committed_xid_.reset();
    spaceman_free_bytes_.reset();
    superblock_object_block_map_.clear();
    committed_object_map_.clear();
    InvalidateCommittedObjectMapOrderCache();
    committed_inodes_.clear();
    committed_extended_attributes_.clear();
    committed_attribute_stream_extents_.clear();
    InvalidateCommittedInodeOrderCache();
    committed_path_index_.clear();
    last_committed_inode_changes_.clear();
    committed_directory_links_.clear();
    ClearCommittedDirectoryLinkIndexes();
    committed_read_extents_.clear();
    InvalidateCommittedReadExtentSnapshotCache();
    working_read_extents_.clear();
    working_inodes_.clear();
    working_path_index_.clear();
    working_directory_links_.clear();
    RebuildWorkingDirectoryIndexes();
    committed_spaceman_allocations_.clear();
    committed_spaceman_free_extents_.clear();
    working_spaceman_free_extents_.clear();
    ForgetPendingChanges();
    next_generated_object_id_ = 1;
    highest_committed_apple_file_system_object_id_ = 0;
    last_commit_stage_.clear();
    last_replay_stage_.clear();
}

void MetadataStore::ForgetPendingChanges()
{
    pending_mutations_.Clear();
    pending_write_object_ids_.clear();
    pending_write_mutation_index_by_object_id_.clear();
    pending_basic_info_mutation_index_by_object_id_.clear();
    ClearPendingPayloadPathKeys();
    ClearPendingPayloadObjectSummary();
    ClearPendingCloseDelaySummary();
    pending_read_extent_updates_.clear();
    prepared_payload_ranges_.clear();
    pending_written_ranges_.clear();
    pending_payload_dirty_bytes_ = 0;
    working_free_extents_sanitized_ = false;
    pending_object_map_updates_.clear();
    pending_object_map_update_index_.clear();
    pending_spaceman_allocations_.clear();
    pending_spaceman_allocation_index_.clear();
    pending_spaceman_deallocations_.clear();
    tracking_spaceman_free_extent_delta_ = false;
    pending_spaceman_untracked_free_extent_delta_ = false;
    pending_spaceman_released_existing_allocation_ = false;
}

bool MetadataStore::LoadObjectMap()
{
    return LoadObjectMap(nullptr, nullptr);
}

bool MetadataStore::LoadObjectMap(const catalog::RandomAccessSource* source,
    const catalog::AppleCheckpointView* fresh_checkpoint,
    std::optional<BlockDevice::StableImageIdentity> image_identity, std::string raw_identity)
{
    if (immutable_snapshot_view_) return false;
    if (!container_loaded_ && !LoadContainerSuperblocks())
    {
        return false;
    }

    superblock_object_block_map_ = checkpoint_ephemeral_object_block_map_;
    object_map_loaded_ = false;

    if (!object_map_loaded_)
    {
        NativeApfsVolumeProjection projection{};
        std::wstring projection_error;
        const auto load_projection = [&] {
            if (fresh_checkpoint)
            {
                if (!source) return false;
                NativeApfsReader::ValidatedCheckpointProjection handoff{*device_, *source,
                    *fresh_checkpoint, context_, loaded_superblock_checkpoint_xid_,
                    std::move(image_identity), std::move(raw_identity)};
                return NativeApfsReader::TryLoadVolumeProjectionFromValidatedCheckpoint(
                    handoff, projection, projection_error);
            }
            return NativeApfsReader::TryLoadVolumeProjection(*device_, context_.volume_object_id,
                projection, projection_error, std::nullopt, source ? source->ReadBudget() : nullptr);
        };
        if ((IsLikelyRawDevicePath(context_.device_path) ||
             authoritative_apple_checkpoint_view_.has_value()) &&
            load_projection())
        {
            if (!InstallVolumeProjection(projection))
            {
                MarkRecoveryRequired(L"CanonicalNativeInodeProjectionInvalid");
                return false;
            }
        }
        else
        {
            MarkRecoveryRequired(
                projection_error.empty()
                    ? L"CanonicalObjectMapCheckpointMissing"
                    : projection_error);
            return false;
        }
    }

    return object_map_loaded_;
}

// Takes over the files, folders and attributes that were read from the drive.
bool MetadataStore::InstallVolumeProjection(NativeApfsVolumeProjection& projection)
{
    context_.incompatible_features = projection.incompatible_features;
    std::unordered_map<std::uint64_t, InodeRecord> projected_inodes;
    std::unordered_map<std::wstring, std::uint64_t> projected_path_index;
    std::vector<DirectoryLink> projected_directory_links;
    if (!BuildNativeProjectionInodeGraph(
            projection,
            [this](const std::wstring& path)
            {
                return CanonicalPathKeyFromNormalizedPath(path);
            },
            projected_inodes,
            projected_path_index,
            projected_directory_links))
    {
        return false;
    }

    committed_object_map_.clear();
    InvalidateCommittedObjectMapOrderCache();
    committed_inodes_ = std::move(projected_inodes);
    committed_extended_attributes_ = std::move(projection.extended_attributes_by_inode);
    committed_attribute_stream_extents_ = std::move(projection.attribute_stream_extents);
    highest_committed_apple_file_system_object_id_ = projection.highest_file_system_object_id;
    InvalidateCommittedInodeOrderCache();
    committed_path_index_ = std::move(projected_path_index);
    committed_directory_links_ = std::move(projected_directory_links); // EnsureRootState builds the index
    committed_read_extents_.clear();
    InvalidateCommittedReadExtentSnapshotCache();
    for (const auto& [object_id, inode] : committed_inodes_)
    {
        if (!inode.is_directory && inode.data_physical_address != 0 &&
            (inode.logical_size != 0 || inode.allocation_size.value_or(0) != 0))
        {
            committed_object_map_[object_id] = ObjectMapUpdate
            {
                object_id,
                inode.data_physical_address,
                inode.logical_size,
                projection.checkpoint_xid
            };
        }
    }
    for (auto& [object_id, extents] : projection.read_extents_by_inode)
    {
        if (!SetCommittedReadExtents(object_id, std::move(extents)))
        {
            committed_read_extents_.erase(object_id);
            InvalidateCommittedReadExtentSnapshotCacheForObject(object_id);
        }
    }
    object_map_loaded_ = true;
    last_committed_xid_ = projection.checkpoint_xid;
    checkpoint_anchor_block_ = projection.root_tree_block != 0
        ? projection.root_tree_block
        : checkpoint_anchor_block_;
    root_directory_object_id_ = projection.root_directory_inode;
    return true;
}

bool MetadataStore::LoadSpacemanState(const std::unordered_set<std::uint64_t>* changed)
{
    if (immutable_snapshot_view_) return false;
    if (!container_loaded_ && !LoadContainerSuperblocks())
    {
        return false;
    }

    spaceman_loaded_ = false;
    if (!authoritative_apple_checkpoint_view_)
    {
        MarkRecoveryRequired(L"CanonicalSpacemanCheckpointMissing");
        return false;
    }
    TakeSpaceMap(authoritative_apple_checkpoint_view_->spaceman);
    if (!committed_spaceman_allocations_.empty())
    {
        const auto& last = committed_spaceman_allocations_.back();
        next_ephemeral_extent_ = std::max(next_ephemeral_extent_, last.physical_address + last.bytes);
    }
    if (!changed) working_read_extents_ = committed_read_extents_;
    pending_read_extent_updates_.clear();
    prepared_payload_ranges_.clear();
    pending_written_ranges_.clear();
    pending_payload_dirty_bytes_ = 0;
    working_next_ephemeral_extent_ = next_ephemeral_extent_;
    spaceman_loaded_ = true;

    if (context_.allow_raw_physical_write &&
        IsLikelyRawDevicePath(context_.device_path) &&
        !committed_read_extents_.empty())
    {
        // Every file's blocks must count as used, whatever the drive's own list says.
        std::vector<FileExtent> unlisted;
        const auto look = [&](const auto& extents) {
            for (const auto& extent : extents)
                if (extent.physical_address != 0 && extent.bytes != 0 &&
                    !AllocationsCover(committed_spaceman_allocations_, extent.physical_address, extent.bytes))
                    unlisted.push_back(extent);
        };
        if (!changed) for (const auto& [_, extents] : committed_read_extents_) look(extents);
        else for (const auto id : *changed)
            if (const auto extents = committed_read_extents_.find(id); extents != committed_read_extents_.end()) look(extents->second);
        if (!unlisted.empty())
        {
            const auto original_allocation_count = committed_spaceman_allocations_.size();
            auto merged_allocations = committed_spaceman_allocations_;
            if (!AddConservativeAllocationFromReadExtents(unlisted, merged_allocations, block_size_))
            {
                MarkRecoveryRequired(L"RecoveredReadExtentAllocationInvalid");
                return false;
            }
            committed_spaceman_allocations_ = std::move(merged_allocations);
            working_free_extents_sanitized_ = false;
            if (!SubtractExtents(
                    committed_spaceman_free_extents_,
                    committed_spaceman_allocations_))
            {
                MarkRecoveryRequired(L"RecoveredReadExtentFreeLedgerInvalid");
                return false;
            }

            for (const auto& allocation : committed_spaceman_allocations_)
            {
                if (allocation.physical_address <= (std::numeric_limits<std::uint64_t>::max() - allocation.bytes))
                {
                    next_ephemeral_extent_ = std::max(next_ephemeral_extent_, allocation.physical_address + allocation.bytes);
                }
            }

            working_spaceman_free_extents_ = committed_spaceman_free_extents_;
            if (!SubtractExtents(
                    working_spaceman_free_extents_,
                    committed_spaceman_allocations_))
            {
                MarkRecoveryRequired(L"RecoveredReadExtentWorkingLedgerInvalid");
                return false;
            }
            working_next_ephemeral_extent_ = next_ephemeral_extent_;

            if (IsReadTraceEnabled())
            {
                std::wcerr << L"[MetadataStore] Added recovered read-extents to spaceman allocation ledger"
                           << L" allocationsBefore=" << original_allocation_count
                           << L" allocationsAfter=" << committed_spaceman_allocations_.size()
                           << L" freeExtents=" << committed_spaceman_free_extents_.size()
                           << std::endl;
            }
        }
    }

    if (!SanitizeWorkingFreeExtents())
    {
        MarkRecoveryRequired(L"WorkingFreeExtentSanitizeFailed");
        return false;
    }
    committed_spaceman_free_extents_ = working_spaceman_free_extents_;

    return spaceman_loaded_;
}

std::optional<std::uint64_t> MetadataStore::ResolveObjectBlockIndex(std::uint64_t object_or_block) const
{
    if (block_size_ == 0 || object_or_block == 0)
    {
        return std::nullopt;
    }

    auto block_index = object_or_block;
    if (auto mapped = superblock_object_block_map_.find(object_or_block); mapped != superblock_object_block_map_.end())
    {
        block_index = mapped->second;
    }

    if (block_index == 0)
    {
        return std::nullopt;
    }

    if (total_blocks_ != 0 && block_index >= total_blocks_)
    {
        return std::nullopt;
    }
    if (block_index > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
    {
        return std::nullopt;
    }
    return block_index;
}

std::vector<std::vector<std::uint64_t>> SelectChunkedCheckpointBlockWindows(
    const std::vector<std::uint64_t>& block_indices,
    std::uint64_t target_xid,
    std::size_t required_blocks);

std::vector<std::vector<std::uint64_t>> SelectChunkedCheckpointBlockWindows(
    const std::vector<std::uint64_t>& block_indices,
    std::uint64_t target_xid,
    std::size_t required_blocks)
{
    if (block_indices.empty() ||
        required_blocks == 0 ||
        required_blocks > block_indices.size())
    {
        return {};
    }

    const auto generation_count = block_indices.size() / required_blocks;
    if (generation_count == 0)
    {
        return {};
    }

    const auto preferred_generation = static_cast<std::size_t>(
        target_xid % static_cast<std::uint64_t>(generation_count));

    std::vector<std::vector<std::uint64_t>> windows;
    windows.reserve(generation_count);
    for (std::size_t offset = 0; offset < generation_count; ++offset)
    {
        const auto generation_index = (preferred_generation + offset) % generation_count;
        const auto begin = generation_index * required_blocks;
        if (begin > (block_indices.size() - required_blocks))
        {
            continue;
        }

        windows.emplace_back(
            block_indices.begin() + static_cast<std::ptrdiff_t>(begin),
            block_indices.begin() + static_cast<std::ptrdiff_t>(begin + required_blocks));
    }

    return windows;
}

bool MetadataStore::IsReservedMetadataBlock(std::uint64_t block_index) const
{
    return RunTouchesReservedMetadata(block_index, 1);
}

// One question for a whole run: a large file has a million blocks, and this is asked for every write.
bool MetadataStore::RunTouchesReservedMetadata(std::uint64_t first, std::uint64_t count) const
{
    if (count == 0 || first == 0 || first > std::numeric_limits<std::uint64_t>::max() - count) return true;
    if (total_blocks_ != 0 && (first >= total_blocks_ || count > total_blocks_ - first)) return true;
    const auto inside = [&](std::uint64_t block) { return block >= first && block - first < count; };
    const auto next_to = [&](std::uint64_t base, std::uint64_t index) {
        return base != 0 && base <= std::numeric_limits<std::uint64_t>::max() - index && inside(base + index); };
    if (std::any_of(active_checkpoint_map_blocks_.begin(), active_checkpoint_map_blocks_.end(), inside)) return true;
    for (const auto& [start, blocks] : active_checkpoint_ephemeral_block_ranges_)
        if (blocks != 0 && (inside(start) || (first >= start && first - start < blocks))) return true;
    if (block_size_ != 0)
        for (const auto offset : {active_superblock_offset_, alternate_superblock_offset_})
            if (offset != 0 && offset % block_size_ == 0 && inside(offset / block_size_)) return true;
    if (next_to(first_superblock_block_, current_superblock_map_index_) ||
        next_to(first_meta_block_, current_meta_index_) || next_to(first_meta_block_, next_meta_index_)) return true;
    for (const auto& entry : superblock_object_block_map_) if (inside(entry.second)) return true;
    for (const auto object : {checkpoint_anchor_block_ != 0 ? checkpoint_anchor_block_ : container_omap_object_id_, spaceman_object_id_})
        if (const auto block = ResolveObjectBlockIndex(object); block && inside(*block)) return true;
    return false;
}

void MetadataStore::TakeSpaceMap(const catalog::AppleSpacemanView& map)
{
    const std::uint64_t block_size = block_size_;
    const auto add = [&](std::vector<SpacemanAllocation>& list, std::uint64_t address, std::uint64_t bytes) {
        if (!list.empty() && list.back().physical_address + list.back().bytes == address) list.back().bytes += bytes;
        else list.push_back({address, bytes});
    };
    committed_spaceman_allocations_.clear();
    committed_spaceman_free_extents_.clear();
    const auto chunks = std::count_if(map.chunks.begin(), map.chunks.end(), [](const auto& chunk) { return chunk.device_index == 0; });
    chunk_runs_.resize(static_cast<std::size_t>(chunks));
    std::size_t index = 0;
    for (const auto& chunk : map.chunks)
    {
        if (chunk.device_index != 0) continue;
        auto& runs = chunk_runs_[index++];
        if (!runs.bits.SameObject(chunk.allocation_bitmap) || runs.start != chunk.start_block || runs.count != chunk.block_count)
        {
            runs = {chunk.allocation_bitmap, chunk.start_block, chunk.block_count, {}, {}};
            const auto& bits = chunk.allocation_bitmap.Get();
            for (std::uint64_t at = 0; at < chunk.block_count;)
            {
                // A run ends where the next bit differs; whole words go at once.
                const bool used = !bits.empty() && (std::to_integer<unsigned>(bits[at / 8]) >> (at % 8) & 1);
                auto end = bits.empty() ? chunk.block_count : at + 1;
                while (end < chunk.block_count)
                {
                    std::uint64_t word;
                    if (end % 64 == 0 && chunk.block_count - end >= 64)
                    {
                        std::memcpy(&word, bits.data() + end / 8, sizeof(word));
                        const auto same = std::countr_zero(used ? ~word : word);
                        end += same;
                        if (same != 64) break;
                    }
                    else if ((std::to_integer<unsigned>(bits[end / 8]) >> (end % 8) & 1) == unsigned{used}) ++end;
                    else break;
                }
                // Block zero belongs to the container; no list names it.
                const auto first = (std::max<std::uint64_t>)(chunk.start_block + at, 1);
                const auto last = chunk.start_block + end;
                if (last > first) (used ? runs.used : runs.free).push_back({first * block_size, (last - first) * block_size});
                at = end;
            }
        }
        for (const auto& run : runs.used) add(committed_spaceman_allocations_, run.physical_address, run.bytes);
        for (const auto& run : runs.free) add(committed_spaceman_free_extents_, run.physical_address, run.bytes);
    }
    working_spaceman_free_extents_ = committed_spaceman_free_extents_;
    working_next_ephemeral_extent_ = next_ephemeral_extent_;
    // The two lists complement each other: nothing to take out as long as nothing is pending.
    working_free_extents_sanitized_ = pending_spaceman_allocations_.empty() && pending_spaceman_deallocations_.empty();
}

bool MetadataStore::IsContainerLoaded() const noexcept
{
    return container_loaded_;
}

std::optional<std::uint32_t> MetadataStore::BlockSizeBytes() const noexcept
{
    return container_loaded_ ? std::optional<std::uint32_t>(block_size_) : std::nullopt;
}

std::optional<std::uint64_t> MetadataStore::TotalBlocks() const noexcept
{
    return container_loaded_ ? std::optional<std::uint64_t>(total_blocks_) : std::nullopt;
}

std::optional<std::uint64_t> MetadataStore::TotalSizeBytes() const noexcept
{
    if (!container_loaded_ || block_size_ == 0)
    {
        return std::nullopt;
    }
    if (total_blocks_ == 0)
    {
        return std::nullopt;
    }
    if (total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
    {
        return std::nullopt;
    }

    return total_blocks_ * static_cast<std::uint64_t>(block_size_);
}

std::optional<std::uint64_t> MetadataStore::FreeSizeBytes() const noexcept
{
    if (!container_loaded_ || block_size_ == 0)
    {
        return std::nullopt;
    }

    if (authoritative_apple_checkpoint_view_)
    {
        try
        {
            catalog::ApfsSharedSpaceProjection space;
            std::string error;
            if (!catalog::TryProjectAppleSharedSpace(
                    *authoritative_apple_checkpoint_view_, space, error)) return std::nullopt;
            for (const auto& volume : space.volumes)
                if (volume.object_id == context_.volume_object_id) return volume.available.bytes;
        }
        catch (...)
        {
            // Keep this noexcept metadata query conservative under memory pressure.
        }
        return std::nullopt;
    }

    if (!spaceman_loaded_ &&
        committed_spaceman_allocations_.empty() &&
        committed_spaceman_free_extents_.empty() &&
        !spaceman_free_bytes_.has_value())
    {
        return std::nullopt;
    }

    const auto accumulated_bytes = [](const std::vector<SpacemanAllocation>& extents) -> std::optional<std::uint64_t>
    {
        std::uint64_t total = 0;
        for (const auto& extent : extents)
        {
            if (extent.bytes == 0)
            {
                continue;
            }
            if (total > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
            {
                return std::nullopt;
            }
            total += extent.bytes;
        }
        return total;
    };

    const auto total_bytes = TotalSizeBytes();
    const auto allocated_bytes = accumulated_bytes(committed_spaceman_allocations_);
    if (total_bytes.has_value() && allocated_bytes.has_value())
    {
        if (allocated_bytes.value() >= total_bytes.value())
        {
            return 0ull;
        }

        return total_bytes.value() - allocated_bytes.value();
    }

    if (spaceman_free_bytes_.has_value())
    {
        if (total_bytes.has_value() && spaceman_free_bytes_.value() > total_bytes.value())
        {
            return total_bytes;
        }
        return spaceman_free_bytes_;
    }

    const auto free_extents = accumulated_bytes(working_spaceman_free_extents_.empty()
        ? committed_spaceman_free_extents_
        : working_spaceman_free_extents_);
    if (free_extents.has_value() && total_bytes.has_value() && free_extents.value() > total_bytes.value())
    {
        return total_bytes;
    }

    return free_extents;
}

std::optional<std::uint64_t> MetadataStore::CheckpointXid() const noexcept
{
    return container_loaded_ ? std::optional<std::uint64_t>(checkpoint_xid_) : std::nullopt;
}

std::uint64_t MetadataStore::StateEpoch() const noexcept
{
    return state_epoch_;
}

std::uint64_t MetadataStore::DebugAppleTransactionPlanningCount() const noexcept
{
    return apple_transaction_planning_perf_.count.load(std::memory_order_relaxed);
}

const catalog::AppleCheckpointView* MetadataStore::AuthoritativeAppleCheckpointView() const noexcept
{
    return authoritative_apple_checkpoint_view_.has_value()
        ? &authoritative_apple_checkpoint_view_.value()
        : nullptr;
}

bool MetadataStore::SupportsFileAllocationSize() const
{
    return IsNativeWriteReady() && CanUseAppleTransactionWriter();
}

bool MetadataStore::ValidateRequiredRecoveryCheckpoints(
    const std::vector<std::uint64_t>& checkpoint_xids, std::string& error) const
{
    const auto* checkpoint = AuthoritativeAppleCheckpointView();
    if (!checkpoint || !device_)
    {
        error = "AppleRecoveryCheckpointUnavailable";
        return false;
    }
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    std::vector<AppleRecoveryCheckpointView> retained;
    return LoadAppleRecoveryCheckpoints(source, *checkpoint, checkpoint_xids, retained, error);
}

bool MetadataStore::CheckpointWasPublished(std::uint64_t checkpoint_xid,
    const std::array<std::uint8_t, 32>& superblock_sha256) const
{
    const auto* current = AuthoritativeAppleCheckpointView();
    if (!current || !device_ || checkpoint_xid == 0 || checkpoint_xid > current->container.superblock.xid) return false;
    const auto matches = [&](const std::vector<std::byte>& superblock) {
        std::array<std::uint8_t, 32> digest{};
        return Sha256(std::span<const std::byte>(superblock), std::span(digest)) && digest == superblock_sha256;
    };
    if (checkpoint_xid == current->container.superblock.xid) return matches(current->container.superblock_bytes);
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    std::string error;
    const auto earlier = catalog::LoadContainerCheckpointView(source, 0, source.SizeBytes(), error, checkpoint_xid);
    return earlier && matches(earlier->superblock_bytes);
}

bool MetadataStore::FindAcceptedReplayBoundary(std::uint64_t accepted_preimage_xid,
    AppleVolumeReplayBoundary& boundary, std::string& error) const
{
    boundary = {};
    const auto* checkpoint = AuthoritativeAppleCheckpointView();
    if (!checkpoint || !device_ || context_.volume_object_id == 0)
    {
        error = "AppleRecoveryCheckpointUnavailable";
        return false;
    }
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    return FindAppleVolumeReplayBoundary(source, *checkpoint, context_.volume_object_id,
        accepted_preimage_xid, boundary, error);
}

bool MetadataStore::IsImmutableSnapshotView() const noexcept
{
    return immutable_snapshot_view_;
}

bool MetadataStore::OpenSnapshot(std::uint64_t xid, const std::string& name_utf8, std::string& error)
{
    error.clear();
    if (immutable_snapshot_view_ || container_loaded_ || native_write_ready_ || !committed_inodes_.empty() ||
        !pending_mutations_.empty())
    {
        error = "SnapshotRequiresFreshStore";
        return false;
    }
    NativeSnapshotSelection wanted{context_.container_uuid_hex, context_.volume_object_id, xid, name_utf8, {}};
    NativeApfsVolumeProjection projection;
    std::wstring reason;
    // The volume may be in use. Saves can move the lists on the way to the snapshot, but not the snapshot:
    // starting again from the newest checkpoint finds it.
    bool loaded = false;
    for (int attempt = 0; attempt < 5 && !loaded; ++attempt)
    {
        if (attempt) Sleep(50u << attempt);
        loaded = NativeApfsReader::TryLoadSnapshotProjection(*device_, wanted, projection, reason);
        if (!loaded && (reason == L"SnapshotNotFound" || reason == L"SnapshotContainerMismatch")) break;
    }
    const bool installed = loaded && InstallVolumeProjection(projection);
    immutable_snapshot_view_ = true; // whatever came of it, nothing is ever changed through this store
    if (!installed)
    {
        error = loaded ? "SnapshotInodeGraphInvalid" : std::string(reason.begin(), reason.end());
        return false;
    }
    // File contents are addressed from the start of the container, which on a real drive is a partition.
    if (wanted.store_offset_bytes != 0)
        device_ = std::make_shared<BlockDevice>(context_.device_path, device_->BaseOffsetBytes() + wanted.store_offset_bytes);
    RebuildCommittedDirectoryLinkIndex();
    block_size_ = projection.block_size;
    total_blocks_ = projection.total_blocks;
    checkpoint_xid_ = wanted.xid;
    snapshot_name_ = wanted.name_utf8;
    snapshot_volume_name_ = wanted.volume_name_utf8;
    container_loaded_ = true;
    return true;
}

bool MetadataStore::AdmitRawDeviceWriter(std::string& out_error)
{
    out_error.clear();
    const auto fail = [&](const std::string& reason) {
        out_error = reason;
        return false;
    };
    if (device_->IsRegularFile())
    {
        return true;
    }
    if (!context_.allow_raw_device_canonical_commit)
    {
        return fail("NativeAppleTransactionSourceNotRegularFile");
    }
    if (!authoritative_apple_checkpoint_view_.has_value())
    {
        return fail("RawDeviceAdmissionNeedsAuthoritativeCheckpoint");
    }
    const auto& superblock =
        authoritative_apple_checkpoint_view_->container.superblock;
    if (superblock.block_size == 0 || superblock.block_count == 0 ||
        superblock.block_count >
            (std::numeric_limits<std::uint64_t>::max() /
                static_cast<std::uint64_t>(superblock.block_size)))
    {
        return fail("RawDeviceAdmissionGeometryInvalid");
    }
    const auto limit_bytes = superblock.block_count *
        static_cast<std::uint64_t>(superblock.block_size);
    if (device_->IsRawWriterAccepted())
    {
        // Shared admitted device (container session): the grant stands when
        // it covers exactly this container. The exclusive handle never left,
        // so there is no TOCTOU window to revalidate.
        if (device_->RawWriteLimitBytes() != limit_bytes)
        {
            return fail("RawDeviceLimitMismatch");
        }
        return true;
    }
    std::string admit_error;
    if (!device_->AdmitExclusiveRawWriter(limit_bytes, admit_error))
    {
        out_error = admit_error;
        return false;
    }
    // TOCTOU revalidation: the bytes behind the exclusive handle must still
    // describe the exact container parsed before admission. The current
    // superblock lives at its checkpoint-selected block, not block zero
    // (block zero keeps the previous generation as the rollback anchor).
    const auto& checkpoint = authoritative_apple_checkpoint_view_.value();
    std::vector<std::byte> nxsb_bytes;
    const auto nxsb_offset =
        checkpoint.container.superblock_physical_block *
        static_cast<std::uint64_t>(superblock.block_size);
    if (!device_->Read(nxsb_offset, superblock.block_size, nxsb_bytes))
    {
        return fail("RawDeviceAdmissionReverifyUnreadable");
    }
    const auto reread = catalog::ParseNxSuperblock(nxsb_bytes);
    if (!reread.has_value() || reread->uuid_hex != superblock.uuid_hex ||
        reread->xid != superblock.xid ||
        reread->block_count != superblock.block_count ||
        reread->block_size != superblock.block_size)
    {
        return fail("RawDeviceIdentityChanged");
    }
    return true;
}

// True when everything was loaded and checked before and the drive still has the
// same checkpoint, so that preparing again would only repeat that work.
bool MetadataStore::IsPreparedForDriveAsItIs() const
{
    if (!canonical_state_loaded_ || !commit_path_ready_ || recovery_required_ || !pending_mutations_.empty() ||
        !authoritative_apple_checkpoint_view_ || !CanUseAppleTransactionWriter())
    {
        return false;
    }
    std::string error;
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    const auto current = catalog::LoadAppleCheckpointView(source, 0, source.SizeBytes(), error);
    return current && current->container.superblock.xid == authoritative_apple_checkpoint_view_->container.superblock.xid;
}

bool MetadataStore::PrepareNativeWritePath()
{
    ++state_epoch_;
    // Preparing again means something went wrong: trust nothing kept in memory.
    if (canonical_state_loaded_) known_chunks_.reset();
    if (immutable_snapshot_view_) return false;
    const auto fail_prepare = [this](std::wstring reason) -> bool
    {
        native_write_ready_ = false;
        commit_path_ready_ = false;
        canonical_state_loaded_ = false;
        canonical_commit_ready_ = false;
        write_device_allowed_ = false;
        if (!reason.empty())
        {
            if (recovery_reason_.empty())
            {
                MarkRecoveryRequired(std::move(reason));
            }
            else
            {
                MarkRecoveryRequired(recovery_reason_);
            }
        }
        return false;
    };

    if (!device_->IsRegularFile() && !context_.allow_raw_device_canonical_commit)
    {
        return fail_prepare(L"NativeAppleTransactionSourceNotRegularFile");
    }
    if (!container_loaded_ && !LoadContainerState())
    {
        return fail_prepare(L"ContainerStateLoadFailed");
    }
    if (!device_->IsRegularFile())
    {
        // Explicit raw-device admission only; the default path stays refused above.
        std::string admit_error;
        if (!AdmitRawDeviceWriter(admit_error))
        {
            last_commit_failure_detail_.assign(admit_error.begin(), admit_error.end());
            return fail_prepare(L"RawDeviceAdmissionFailed");
        }
    }
    std::wstring apple_writer_reason;
    if (!CanUseAppleTransactionWriter(&apple_writer_reason))
    {
        return fail_prepare(
            apple_writer_reason.empty()
                ? L"NativeAppleTransactionWriterUnavailable"
                : std::move(apple_writer_reason));
    }
    if (!LoadCanonicalState())
    {
        if (!recovery_reason_.empty())
        {
            return fail_prepare(recovery_reason_);
        }
        return fail_prepare(L"CanonicalStateNotLoaded");
    }
    native_write_ready_ = true;
    write_device_allowed_ = device_->IsWritable() &&
        (device_->IsRegularFile() || device_->IsRawWriterAccepted());
    commit_path_ready_ = native_write_ready_ && write_device_allowed_ && !recovery_required_;
    canonical_state_loaded_ = canonical_state_loaded_ && native_write_ready_;
    canonical_commit_ready_ = CanReportCanonicalCommitReady(
        canonical_state_loaded_,
        commit_path_ready_,
        recovery_required_);

    working_inodes_.StartFrom(committed_inodes_);
    working_path_index_ = committed_path_index_;
    working_directory_links_ = committed_directory_links_;
    RebuildWorkingDirectoryIndexes();
    pending_mutations_.Clear();
    pending_write_object_ids_.clear();
    pending_write_mutation_index_by_object_id_.clear();
    pending_basic_info_mutation_index_by_object_id_.clear();
    ClearPendingPayloadPathKeys();
    ClearPendingPayloadObjectSummary();
    ClearPendingCloseDelaySummary();
    pending_object_map_updates_.clear();
    pending_object_map_update_index_.clear();
    pending_spaceman_allocations_.clear();
    pending_spaceman_allocation_index_.clear();
    pending_spaceman_deallocations_.clear();
    tracking_spaceman_free_extent_delta_ = false;
    pending_spaceman_untracked_free_extent_delta_ = false;
    pending_spaceman_released_existing_allocation_ = false;
    pending_read_extent_updates_.clear();
    prepared_payload_ranges_.clear();
    pending_written_ranges_.clear();
    pending_payload_dirty_bytes_ = 0;
    last_committed_inode_changes_.clear();
    working_read_extents_ = committed_read_extents_;
    canonical_commit_ready_ = CanReportCanonicalCommitReady(
        canonical_state_loaded_,
        commit_path_ready_,
        recovery_required_);
    return true;
}

bool MetadataStore::FollowOtherVolumes()
{
    const auto superblock = [this] {
        std::pair<std::uint64_t, std::uint64_t> found;
        if (authoritative_apple_checkpoint_view_)
            for (const auto& volume : authoritative_apple_checkpoint_view_->volumes)
                if (volume.superblock.object_id == context_.volume_object_id)
                    found = {volume.superblock.xid, volume.superblock_object.physical_block};
        return found;
    };
    if (!canonical_commit_ready_ || !IsNativeWriteReady() || PendingMutationCount() || HasUncommittedAllocatorState()) return false;
    const auto before = superblock();
    ++state_epoch_;
    const MetadataStoreDeviceSource source(*device_, known_chunks_);
    if (!before.second || !AdoptCommittedChange(source, {}, {}) || superblock() != before) return false;
    return !verify_adopted_changes_for_test_ || DifferenceFromReload().empty();
}

bool MetadataStore::IsNativeWriteReady() const noexcept
{
    return native_write_ready_ && container_loaded_ && object_map_loaded_ && spaceman_loaded_;
}

bool MetadataStore::IsCommitPathReady() const noexcept
{
    return IsNativeWriteReady() && commit_path_ready_;
}

void MetadataStore::InvalidateCommittedObjectMapOrderCache() const noexcept
{
    committed_object_map_order_cache_valid_ = false;
    ++committed_object_map_order_generation_;
}

void MetadataStore::InvalidateCommittedReadExtentSnapshotCache() const noexcept
{
    committed_read_extent_snapshot_cache_.clear();
    committed_read_extent_snapshot_cache_use_ = 0;
    committed_read_extent_snapshot_cache_bytes_ = 0;
}

void MetadataStore::InvalidateCommittedReadExtentSnapshotCacheForObject(std::uint64_t object_id) const noexcept
{
    if (object_id == 0)
    {
        return;
    }

    const auto cache_it = committed_read_extent_snapshot_cache_.find(object_id);
    if (cache_it == committed_read_extent_snapshot_cache_.end())
    {
        return;
    }

    const auto snapshot_bytes = cache_it->second.extents != nullptr
        ? static_cast<std::uint64_t>(cache_it->second.extents->size() * sizeof(FileExtent))
        : 0;
    committed_read_extent_snapshot_cache_bytes_ = snapshot_bytes <= committed_read_extent_snapshot_cache_bytes_
        ? committed_read_extent_snapshot_cache_bytes_ - snapshot_bytes
        : 0;
    committed_read_extent_snapshot_cache_.erase(cache_it);
}

void MetadataStore::InvalidateCommittedInodeOrderCache() const noexcept
{
    committed_inode_order_cache_valid_ = false;
    committed_inode_checkpoint_required_bytes_cache_.reset();
    ++committed_inode_order_generation_;
}

const std::vector<MetadataStore::CommittedInodeOrderEntry>* MetadataStore::OrderedCommittedInodeEntries() const
{
    if (committed_inode_order_cache_valid_)
    {
        if (committed_inode_order_cache_generation_ == committed_inode_order_generation_ &&
            committed_inode_order_cache_.size() == committed_inodes_.size())
        {
            inode_checkpoint_order_cache_hit_count_.fetch_add(1, std::memory_order_relaxed);
            return &committed_inode_order_cache_;
        }

        committed_inode_order_cache_valid_ = false;
    }

    struct SnapshotEntry
    {
        std::wstring path_key;
        const InodeRecord* inode = nullptr;
        bool persist_full_path = false;
    };

    std::vector<SnapshotEntry> snapshot;
    snapshot.reserve(committed_inodes_.size());
    for (const auto& [object_id, inode] : committed_inodes_)
    {
        snapshot.push_back(SnapshotEntry{
            CanonicalPathKeyFromNormalizedPath(inode.full_path),
            &inode,
            ShouldPersistCommittedInodeFullPath(inode),
        });
    }

    std::sort(snapshot.begin(), snapshot.end(), [](const SnapshotEntry& lhs, const SnapshotEntry& rhs)
    {
        if (lhs.path_key == rhs.path_key)
        {
            return lhs.inode->object_id < rhs.inode->object_id;
        }
        return lhs.path_key < rhs.path_key;
    });

    committed_inode_order_cache_.clear();
    committed_inode_order_cache_.reserve(snapshot.size());
    constexpr std::size_t kInodeCheckpointHeaderBytes = kCheckpointHeaderBytes;
    constexpr std::size_t kInodeCheckpointRecordFixedBytes = 60;
    std::size_t required_bytes = kInodeCheckpointHeaderBytes;
    bool required_bytes_valid = true;
    for (const auto& item : snapshot)
    {
        const auto name_bytes = item.inode == nullptr
            ? 0
            : item.inode->name.size() * sizeof(wchar_t);
        const auto path_bytes = item.inode != nullptr && item.persist_full_path
            ? item.inode->full_path.size() * sizeof(wchar_t)
            : 0;
        std::size_t serialized_record_bytes = 0;
        if (item.inode == nullptr ||
            path_bytes > (std::numeric_limits<std::size_t>::max() - kInodeCheckpointRecordFixedBytes) ||
            name_bytes > (std::numeric_limits<std::size_t>::max() - kInodeCheckpointRecordFixedBytes - path_bytes))
        {
            required_bytes_valid = false;
        }
        else
        {
            serialized_record_bytes = kInodeCheckpointRecordFixedBytes + name_bytes + path_bytes;
        }
        committed_inode_order_cache_.push_back(CommittedInodeOrderEntry{
            item.inode == nullptr ? 0 : item.inode->object_id,
            item.path_key,
            item.inode,
            item.persist_full_path,
            serialized_record_bytes,
        });
        if (item.inode == nullptr)
        {
            required_bytes_valid = false;
            continue;
        }

        if (serialized_record_bytes == 0 ||
            required_bytes > (std::numeric_limits<std::size_t>::max() - serialized_record_bytes))
        {
            required_bytes_valid = false;
        }
        else
        {
            required_bytes += serialized_record_bytes;
        }
    }
    committed_inode_order_cache_valid_ = true;
    committed_inode_order_cache_generation_ = committed_inode_order_generation_;
    committed_inode_checkpoint_required_bytes_cache_ = required_bytes_valid
        ? std::optional<std::size_t>{required_bytes}
        : std::nullopt;
    inode_checkpoint_order_rebuild_count_.fetch_add(1, std::memory_order_relaxed);
    return &committed_inode_order_cache_;
}

bool MetadataStore::ShouldPersistCommittedInodeFullPath(const InodeRecord& inode) const
{
    if (IsRootPath(inode.full_path))
    {
        return false;
    }

    auto parent_it = committed_inodes_.find(inode.parent_object_id);
    if (parent_it == committed_inodes_.end())
    {
        return true;
    }

    auto reconstructed_path = parent_it->second.full_path;
    if (!IsRootPath(reconstructed_path))
    {
        reconstructed_path.push_back(L'\\');
    }
    reconstructed_path.append(inode.name);
    reconstructed_path = NormalizePath(reconstructed_path);
    return reconstructed_path != inode.full_path;
}

void MetadataStore::RefreshCanonicalGateState() const
{
    production_canonical_path_active_ = false;

    if (!canonical_state_loaded_)
    {
        last_canonical_gate_failure_ = L"CanonicalStateNotLoaded";
        return;
    }

    if (recovery_required_)
    {
        last_canonical_gate_failure_ = recovery_reason_.empty()
            ? std::wstring(L"RecoveryRequired")
            : recovery_reason_;
        return;
    }

    if (!native_write_ready_ || !IsNativeWriteReady())
    {
        last_canonical_gate_failure_ = L"NativeWriteNotReady";
        return;
    }

    if (!write_device_allowed_)
    {
        last_canonical_gate_failure_ = L"WriteDeviceNotAllowed";
        return;
    }

    if (!commit_path_ready_ || !IsCommitPathReady())
    {
        last_canonical_gate_failure_ = L"CommitPathNotReady";
        return;
    }

    if (!canonical_commit_ready_)
    {
        last_canonical_gate_failure_ = L"CanonicalCommitNotReady";
        return;
    }

    production_canonical_path_active_ = true;
    last_canonical_gate_failure_.clear();
}

bool MetadataStore::IsCanonicalCommitReady() const noexcept
{
    RefreshCanonicalGateState();
    return production_canonical_path_active_;
}

bool MetadataStore::IsProductionCanonicalPathActive() const noexcept
{
    RefreshCanonicalGateState();
    return production_canonical_path_active_;
}

std::wstring MetadataStore::LastCanonicalGateFailure() const
{
    RefreshCanonicalGateState();
    return last_canonical_gate_failure_;
}

std::string MetadataStore::LastCommitStage() const
{
    return last_commit_stage_;
}

std::wstring MetadataStore::LastCommitFailureReason() const
{
    return last_commit_failure_reason_;
}

std::wstring MetadataStore::LastCommitFailureDetail() const
{
    return last_commit_failure_detail_;
}

std::optional<std::uint64_t> MetadataStore::LastCommitFailureObjectId() const noexcept
{
    return last_commit_failure_object_id_;
}

std::string MetadataStore::LastReplayStage() const
{
    return last_replay_stage_;
}

std::string MetadataStore::LastCommitBlobMagic() const
{
    return context_.shared_container_session ? "APFSRWCANON4" : "APFSRWCANON3";
}

void MetadataStore::RecordIntegrityFailure(std::wstring reason, std::uint64_t object_id) const
{
    if (last_integrity_failure_reason_.empty())
    {
        last_integrity_failure_reason_ = reason.empty() ? L"Unknown" : std::move(reason);
        last_integrity_failure_object_id_ = object_id == 0
            ? std::nullopt
            : std::optional<std::uint64_t>(object_id);
    }

    TraceIntegrityFailure(last_integrity_failure_reason_, object_id);
}

std::wstring MetadataStore::ResolveIntegrityCheckFailureRecoveryReason() const
{
    if (!_wcsicmp(last_integrity_failure_reason_.c_str(), L"MissingAllocation"))
    {
        return L"IntegrityMissingAllocationMap";
    }

    return L"IntegrityCheckFailedOnMount";
}

MetadataStore::NativeWriteCommitModel MetadataStore::ActiveCommitModel() const noexcept
{
    return NativeWriteCommitModel::CanonicalApfsCheckpoint;
}

MetadataStore::NativeWriteValidationState MetadataStore::ValidationState() const noexcept
{
    if (!native_write_ready_ || recovery_required_)
    {
        return NativeWriteValidationState::Scaffold;
    }

    if (!canonical_state_loaded_)
    {
        return NativeWriteValidationState::Scaffold;
    }

    if (!IsLikelyRawDevicePath(context_.device_path))
    {
        return NativeWriteValidationState::CanonicalImageValidated;
    }

    if (context_.allow_raw_physical_write)
    {
        return NativeWriteValidationState::HardwarePilotValidated;
    }

    return NativeWriteValidationState::CanonicalImageValidated;
}

bool MetadataStore::RefreshCheckpointAnchor(std::string& error)
{
    error.clear();
    if (recovery_required_ || !pending_mutations_.empty() || !commit_path_ready_ || !device_ ||
        !authoritative_apple_checkpoint_view_ || authoritative_apple_checkpoint_view_->container.checkpoint_map_blocks.empty())
        return true;
    // Another volume of this container may have saved since this one did, so the drive decides.
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    const auto newest = catalog::LoadContainerCheckpointView(source, 0, source.SizeBytes(), error);
    if (!newest) return false;
    const auto& nx = newest->superblock;
    if (nx.fusion_uuid != decltype(nx.fusion_uuid){}) return true;
    std::vector<std::byte> anchor;
    if (!device_->Read(0, nx.block_size, anchor)) { error = "AnchorUnreadable"; return false; }
    if (anchor == newest->superblock_bytes) return true;
    if (!device_->Write(0, newest->superblock_bytes) || !device_->Flush()) { error = "AnchorWriteFailed"; return false; }
    if (!device_->Read(0, nx.block_size, anchor) || anchor != newest->superblock_bytes)
    {
        error = "AnchorVerifyFailed";
        return false;
    }
    return true;
}

bool MetadataStore::IsRecoveryRequired() const noexcept
{
    return recovery_required_;
}

std::wstring MetadataStore::RecoveryReason() const
{
    return recovery_reason_;
}

std::wstring MetadataStore::LastIntegrityFailureReason() const
{
    return last_integrity_failure_reason_;
}

std::wstring MetadataStore::LastMutationFailureReason() const
{
    return last_mutation_failure_reason_;
}

std::optional<std::uint64_t> MetadataStore::LastIntegrityFailureObjectId() const noexcept
{
    return last_integrity_failure_object_id_;
}

MetadataStore::MutationStatus MetadataStore::StageMutation(
    const MutationRequest& request,
    PayloadIdentity* out_staged_payload_identity,
    std::optional<UnlinkOutcome>* out_unlink_outcome)
{
    return ApplyMutation(request, out_staged_payload_identity, out_unlink_outcome);
}

void MetadataStore::SyncWorkingStateFromCommitted()
{
    working_inodes_.StartFrom(committed_inodes_);
    working_path_index_ = committed_path_index_;
    working_directory_links_ = committed_directory_links_;
    working_read_extents_ = committed_read_extents_;
    working_spaceman_free_extents_ = committed_spaceman_free_extents_;
    working_free_extents_sanitized_ = false;
    working_next_ephemeral_extent_ = next_ephemeral_extent_;
    RebuildWorkingDirectoryIndexes();
}

MetadataStore::MutationStatus MetadataStore::RejectMutation(std::wstring reason)
{
    last_mutation_failure_reason_ = reason.empty() ? L"Unknown" : std::move(reason);
    return MutationStatus::InvalidRequest;
}

void MetadataStore::MarkRecoveryRequired(std::wstring reason)
{
    recovery_required_ = true;
    recovery_reason_ = reason.empty() ? L"RecoveryRequired" : std::move(reason);
    commit_path_ready_ = false;
}

void MetadataStore::ClearRecoveryRequired()
{
    recovery_required_ = false;
    recovery_reason_.clear();
    commit_path_ready_ = native_write_ready_ && write_device_allowed_;
}

struct MetadataStore::ScopedPerfTimer
{
    PerfCounter& counter;
    std::chrono::steady_clock::time_point started{};
    bool enabled = false;

    explicit ScopedPerfTimer(PerfCounter& perf_counter) noexcept
        : counter(perf_counter)
        , enabled(IsPerfCountersEnabled())
    {
        if (enabled)
        {
            started = std::chrono::steady_clock::now();
        }
    }

    ~ScopedPerfTimer()
    {
        if (enabled)
        {
            counter.Observe(ElapsedMicroseconds(started));
        }
    }
};

void MetadataStore::PerfCounter::Observe(std::uint64_t elapsed_us) noexcept
{
    count.fetch_add(1, std::memory_order_relaxed);
    total_us.fetch_add(elapsed_us, std::memory_order_relaxed);
    last_us.store(elapsed_us, std::memory_order_relaxed);

    auto current_max = max_us.load(std::memory_order_relaxed);
    while (elapsed_us > current_max &&
           !max_us.compare_exchange_weak(current_max, elapsed_us, std::memory_order_relaxed))
    {
    }
}

std::string MetadataStore::PerformanceJson() const
{
    const auto append_counter = [](std::ostringstream& buffer, const char* name, const PerfCounter& counter)
    {
        const auto count = counter.count.load(std::memory_order_relaxed);
        const auto total_us = counter.total_us.load(std::memory_order_relaxed);
        const auto max_us = counter.max_us.load(std::memory_order_relaxed);
        const auto last_us = counter.last_us.load(std::memory_order_relaxed);
        buffer << "\"" << name << "\":{\"count\":" << count
               << ",\"totalUs\":" << total_us
               << ",\"maxUs\":" << max_us
               << ",\"lastUs\":" << last_us
               << "}";
    };

    std::ostringstream buffer;
    buffer << "{";
    append_counter(buffer, "applyMutation", apply_mutation_perf_);
    buffer << ",";
    append_counter(buffer, "commitPending", commit_pending_perf_);
    buffer << ",";
    append_counter(buffer, "commitTransaction", commit_transaction_perf_);
    buffer << ",";
    append_counter(buffer, "commitCanonical", commit_canonical_perf_);
    buffer << ",";
    append_counter(buffer, "appleFilesystemTreeRead", apple_filesystem_tree_read_perf_);
    buffer << ",";
    append_counter(buffer, "appleRecordPreparation", apple_record_preparation_perf_);
    buffer << ",";
    append_counter(buffer, "appleTransactionPlanning", apple_transaction_planning_perf_);
    buffer << ",";
    append_counter(buffer, "appleCheckpointPublication", apple_checkpoint_publication_perf_);
    buffer << ",";
    append_counter(buffer, "appleCanonicalStateReload", apple_canonical_state_reload_perf_);
    buffer << ",";
    append_counter(buffer, "validateInodeGraph", validate_inode_graph_perf_);
    buffer << ",";
    append_counter(buffer, "snapshotCommittedInodes", snapshot_committed_inodes_perf_);
    buffer << ",";
    append_counter(buffer, "readCommittedRange", read_committed_range_perf_);
    buffer << ",";
    append_counter(buffer, "allocationLookup", allocation_lookup_perf_);
    buffer << ",";
    append_counter(buffer, "freeListLookup", free_list_lookup_perf_);
    buffer << ",";
    append_counter(buffer, "takeLastCommittedInodeChanges", take_last_committed_inode_changes_perf_);
    buffer << ",\"pendingWriteCoalesce\":{\"scans\":"
           << pending_write_coalesce_scan_count_.load(std::memory_order_relaxed)
           << ",\"trackedObjects\":" << pending_write_object_ids_.size()
           << "}";
    buffer << ",\"pendingBasicInfoCoalesce\":{\"pathFallbacks\":"
           << pending_basic_info_coalesce_path_fallback_count_.load(std::memory_order_relaxed)
           << ",\"trackedObjects\":" << pending_basic_info_mutation_index_by_object_id_.size()
           << "}";
    buffer << ",\"pendingSetFileSizeCoalesce\":{\"pathFallbacks\":"
           << pending_set_file_size_coalesce_path_fallback_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"pendingPayloadRename\":{\"pathScans\":"
           << pending_payload_rename_path_scan_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"pendingPayloadDelete\":{\"pathScans\":"
           << pending_payload_delete_path_scan_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"pendingPayloadSummary\":{\"pathScans\":"
           << pending_payload_summary_path_scan_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"pendingPayloadPathOrder\":{\"builds\":"
           << pending_payload_path_order_build_count_.load(std::memory_order_relaxed)
           << ",\"trackedPaths\":" << pending_payload_path_keys_.size()
           << ",\"orderedPaths\":" << pending_payload_path_key_order_.size()
           << ",\"valid\":" << (pending_payload_path_key_order_valid_ ? "true" : "false")
           << "}";
    buffer << ",\"pendingPayloadObjectOrder\":{\"orderedIterations\":"
           << pending_payload_object_order_iteration_count_.load(std::memory_order_relaxed)
           << ",\"compactions\":"
           << pending_payload_object_order_compaction_count_.load(std::memory_order_relaxed)
           << ",\"trackedObjects\":" << pending_payload_object_order_.size()
           << "}";
    buffer << ",\"pendingObjectMapUpdateIndex\":{\"scans\":"
           << pending_object_map_update_scan_count_.load(std::memory_order_relaxed)
           << ",\"trackedObjects\":" << pending_object_map_update_index_.size()
           << "}";
    buffer << ",\"pendingCloseDelaySummary\":{\"rebuilds\":"
           << pending_close_delay_summary_rebuild_count_.load(std::memory_order_relaxed)
           << ",\"createdFiles\":" << pending_close_delay_created_file_object_ids_.size()
           << ",\"writes\":" << pending_close_delay_write_count_
           << ",\"payloadWrites\":" << pending_close_delay_payload_write_count_
           << ",\"metadataOnly\":" << pending_close_delay_metadata_only_count_
           << ",\"mixedValid\":" << (pending_close_delay_mixed_valid_ ? "true" : "false")
           << ",\"continueValid\":" << (pending_close_delay_continue_valid_ ? "true" : "false")
           << "}";
    buffer << ",\"freeExtentSanitize\":{\"working\":"
           << working_free_extent_sanitize_count_.load(std::memory_order_relaxed)
           << ",\"workingSkipped\":"
           << working_free_extent_sanitize_skip_count_.load(std::memory_order_relaxed)
           << ",\"full\":"
           << free_extent_sanitize_count_.load(std::memory_order_relaxed)
           << ",\"skipped\":" << free_extent_sanitize_skip_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"mutationRestoreDedupe\":{\"hashFastPaths\":"
           << mutation_restore_dedupe_hash_fast_path_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"committedDirectoryLinkIndex\":{\"rebuilds\":"
           << committed_directory_link_index_rebuild_count_.load(std::memory_order_relaxed)
           << ",\"trackedLinks\":" << committed_directory_link_index_.size()
           << ",\"rebuildUs\":" << committed_directory_link_index_rebuild_perf_.total_us.load(std::memory_order_relaxed)
           << "}";
    buffer << ",";
    append_counter(buffer, "ensureRootState", ensure_root_state_perf_);
    buffer << ",\"mutationWorkingFreeRollback\":{\"workingFreeSnapshots\":"
           << mutation_working_free_snapshot_count_.load(std::memory_order_relaxed)
           << ",\"workingFreeLocalUndos\":"
           << mutation_working_free_local_undo_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"pendingSpacemanAllocationIndex\":{\"rebuilds\":"
           << pending_spaceman_allocation_index_rebuild_count_.load(std::memory_order_relaxed)
           << ",\"localErases\":"
           << pending_spaceman_allocation_index_local_erase_count_.load(std::memory_order_relaxed)
           << ",\"localResizes\":"
           << pending_spaceman_allocation_index_local_resize_count_.load(std::memory_order_relaxed)
           << ",\"trackedAllocations\":" << pending_spaceman_allocation_index_.size()
           << "}";
    buffer << ",\"preparedPayloadRangeWrites\":{\"singleExtentDirect\":"
           << prepared_payload_single_extent_direct_write_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"committedSingleExtentReadFastPath\":{\"count\":"
           << committed_single_extent_read_fast_path_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"committedReadExtentSnapshotCache\":{\"hits\":"
           << committed_read_extent_snapshot_cache_hit_count_.load(std::memory_order_relaxed)
           << ",\"misses\":"
           << committed_read_extent_snapshot_cache_miss_count_.load(std::memory_order_relaxed)
           << ",\"entries\":"
           << committed_read_extent_snapshot_cache_.size()
           << ",\"bytes\":"
           << committed_read_extent_snapshot_cache_bytes_
           << "}";
    buffer << ",\"pendingPayloadRanges\":{\"localMerges\":"
           << pending_payload_range_local_merge_count_.load(std::memory_order_relaxed)
           << ",\"fullMerges\":"
           << pending_payload_range_full_merge_count_.load(std::memory_order_relaxed)
           << "}";
    buffer << ",\"inodeCheckpoint\":{\"orderRebuilds\":"
           << inode_checkpoint_order_rebuild_count_.load(std::memory_order_relaxed)
           << ",\"orderCacheHits\":"
           << inode_checkpoint_order_cache_hit_count_.load(std::memory_order_relaxed)
           << "}";
    std::uint64_t committed_extent_file_count = 0;
    std::uint64_t committed_extent_count = 0;
    std::uint64_t committed_extent_bytes = 0;
    std::uint64_t committed_extent_max_per_file = 0;
    for (const auto& [_, extents] : committed_read_extents_)
    {
        if (extents.empty())
        {
            continue;
        }

        ++committed_extent_file_count;
        committed_extent_count += static_cast<std::uint64_t>(extents.size());
        committed_extent_max_per_file = std::max(
            committed_extent_max_per_file,
            static_cast<std::uint64_t>(extents.size()));
        for (const auto& extent : extents)
        {
            committed_extent_bytes += extent.bytes;
        }
    }
    const auto committed_extent_fragmentation_score =
        committed_extent_count > committed_extent_file_count
            ? committed_extent_count - committed_extent_file_count
            : 0;
    buffer << ",\"committedExtentShape\":{\"files\":" << committed_extent_file_count
           << ",\"extents\":" << committed_extent_count
           << ",\"averageExtentsPerFileTimes1000\":"
           << (committed_extent_file_count == 0
               ? 0
               : (committed_extent_count * 1000) / committed_extent_file_count)
           << ",\"fragmentationScore\":" << committed_extent_fragmentation_score
           << ",\"maxExtentsPerFile\":" << committed_extent_max_per_file
           << ",\"bytes\":" << committed_extent_bytes
           << "}";
    const auto raw_compaction_count = last_raw_mutation_count_.load(std::memory_order_relaxed);
    const auto compacted_mutation_count = last_compacted_mutation_count_.load(std::memory_order_relaxed);
    buffer << ",\"mutationCompaction\":{\"raw\":" << raw_compaction_count
           << ",\"compacted\":" << compacted_mutation_count
           << ",\"ratio\":" << (raw_compaction_count == 0
               ? 0.0
               : static_cast<double>(compacted_mutation_count) / static_cast<double>(raw_compaction_count))
           << "}";
    buffer << ",\"blockDevice\":" << device_->PerformanceJson();
    buffer << "}";
    return buffer.str();
}

MetadataStore::MutationStatus MetadataStore::ApplyMutation(
    const MutationRequest& request,
    PayloadIdentity* out_staged_payload_identity,
    std::optional<UnlinkOutcome>* out_unlink_outcome)
{
    return ApplyMutationCore(request, out_staged_payload_identity, out_unlink_outcome, false);
}

MetadataStore::CommitStatus MetadataStore::CheckPendingAppleCapacity(
    const std::vector<std::uint64_t>& required_checkpoint_xids)
{
    return CheckPendingAppleCapacity(required_checkpoint_xids, nullptr);
}

MetadataStore::CommitStatus MetadataStore::CheckPendingAppleCapacity(
    const std::vector<std::uint64_t>& required_checkpoint_xids,
    std::shared_ptr<PreparedAppleMetadataPlan>* out_prepared)
{
    if (out_prepared) out_prepared->reset();
    last_capacity_plan_blocks_.reset();
    if (immutable_snapshot_view_) return CommitStatus::NotWritable;
    if (!authoritative_apple_checkpoint_view_ || pending_mutations_.empty()) return CommitStatus::NothingToCommit;
    auto pins = required_checkpoint_xids;
    // The next WAL receipt will pin this preimage. Admission must budget its
    // retention even though acceptance has not happened yet.
    const auto xid = authoritative_apple_checkpoint_view_->container.superblock.xid;
    if (std::find(pins.begin(), pins.end(), xid) == pins.end()) pins.push_back(xid);
    return CommitApplePendingMutations(pins, true, out_prepared);
}

MetadataStore::MutationStatus MetadataStore::PreflightNativeCapacityMutation(const MutationRequest& request,
    const std::vector<std::uint64_t>& required_checkpoint_xids)
{
    return PreflightNativeCapacityMutations(std::span(&request, 1), required_checkpoint_xids);
}

MetadataStore::MutationStatus MetadataStore::PreflightNativeCapacityMutations(
    std::span<const MutationRequest> requests, const std::vector<std::uint64_t>& required_checkpoint_xids)
{
    if (immutable_snapshot_view_) return MutationStatus::UnsupportedOperation;
    if (!authoritative_apple_checkpoint_view_ || requests.empty()) return MutationStatus::Applied;
    // Each nested stage retains its 24 KiB undo arena until the whole preview
    // finishes. Keep ordinary callback batches inside the Windows stack budget.
    if (requests.size() > MaximumCapacityPreviewRequests) return MutationStatus::UnsupportedOperation;
    // Growth can combine allocation and free-add undos whose intermediate
    // snapshots are not the batch preimage. Retain the allocator once for the
    // whole preview, including later invalid requests and exception unwinding.
    auto free_extents = working_spaceman_free_extents_;
    const auto next_extent = working_next_ephemeral_extent_;
    const auto sanitized = working_free_extents_sanitized_;
    ScopeExit restore_allocator{[&]() {
        working_spaceman_free_extents_.swap(free_extents);
        working_next_ephemeral_extent_ = next_extent;
        working_free_extents_sanitized_ = sanitized;
    }};
    return ApplyMutationCore(requests.front(), nullptr, nullptr, true, requests.subspan(1), required_checkpoint_xids);
}

MetadataStore::MutationStatus MetadataStore::ApplyMutationCore(
    const MutationRequest& request,
    PayloadIdentity* out_staged_payload_identity,
    std::optional<UnlinkOutcome>* out_unlink_outcome,
    bool capacity_preview, std::span<const MutationRequest> capacity_tail,
    const std::vector<std::uint64_t>& capacity_pins)
{
    // The folder's own spelling counts: Windows writes the folders of a new name in capitals.
    const auto path_below = [](const InodeRecord& folder, const std::wstring& name) {
        return (IsRootPath(folder.full_path) ? std::wstring() : folder.full_path) + L"\\" + name;
    };
    ScopedPerfTimer perf_scope(apply_mutation_perf_);

    if (out_unlink_outcome) out_unlink_outcome->reset();

    if (out_staged_payload_identity)
    {
        *out_staged_payload_identity = {};
    }

    if (immutable_snapshot_view_)
    {
        last_mutation_failure_reason_ = L"ImmutableSnapshotView";
        return MutationStatus::UnsupportedOperation;
    }

    const auto operation_name = [](MutationOperation operation) -> std::wstring_view
    {
        switch (operation)
        {
        case MutationOperation::CreateFile:
            return L"CreateFile";
        case MutationOperation::CreateDirectory:
            return L"CreateDirectory";
        case MutationOperation::Write:
            return L"Write";
        case MutationOperation::SetFileSize:
            return L"SetFileSize";
        case MutationOperation::Rename:
            return L"Rename";
        case MutationOperation::Delete:
            return L"Delete";
        case MutationOperation::SetBasicInfo:
            return L"SetBasicInfo";
        case MutationOperation::SetSymbolicLinkTarget:
            return L"SetSymbolicLinkTarget";
        case MutationOperation::RemoveSymbolicLinkTarget:
            return L"RemoveSymbolicLinkTarget";
        case MutationOperation::SetExtendedAttribute:
            return L"SetExtendedAttribute";
        case MutationOperation::RemoveExtendedAttribute:
            return L"RemoveExtendedAttribute";
        case MutationOperation::SetInodeMetadata:
            return L"SetInodeMetadata";
        case MutationOperation::SetAllocationSize:
            return L"SetAllocationSize";
        case MutationOperation::RestoreDirectoryFromSymbolicLink:
            return L"RestoreDirectoryFromSymbolicLink";
        case MutationOperation::RewriteCompressedContent:
            return L"RewriteCompressedContent";
        default:
            return L"Unknown";
        }
    };
    const auto reject = [&](std::wstring reason) -> MutationStatus
    {
        TraceMutationFailure(
            operation_name(request.operation),
            request.path,
            request.secondary_path,
            reason);
        return RejectMutation(std::move(reason));
    };
    if (request.expected_unlink_outcome && request.operation != MutationOperation::Delete)
    {
        return reject(L"UnlinkOutcomeOnNonDeleteMutation");
    }
    if (!request.inline_payload.empty() && request.operation != MutationOperation::SetExtendedAttribute &&
        request.operation != MutationOperation::SetInodeMetadata &&
        request.operation != MutationOperation::RewriteCompressedContent &&
        request.operation != MutationOperation::RenameVolume &&
        request.operation != MutationOperation::SetVolumeQuotaReserve)
    {
        return reject(L"AttributePayloadOnOtherMutation");
    }

    if (pending_mutations_.Has(MutationOperation::RenameVolume) || pending_mutations_.Has(MutationOperation::SetVolumeQuotaReserve))
        return reject(L"VolumeRenameRequiresIsolatedTransaction");
    if (request.operation == MutationOperation::RenameVolume || request.operation == MutationOperation::SetVolumeQuotaReserve)
    {
        std::string error;
        if (!pending_mutations_.empty() || !CanUseAppleTransactionWriter() ||
            !ValidateVolumeMetadataMutation(*this, request, error))
            return reject(L"VolumeRenamePreimageInvalid");
        last_mutation_failure_reason_.clear();
        if (capacity_preview)
        {
            if (!capacity_tail.empty()) return MutationStatus::UnsupportedOperation;
            NativeVolumeRename rename;
            AppleVolumeTransactionPlan plan;
            auto pins = capacity_pins;
            pins.push_back(checkpoint_xid_);
            MetadataStoreDeviceSource source(*device_, known_chunks_);
            if (DecodeNativeVolumeMetadata(request.inline_payload, rename) &&
                PlanVolumeMetadataCheckpoint(source, *authoritative_apple_checkpoint_view_, rename, pins, plan, error))
                return MutationStatus::Applied;
            return error == "AppleSpacemanMainPoolExhausted" || error == "AppleVolumeQuotaExceeded" ||
                error == "AppleVolumeSiblingReserveProtected" || error == "AppleVolumeReserveCapacityProtected"
                ? MutationStatus::CapacityBlocked : MutationStatus::UnsupportedOperation;
        }
        AddPendingMutation(request);
        if (out_staged_payload_identity)
            *out_staged_payload_identity = {request.object_id, request.generation};
        return MutationStatus::Applied;
    }
    last_mutation_failure_reason_.clear();
    if (pending_mutations_.Has(MutationOperation::RewriteCompressedContent))
    {
        const auto rewrite = std::find_if(pending_mutations_.begin(), pending_mutations_.end(), [](const auto& mutation) {
            return mutation.operation == MutationOperation::RewriteCompressedContent;
        });
        const auto target = LookupWorkingInodeByPath(request.path);
        // Host content times may precede or follow a write, but never the
        // conversion. The normal staging path still binds replay identity.
        if (!target || target->object_id != rewrite->object_id ||
            !(IsCanonicalContentTimeMutation(request) ||
                (request.operation == MutationOperation::Write && request.offset <= target->logical_size &&
                    request.length <= target->logical_size - request.offset)))
            return reject(L"CompressionRewriteMixedTransactionUnsupported");
    }
    if (!IsNativeWriteReady() || recovery_required_)
    {
        return MutationStatus::NotReady;
    }
    const auto normalized_path = NormalizePath(request.path);
    if (normalized_path.empty())
    {
        return reject(L"EmptyPath");
    }
    const auto path_key = CanonicalPathKeyFromNormalizedPath(normalized_path);
    if (path_key.empty())
    {
        return reject(L"InvalidApfsNameProjection");
    }
    std::wstring normalized_secondary;
    std::wstring secondary_key_storage;
    const std::wstring* secondary_key = nullptr;
    const auto target_xid = checkpoint_xid_ + 1;
    const bool identity_bound = request.object_id != 0 || request.generation != 0;
    if (identity_bound &&
        (request.object_id == 0 || request.generation == 0))
    {
        return reject(L"ReplayIdentityIncomplete");
    }
    const auto validate_existing_replay_identity = [&, target_xid](
        const InodeRecord& inode,
        bool generation_is_pre_mutation)
    {
        if (!identity_bound || inode.object_id != request.object_id)
        {
            return !identity_bound;
        }

        if (generation_is_pre_mutation)
        {
            const auto inode_generation = inode.xid == 0 ? inode.object_id : inode.xid;
            return inode_generation == request.generation;
        }

        return request.generation == target_xid;
    };
    const auto set_staged_identity = [&](std::uint64_t object_id, std::uint64_t generation)
    {
        if (out_staged_payload_identity)
        {
            *out_staged_payload_identity = { object_id, generation == 0 ? object_id : generation };
        }
    };
    std::optional<std::uint64_t> resolved_mutation_object_id;
    struct InodeRestoreEntry
    {
        std::uint64_t object_id = 0;
        std::optional<InodeRecord> previous;
    };
    struct PathIndexRestoreEntry
    {
        std::wstring key;
        std::optional<std::uint64_t> previous;
    };
    struct PendingObjectMapRestoreEntry
    {
        std::uint64_t object_id = 0;
        std::optional<ObjectMapUpdate> previous;
    };
    struct ReadExtentRestoreEntry
    {
        std::uint64_t object_id = 0;
        std::optional<std::vector<FileExtent>> previous_working;
        std::optional<std::vector<FileExtent>> previous_pending;
    };
    struct DirectoryLinkRestoreEntry
    {
        std::uint64_t parent_object_id = 0;
        std::wstring entry_name;
        std::optional<DirectoryLink> previous;
    };
    struct DirectoryLinkRestoreKey
    {
        std::uint64_t parent_object_id = 0;
        std::wstring entry_name;

        bool operator==(const DirectoryLinkRestoreKey& other) const noexcept
        {
            return parent_object_id == other.parent_object_id &&
                   entry_name == other.entry_name;
        }
    };
    struct DirectoryLinkRestoreKeyHash
    {
        std::size_t operator()(const DirectoryLinkRestoreKey& key) const noexcept
        {
            auto seed = std::hash<std::uint64_t>{}(key.parent_object_id);
            seed ^= std::hash<std::wstring>{}(key.entry_name) + 0x9e3779b97f4a7c15ull + (seed << 6) + (seed >> 2);
            return seed;
        }
    };
    struct PendingAllocationRestoreEntry
    {
        std::size_t index = 0;
        SpacemanAllocation allocation;
    };
    struct PendingAllocationResizeRestoreEntry
    {
        std::size_t index = 0;
        std::uint64_t previous_bytes = 0;
    };
    struct PreparedPayloadRangesRestoreEntry
    {
        std::uint64_t object_id = 0;
        std::optional<std::vector<PreparedPayloadRange>> previous;
    };
    struct PendingWrittenRangesRestoreEntry
    {
        std::uint64_t object_id = 0;
        std::optional<std::vector<PreparedPayloadRange>> previous;
    };
    alignas(std::max_align_t) std::array<std::byte, 24 * 1024> mutation_undo_storage{};
    std::pmr::monotonic_buffer_resource mutation_undo_resource(
        mutation_undo_storage.data(),
        mutation_undo_storage.size());
    struct MutationUndoLog
    {
        std::size_t pending_mutations_size = 0;
        std::size_t pending_object_map_updates_size = 0;
        std::size_t pending_spaceman_allocations_size = 0;
        std::size_t pending_spaceman_deallocations_size = 0;
        std::uint64_t working_next_ephemeral_extent = 0;
        bool working_free_extents_sanitized = false;
        bool pending_spaceman_untracked_free_extent_delta = false;
        bool pending_spaceman_released_existing_allocation = false;
        std::pmr::vector<InodeRestoreEntry> inode_restores;
        std::pmr::vector<PathIndexRestoreEntry> path_index_restores;
        std::pmr::vector<PendingObjectMapRestoreEntry> pending_object_map_restores;
        std::pmr::vector<ReadExtentRestoreEntry> read_extent_restores;
        std::pmr::vector<DirectoryLinkRestoreEntry> directory_link_restores;
        std::pmr::vector<SpacemanAllocation> appended_pending_allocations;
        std::pmr::vector<PendingAllocationRestoreEntry> erased_pending_allocations;
        std::pmr::vector<PendingAllocationResizeRestoreEntry> resized_pending_allocations;
        std::pmr::vector<PreparedPayloadRangesRestoreEntry> prepared_payload_range_restores;
        std::pmr::vector<PendingWrittenRangesRestoreEntry> pending_written_range_restores;
        std::optional<std::pmr::unordered_set<std::uint64_t>> inode_restore_ids;
        std::optional<std::pmr::unordered_set<std::wstring>> path_index_restore_keys;
        std::optional<std::pmr::unordered_set<std::uint64_t>> pending_object_map_restore_ids;
        std::optional<std::pmr::unordered_set<std::uint64_t>> read_extent_restore_ids;
        std::optional<std::pmr::unordered_set<std::uint64_t>> prepared_payload_range_restore_ids;
        std::optional<std::pmr::unordered_set<std::uint64_t>> pending_written_range_restore_ids;
        std::optional<std::pmr::unordered_set<DirectoryLinkRestoreKey, DirectoryLinkRestoreKeyHash>> directory_link_restore_keys;
        std::pmr::vector<ExtentAllocator::ContiguousAllocationUndo> working_spaceman_allocation_undos;
        std::pmr::vector<ExtentAllocator::AddFreeExtentUndo> working_spaceman_free_extent_add_undos;
        std::optional<std::vector<SpacemanAllocation>> working_spaceman_free_extents;

        MutationUndoLog(
            std::pmr::memory_resource* resource,
            std::size_t pending_mutations_size_value,
            std::size_t pending_object_map_updates_size_value,
            std::size_t pending_spaceman_allocations_size_value,
            std::size_t pending_spaceman_deallocations_size_value,
            std::uint64_t working_next_ephemeral_extent_value,
            bool working_free_extents_sanitized_value,
            bool pending_spaceman_untracked_free_extent_delta_value,
            bool pending_spaceman_released_existing_allocation_value)
            : pending_mutations_size(pending_mutations_size_value),
              pending_object_map_updates_size(pending_object_map_updates_size_value),
              pending_spaceman_allocations_size(pending_spaceman_allocations_size_value),
              pending_spaceman_deallocations_size(pending_spaceman_deallocations_size_value),
              working_next_ephemeral_extent(working_next_ephemeral_extent_value),
              working_free_extents_sanitized(working_free_extents_sanitized_value),
              pending_spaceman_untracked_free_extent_delta(pending_spaceman_untracked_free_extent_delta_value),
              pending_spaceman_released_existing_allocation(pending_spaceman_released_existing_allocation_value),
              inode_restores(resource),
              path_index_restores(resource),
              pending_object_map_restores(resource),
              read_extent_restores(resource),
              directory_link_restores(resource),
              appended_pending_allocations(resource),
              erased_pending_allocations(resource),
              resized_pending_allocations(resource),
              prepared_payload_range_restores(resource),
              pending_written_range_restores(resource),
              working_spaceman_allocation_undos(resource),
              working_spaceman_free_extent_add_undos(resource)
        {
        }
    } undo_log
    {
        &mutation_undo_resource,
        pending_mutations_.size(),
        pending_object_map_updates_.size(),
        pending_spaceman_allocations_.size(),
        pending_spaceman_deallocations_.size(),
        working_next_ephemeral_extent_,
        working_free_extents_sanitized_,
        pending_spaceman_untracked_free_extent_delta_,
        pending_spaceman_released_existing_allocation_,
    };
    constexpr std::size_t kMutationRestoreHashThreshold = 16;
    const auto has_restored_uint64 = [&](
        std::uint64_t value,
        auto& restore_entries,
        auto& restore_ids,
        const auto& selector)
    {
        if (restore_ids.has_value())
        {
            mutation_restore_dedupe_hash_fast_path_count_.fetch_add(1, std::memory_order_relaxed);
            return restore_ids->find(value) != restore_ids->end();
        }

        if (restore_entries.size() >= kMutationRestoreHashThreshold)
        {
            restore_ids.emplace();
            restore_ids->reserve(restore_entries.size() + 1);
            for (const auto& entry : restore_entries)
            {
                restore_ids->insert(selector(entry));
            }
            mutation_restore_dedupe_hash_fast_path_count_.fetch_add(1, std::memory_order_relaxed);
            return restore_ids->find(value) != restore_ids->end();
        }

        return std::any_of(
            restore_entries.begin(),
            restore_entries.end(),
            [&](const auto& entry) { return selector(entry) == value; });
    };
    const auto track_restored_uint64 = [&](std::uint64_t value, auto& restore_ids)
    {
        if (restore_ids.has_value())
        {
            restore_ids->insert(value);
        }
    };
    const auto remember_inode = [&](std::uint64_t object_id)
    {
        if (has_restored_uint64(
                object_id,
                undo_log.inode_restores,
                undo_log.inode_restore_ids,
                [](const InodeRestoreEntry& entry) { return entry.object_id; }))
        {
            return;
        }

        auto existing = working_inodes_.find(object_id);
        undo_log.inode_restores.push_back(
            {
                object_id,
                existing == working_inodes_.end() ? std::optional<InodeRecord>{} : existing->second,
            });
        track_restored_uint64(object_id, undo_log.inode_restore_ids);
    };
    const auto remember_path_index = [&](const std::wstring& key)
    {
        if (undo_log.path_index_restore_keys.has_value())
        {
            mutation_restore_dedupe_hash_fast_path_count_.fetch_add(1, std::memory_order_relaxed);
            if (undo_log.path_index_restore_keys->find(key) != undo_log.path_index_restore_keys->end())
            {
                return;
            }
        }
        else if (undo_log.path_index_restores.size() >= kMutationRestoreHashThreshold)
        {
            undo_log.path_index_restore_keys.emplace(&mutation_undo_resource);
            undo_log.path_index_restore_keys->reserve(undo_log.path_index_restores.size() + 1);
            for (const auto& entry : undo_log.path_index_restores)
            {
                undo_log.path_index_restore_keys->insert(entry.key);
            }
            mutation_restore_dedupe_hash_fast_path_count_.fetch_add(1, std::memory_order_relaxed);
            if (undo_log.path_index_restore_keys->find(key) != undo_log.path_index_restore_keys->end())
            {
                return;
            }
        }
        else
        {
            if (std::any_of(
                    undo_log.path_index_restores.begin(),
                    undo_log.path_index_restores.end(),
                    [&](const PathIndexRestoreEntry& entry) { return entry.key == key; }))
            {
                return;
            }
        }

        auto existing = working_path_index_.find(key);
        undo_log.path_index_restores.push_back(
            {
                key,
                existing == working_path_index_.end() ? std::optional<std::uint64_t>{} : existing->second,
            });
        if (undo_log.path_index_restore_keys.has_value())
        {
            undo_log.path_index_restore_keys->insert(key);
        }
    };
    const auto remember_pending_object_map_update = [&](std::uint64_t object_id)
    {
        if (has_restored_uint64(
                object_id,
                undo_log.pending_object_map_restores,
                undo_log.pending_object_map_restore_ids,
                [](const PendingObjectMapRestoreEntry& entry) { return entry.object_id; }))
        {
            return;
        }

        auto existing = pending_object_map_updates_.end();
        if (auto indexed = pending_object_map_update_index_.find(object_id);
            indexed != pending_object_map_update_index_.end() &&
            indexed->second < pending_object_map_updates_.size() &&
            pending_object_map_updates_[indexed->second].object_id == object_id)
        {
            existing = pending_object_map_updates_.begin() + static_cast<std::ptrdiff_t>(indexed->second);
        }
        else
        {
            existing = std::find_if(
                pending_object_map_updates_.begin(),
                pending_object_map_updates_.end(),
                [&](const ObjectMapUpdate& update) { return update.object_id == object_id; });
        }
        undo_log.pending_object_map_restores.push_back(
            {
                object_id,
                existing == pending_object_map_updates_.end() ? std::optional<ObjectMapUpdate>{} : *existing,
            });
        track_restored_uint64(object_id, undo_log.pending_object_map_restore_ids);
    };
    const auto remember_read_extents = [&](std::uint64_t object_id)
    {
        if (has_restored_uint64(
                object_id,
                undo_log.read_extent_restores,
                undo_log.read_extent_restore_ids,
                [](const ReadExtentRestoreEntry& entry) { return entry.object_id; }))
        {
            return;
        }

        auto existing_working = working_read_extents_.find(object_id);
        auto existing_pending = pending_read_extent_updates_.find(object_id);
        undo_log.read_extent_restores.push_back(
            {
                object_id,
                existing_working == working_read_extents_.end()
                    ? std::optional<std::vector<FileExtent>>{}
                    : existing_working->second,
                existing_pending == pending_read_extent_updates_.end()
                    ? std::optional<std::vector<FileExtent>>{}
                    : existing_pending->second,
            });
        track_restored_uint64(object_id, undo_log.read_extent_restore_ids);
    };
    const auto remember_prepared_payload_ranges = [&](std::uint64_t object_id)
    {
        if (has_restored_uint64(
                object_id,
                undo_log.prepared_payload_range_restores,
                undo_log.prepared_payload_range_restore_ids,
                [](const PreparedPayloadRangesRestoreEntry& entry) { return entry.object_id; }))
        {
            return;
        }

        auto existing = prepared_payload_ranges_.find(object_id);
        undo_log.prepared_payload_range_restores.push_back(
            {
                object_id,
                existing == prepared_payload_ranges_.end()
                    ? std::optional<std::vector<PreparedPayloadRange>>{}
                    : existing->second,
            });
        track_restored_uint64(object_id, undo_log.prepared_payload_range_restore_ids);
    };
    const auto remember_pending_written_ranges = [&](std::uint64_t object_id)
    {
        if (has_restored_uint64(
                object_id,
                undo_log.pending_written_range_restores,
                undo_log.pending_written_range_restore_ids,
                [](const PendingWrittenRangesRestoreEntry& entry) { return entry.object_id; }))
        {
            return;
        }

        auto existing = pending_written_ranges_.find(object_id);
        undo_log.pending_written_range_restores.push_back(
            {
                object_id,
                existing == pending_written_ranges_.end()
                    ? std::optional<std::vector<PreparedPayloadRange>>{}
                    : std::optional<std::vector<PreparedPayloadRange>>{ existing->second },
            });
        track_restored_uint64(object_id, undo_log.pending_written_range_restore_ids);
    };
    const auto clear_prepared_payload_ranges = [&](std::uint64_t object_id)
    {
        remember_prepared_payload_ranges(object_id);
        prepared_payload_ranges_.erase(object_id);
    };
    const auto clear_pending_written_ranges = [&](std::uint64_t object_id)
    {
        remember_pending_written_ranges(object_id);
        ClearPendingWrittenRanges(object_id);
    };
    const auto mark_pending_written_range = [&](
        std::uint64_t object_id,
        std::uint64_t offset,
        std::uint64_t bytes)
    {
        remember_pending_written_ranges(object_id);
        RememberPendingWrittenRange(object_id, offset, bytes);
    };
    const auto remember_directory_link = [&](std::uint64_t parent_object_id, const std::wstring& entry_name)
    {
        const DirectoryLinkRestoreKey restore_key{parent_object_id, entry_name};
        if (undo_log.directory_link_restore_keys.has_value())
        {
            mutation_restore_dedupe_hash_fast_path_count_.fetch_add(1, std::memory_order_relaxed);
            if (undo_log.directory_link_restore_keys->find(restore_key) != undo_log.directory_link_restore_keys->end())
            {
                return;
            }
        }
        else if (undo_log.directory_link_restores.size() >= kMutationRestoreHashThreshold)
        {
            undo_log.directory_link_restore_keys.emplace(&mutation_undo_resource);
            undo_log.directory_link_restore_keys->reserve(undo_log.directory_link_restores.size() + 1);
            for (const auto& entry : undo_log.directory_link_restores)
            {
                undo_log.directory_link_restore_keys->insert({entry.parent_object_id, entry.entry_name});
            }
            mutation_restore_dedupe_hash_fast_path_count_.fetch_add(1, std::memory_order_relaxed);
            if (undo_log.directory_link_restore_keys->find(restore_key) != undo_log.directory_link_restore_keys->end())
            {
                return;
            }
        }
        else
        {
            if (std::any_of(
                    undo_log.directory_link_restores.begin(),
                    undo_log.directory_link_restores.end(),
                    [&](const DirectoryLinkRestoreEntry& entry)
                    {
                        return entry.parent_object_id == parent_object_id &&
                               entry.entry_name == entry_name;
                    }))
            {
                return;
            }
        }

        auto index_it = working_directory_link_index_.find(
            BuildWorkingDirectoryLinkIndexKey(parent_object_id, entry_name));
        std::optional<DirectoryLink> previous;
        if (index_it != working_directory_link_index_.end() &&
            index_it->second < working_directory_links_.size())
        {
            previous = working_directory_links_[index_it->second];
        }
        undo_log.directory_link_restores.push_back(
            {
                parent_object_id,
                entry_name,
                std::move(previous),
            });
        if (undo_log.directory_link_restore_keys.has_value())
        {
            undo_log.directory_link_restore_keys->insert(restore_key);
        }
    };
    const auto remember_working_free_extents = [&]()
    {
        if (!undo_log.working_spaceman_free_extents.has_value())
        {
            mutation_working_free_snapshot_count_.fetch_add(1, std::memory_order_relaxed);
            undo_log.working_spaceman_free_extents = working_spaceman_free_extents_;
        }
    };
    const auto rollback_contiguous_allocation = [&](const ExtentAllocator::ContiguousAllocationUndo& undo)
    {
        if (!ExtentAllocator::RollbackContiguousAllocation(
                working_spaceman_free_extents_,
                working_next_ephemeral_extent_,
                undo))
        {
            remember_working_free_extents();
            return false;
        }
        mutation_working_free_local_undo_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    };
    const auto set_working_path_index = [&](const std::wstring& key, std::uint64_t object_id)
    {
        remember_path_index(key);
        working_path_index_[key] = object_id;
    };
    const auto erase_working_path_index = [&](const std::wstring& key)
    {
        remember_path_index(key);
        working_path_index_.erase(key);
    };
    const auto set_working_inode = [&](const InodeRecord& inode)
    {
        remember_inode(inode.object_id);
        working_inodes_.Edit(inode.object_id) = inode;
    };
    const auto erase_working_inode = [&](std::uint64_t object_id)
    {
        remember_inode(object_id);
        working_inodes_.erase(object_id);
    };
    const auto mutable_working_inode = [&](std::uint64_t object_id) -> InodeRecord&
    {
        remember_inode(object_id);
        return working_inodes_.Edit(object_id);
    };
    const auto remove_working_directory_link = [&](std::uint64_t parent_object_id, const std::wstring& entry_name)
    {
        remember_directory_link(parent_object_id, entry_name);
        RemoveWorkingDirectoryLink(parent_object_id, entry_name);
    };
    const auto upsert_working_directory_link = [&](
        std::uint64_t parent_object_id,
        const std::wstring& entry_name,
        std::uint64_t child_object_id,
        std::uint64_t xid,
        std::string entry_name_utf8 = {},
        std::uint64_t sibling_id = 0,
        std::uint64_t date_added = 0,
        std::uint16_t flags = 0)
    {
        remember_directory_link(parent_object_id, entry_name);
        UpsertWorkingDirectoryLink(
            parent_object_id,
            entry_name,
            child_object_id,
            xid,
            std::move(entry_name_utf8),
            sibling_id,
            date_added,
            flags);
    };
    const auto allocate_extent = [&](std::uint64_t bytes) -> std::optional<std::uint64_t>
    {
        if (!SanitizeWorkingFreeExtents())
        {
            return std::nullopt;
        }
        ExtentAllocator::ContiguousAllocationUndo undo{};
        auto allocation = AllocateExtentFromSanitizedWorkingFreeExtents(bytes, &undo);
        if (allocation.has_value() &&
            undo.source != ExtentAllocator::ContiguousAllocationUndo::Source::None)
        {
            undo_log.working_spaceman_allocation_undos.push_back(undo);
        }
        else if (allocation.has_value())
        {
            remember_working_free_extents();
        }
        return allocation;
    };
    const auto allocate_file_extents = [&](std::uint64_t bytes) -> std::optional<std::vector<FileExtent>>
    {
        const auto aligned_total = AlignExtentBytes(bytes);
        if (aligned_total == 0)
        {
            return std::nullopt;
        }

        if (SpacemanExtentsAreSortedNonOverlapping(working_spaceman_free_extents_))
        {
            std::optional<std::uint64_t> container_bytes;
            if (total_blocks_ != 0)
            {
                if (block_size_ == 0 ||
                    total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
                {
                    return std::nullopt;
                }
                container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
            }

            ExtentAllocator::AllocationPolicy clean_prefix_policy
            {
                container_bytes,
                this,
                [](const void* context, std::uint64_t physical_address, std::uint64_t required_bytes)
                {
                    const auto* store = static_cast<const MetadataStore*>(context);
                    return store->ExtentOverlapsReservedMetadata(physical_address, required_bytes) ||
                           store->ExtentOverlapsLiveAllocation(physical_address, required_bytes);
                },
                [](const void* context, std::uint64_t physical_address, std::uint64_t bytes)
                    -> std::optional<std::uint64_t>
                {
                    return static_cast<const MetadataStore*>(context)->AdvancePastUnavailableExtent(
                        physical_address,
                        bytes);
                },
            };

            ScopedPerfTimer allocation_perf_scope(allocation_lookup_perf_);
            ScopedPerfTimer free_list_perf_scope(free_list_lookup_perf_);
            ExtentAllocator::ContiguousAllocationUndo undo{};
            auto contiguous_prefix_policy = clean_prefix_policy;
            contiguous_prefix_policy.advance_past_unavailable = {};
            auto allocation = ExtentAllocator::AllocateContiguousFromFree(
                working_spaceman_free_extents_,
                aligned_total,
                contiguous_prefix_policy,
                &undo);
            if (allocation.has_value() &&
                undo.source != ExtentAllocator::ContiguousAllocationUndo::Source::None)
            {
                undo_log.working_spaceman_allocation_undos.push_back(undo);
                return std::vector<FileExtent>{ FileExtent{ 0, allocation.value(), bytes } };
            }

            if (ExtentAllocator::CanAllocateFromFragmentedFreeExtents(
                    working_spaceman_free_extents_,
                    aligned_total,
                    clean_prefix_policy,
                    static_cast<std::uint64_t>(std::max<std::uint32_t>(1u, block_size_))))
            {
                remember_working_free_extents();
                return AllocateFileExtents(bytes);
            }
        }

        ExtentAllocator::ContiguousAllocationUndo tail_undo{};
        auto tail_allocation = AllocateExtentFromSanitizedWorkingFreeExtents(aligned_total, &tail_undo);
        if (tail_allocation.has_value() &&
            tail_undo.source != ExtentAllocator::ContiguousAllocationUndo::Source::None)
        {
            undo_log.working_spaceman_allocation_undos.push_back(tail_undo);
            return std::vector<FileExtent>{ FileExtent{ 0, tail_allocation.value(), bytes } };
        }

        return std::nullopt;
    };
    const auto release_pending_spaceman_allocation = [&](std::uint64_t physical_address, std::uint64_t bytes)
    {
        if (!IsNativeWriteReady() || physical_address == 0 || bytes == 0)
        {
            return false;
        }

        const auto aligned_bytes = AlignExtentBytes(bytes);
        if (aligned_bytes == 0)
        {
            return false;
        }

        const auto allocation_index = FindPendingSpacemanAllocationIndex(physical_address);
        if (!allocation_index.has_value() ||
            pending_spaceman_allocations_[allocation_index.value()].bytes != aligned_bytes)
        {
            return false;
        }

        const auto erased_allocation = pending_spaceman_allocations_[allocation_index.value()];
        if (allocation_index.value() < undo_log.pending_spaceman_allocations_size)
        {
            undo_log.erased_pending_allocations.push_back({ allocation_index.value(), erased_allocation });
            pending_spaceman_released_existing_allocation_ = true;
        }
        ErasePendingSpacemanAllocationAt(allocation_index.value());
        const auto can_use_local_free_undo =
            SpacemanExtentsAreSortedNonOverlapping(working_spaceman_free_extents_) &&
            !ExtentOverlapsEffectiveLiveAllocation(physical_address, aligned_bytes);
        if (!can_use_local_free_undo)
        {
            remember_working_free_extents();
        }

        ExtentAllocator::AddFreeExtentUndo undo{};
        tracking_spaceman_free_extent_delta_ = true;
        ScopeExit clear_tracking_spaceman_free_extent_delta{
            [&]()
            {
                tracking_spaceman_free_extent_delta_ = false;
            }};
        if (!FreeExtent(
                physical_address,
                aligned_bytes,
                can_use_local_free_undo ? &undo : nullptr))
        {
            return false;
        }
        if (can_use_local_free_undo && undo.valid)
        {
            undo_log.working_spaceman_free_extent_add_undos.push_back(std::move(undo));
        }
        else if (can_use_local_free_undo)
        {
            remember_working_free_extents();
        }
        return true;
    };
    const auto stage_spaceman_allocation = [&](std::uint64_t physical_address, std::uint64_t bytes)
    {
        const auto before_size = pending_spaceman_allocations_.size();
        if (!StageSpacemanAllocation(physical_address, bytes))
        {
            return false;
        }
        if (pending_spaceman_allocations_.size() > before_size)
        {
            undo_log.appended_pending_allocations.push_back(pending_spaceman_allocations_.back());
        }
        return true;
    };
    const auto release_pending_file_extents =
        [&](std::uint64_t object_id, std::vector<FileExtent>& retained_committed_extents)
    {
        retained_committed_extents.clear();
        auto extents_it = pending_read_extent_updates_.find(object_id);
        if (extents_it == pending_read_extent_updates_.end())
        {
            return true;
        }

        remember_read_extents(object_id);
        clear_prepared_payload_ranges(object_id);
        const auto& extents = extents_it->second;
        if (extents.size() == 1)
        {
            const auto& extent = extents.front();
            const auto aligned_bytes = AlignExtentBytes(extent.bytes);
            if (extent.physical_address == 0 || aligned_bytes == 0 ||
                extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
            {
                return false;
            }

            bool released_pending_allocation = false;
            auto allocation_it = pending_spaceman_allocation_index_.upper_bound(extent.physical_address);
            if (allocation_it != pending_spaceman_allocation_index_.begin())
            {
                --allocation_it;
                if (allocation_it->second >= pending_spaceman_allocations_.size())
                {
                    return false;
                }

                const auto& allocation = pending_spaceman_allocations_[allocation_it->second];
                if (allocation.physical_address != allocation_it->first)
                {
                    return false;
                }
                if (PhysicalRangeContains(
                        allocation.physical_address,
                        allocation.bytes,
                        extent.physical_address,
                        aligned_bytes))
                {
                    if (!release_pending_spaceman_allocation(allocation.physical_address, allocation.bytes))
                    {
                        return false;
                    }
                    released_pending_allocation = true;
                }
            }

            if (!released_pending_allocation)
            {
                if (PendingSpacemanAllocationsOverlap(extent.physical_address, aligned_bytes))
                {
                    return false;
                }
                retained_committed_extents.push_back(extent);
            }

            pending_read_extent_updates_.erase(object_id);
            working_read_extents_.erase(object_id);
            return true;
        }

        std::map<std::uint64_t, SpacemanAllocation> owned_pending_allocations;
        retained_committed_extents.reserve(extents.size());
        for (const auto& extent : extents)
        {
            const auto aligned_bytes = AlignExtentBytes(extent.bytes);
            if (extent.physical_address == 0 || aligned_bytes == 0 ||
                extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
            {
                return false;
            }

            auto allocation_it = pending_spaceman_allocation_index_.upper_bound(extent.physical_address);
            if (allocation_it != pending_spaceman_allocation_index_.begin())
            {
                --allocation_it;
                if (allocation_it->second >= pending_spaceman_allocations_.size())
                {
                    return false;
                }

                const auto& allocation = pending_spaceman_allocations_[allocation_it->second];
                if (allocation.physical_address != allocation_it->first)
                {
                    return false;
                }
                if (PhysicalRangeContains(
                        allocation.physical_address,
                        allocation.bytes,
                        extent.physical_address,
                        aligned_bytes))
                {
                    owned_pending_allocations.insert_or_assign(
                        allocation.physical_address,
                        allocation);
                    continue;
                }
            }

            if (PendingSpacemanAllocationsOverlap(extent.physical_address, aligned_bytes))
            {
                return false;
            }
            retained_committed_extents.push_back(extent);
        }

        for (const auto& [_, allocation] : owned_pending_allocations)
        {
            if (!release_pending_spaceman_allocation(allocation.physical_address, allocation.bytes))
            {
                return false;
            }
        }
        pending_read_extent_updates_.erase(object_id);
        working_read_extents_.erase(object_id);
        return true;
    };
    const auto restore_pending_allocations = [&]()
    {
        for (auto append_it = undo_log.appended_pending_allocations.rbegin();
             append_it != undo_log.appended_pending_allocations.rend();
             ++append_it)
        {
            const auto existing_index = FindPendingSpacemanAllocationIndex(append_it->physical_address);
            if (existing_index.has_value() &&
                pending_spaceman_allocations_[existing_index.value()].bytes == append_it->bytes)
            {
                const auto index = existing_index.value();
                if (index + 1 == pending_spaceman_allocations_.size())
                {
                    pending_spaceman_allocations_.pop_back();
                    pending_spaceman_allocation_index_.erase(append_it->physical_address);
                }
                else
                {
                    pending_spaceman_allocations_.erase(
                        pending_spaceman_allocations_.begin() + static_cast<std::ptrdiff_t>(index));
                    RebuildPendingSpacemanAllocationIndex();
                }
            }
        }
        std::sort(
            undo_log.erased_pending_allocations.begin(),
            undo_log.erased_pending_allocations.end(),
            [](const PendingAllocationRestoreEntry& lhs, const PendingAllocationRestoreEntry& rhs)
            {
                return lhs.index < rhs.index;
            });
        for (const auto& restore : undo_log.erased_pending_allocations)
        {
            const auto index = std::min(restore.index, pending_spaceman_allocations_.size());
            pending_spaceman_allocations_.insert(
                pending_spaceman_allocations_.begin() + static_cast<std::ptrdiff_t>(index),
                restore.allocation);
        }
        for (const auto& restore : undo_log.resized_pending_allocations)
        {
            if (restore.index < pending_spaceman_allocations_.size())
            {
                pending_spaceman_allocations_[restore.index].bytes = restore.previous_bytes;
            }
        }
        if (pending_spaceman_allocations_.size() > undo_log.pending_spaceman_allocations_size)
        {
            pending_spaceman_allocations_.resize(undo_log.pending_spaceman_allocations_size);
        }
        RebuildPendingSpacemanAllocationIndex();
    };
    const auto restore_directory_links = [&]()
    {
        for (const auto& restore : undo_log.directory_link_restores)
        {
            if (restore.previous.has_value())
            {
                UpsertWorkingDirectoryLink(
                    restore.previous->parent_object_id,
                    restore.previous->entry_name,
                    restore.previous->child_object_id,
                    restore.previous->xid,
                    restore.previous->entry_name_utf8,
                    restore.previous->sibling_id,
                    restore.previous->date_added,
                    restore.previous->flags);
            }
            else
            {
                RemoveWorkingDirectoryLink(restore.parent_object_id, restore.entry_name);
            }
        }
    };
    const auto stage_object_map_update = [&](std::uint64_t object_id, std::uint64_t physical_address, std::uint64_t logical_size)
    {
        remember_pending_object_map_update(object_id);
        return StageObjectMapUpdate(object_id, physical_address, logical_size);
    };
    // Successful coalescers can overwrite or reorder existing requests. A
    // preview must restore that exact stream, not merely truncate appends.
    std::optional<decltype(pending_mutations_)> preview_requests;
    const auto preview_next_object_id = next_generated_object_id_;
    const bool reserve_replay_create_id = identity_bound && authoritative_apple_checkpoint_view_ &&
        (request.operation == MutationOperation::CreateFile || request.operation == MutationOperation::CreateDirectory);
    if (capacity_preview)
    {
        preview_requests.emplace(pending_mutations_);
    }
    const auto finish_capacity_preview = [&]() -> MutationStatus
    {
        if (!capacity_tail.empty())
            return ApplyMutationCore(capacity_tail.front(), nullptr, nullptr, true,
                capacity_tail.subspan(1), capacity_pins);
        const auto capacity = CheckPendingAppleCapacity(capacity_pins);
        return capacity == CommitStatus::NothingToCommit ? MutationStatus::Applied :
            capacity == CommitStatus::CapacityBlocked ? MutationStatus::CapacityBlocked :
            capacity == CommitStatus::RetentionBlocked ? MutationStatus::NotReady : MutationStatus::UnsupportedOperation;
    };
    bool mutation_applied = false;
    bool pending_mutation_recorded = false;
    std::optional<UnlinkOutcome> staged_unlink_outcome;
    ScopeExit rollback_guard{
        [&]()
        {
            if (mutation_applied)
            {
                return;
            }

            if (reserve_replay_create_id)
                next_generated_object_id_ = preview_next_object_id;
            if (preview_requests)
            {
                pending_mutations_ = std::move(*preview_requests);
                next_generated_object_id_ = preview_next_object_id;
            }
            else if (pending_mutations_.size() > undo_log.pending_mutations_size)
            {
                pending_mutations_.Truncate(undo_log.pending_mutations_size);
            }
            if (pending_object_map_updates_.size() > undo_log.pending_object_map_updates_size)
            {
                pending_object_map_updates_.resize(undo_log.pending_object_map_updates_size);
                RebuildPendingObjectMapUpdateIndex();
            }
            restore_pending_allocations();
            if (pending_spaceman_deallocations_.size() > undo_log.pending_spaceman_deallocations_size)
            {
                pending_spaceman_deallocations_.resize(undo_log.pending_spaceman_deallocations_size);
            }
            pending_spaceman_untracked_free_extent_delta_ =
                undo_log.pending_spaceman_untracked_free_extent_delta;
            pending_spaceman_released_existing_allocation_ =
                undo_log.pending_spaceman_released_existing_allocation;
            for (const auto& restore : undo_log.pending_object_map_restores)
            {
                auto existing_index = pending_object_map_update_index_.find(restore.object_id);
                if (restore.previous.has_value())
                {
                    if (existing_index != pending_object_map_update_index_.end() &&
                        existing_index->second < pending_object_map_updates_.size())
                    {
                        pending_object_map_updates_[existing_index->second] = restore.previous.value();
                    }
                    else
                    {
                        pending_object_map_update_index_[restore.object_id] = pending_object_map_updates_.size();
                        pending_object_map_updates_.push_back(restore.previous.value());
                    }
                }
                else if (existing_index != pending_object_map_update_index_.end() &&
                         existing_index->second < pending_object_map_updates_.size())
                {
                    const auto removed_index = existing_index->second;
                    const auto last_index = pending_object_map_updates_.size() - 1;
                    if (removed_index != last_index)
                    {
                        pending_object_map_updates_[removed_index] = pending_object_map_updates_[last_index];
                        pending_object_map_update_index_[pending_object_map_updates_[removed_index].object_id] = removed_index;
                    }
                    pending_object_map_updates_.pop_back();
                    pending_object_map_update_index_.erase(restore.object_id);
                }
            }
            for (const auto& restore : undo_log.read_extent_restores)
            {
                if (restore.previous_working.has_value())
                {
                    working_read_extents_[restore.object_id] = restore.previous_working.value();
                }
                else
                {
                    working_read_extents_.erase(restore.object_id);
                }

                if (restore.previous_pending.has_value())
                {
                    pending_read_extent_updates_[restore.object_id] = restore.previous_pending.value();
                }
                else
                {
                    pending_read_extent_updates_.erase(restore.object_id);
                }
            }
            for (const auto& restore : undo_log.prepared_payload_range_restores)
            {
                if (restore.previous.has_value())
                {
                    prepared_payload_ranges_[restore.object_id] = restore.previous.value();
                }
                else
                {
                    prepared_payload_ranges_.erase(restore.object_id);
                }
            }
            for (const auto& restore : undo_log.pending_written_range_restores)
            {
                if (restore.previous.has_value())
                {
                    ReplacePendingWrittenRanges(restore.object_id, restore.previous);
                }
                else
                {
                    ReplacePendingWrittenRanges(restore.object_id, std::nullopt);
                }
            }
            if (!undo_log.working_spaceman_free_extents.has_value())
            {
                for (auto undo_it = undo_log.working_spaceman_free_extent_add_undos.rbegin();
                     undo_it != undo_log.working_spaceman_free_extent_add_undos.rend();
                     ++undo_it)
                {
                    if (!ExtentAllocator::RollbackAddFreeExtent(working_spaceman_free_extents_, *undo_it))
                    {
                        remember_working_free_extents();
                        break;
                    }
                    mutation_working_free_local_undo_count_.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (!undo_log.working_spaceman_free_extents.has_value())
            {
                for (auto undo_it = undo_log.working_spaceman_allocation_undos.rbegin();
                     undo_it != undo_log.working_spaceman_allocation_undos.rend();
                     ++undo_it)
                {
                    if (!rollback_contiguous_allocation(*undo_it))
                    {
                        break;
                    }
                }
            }
            if (undo_log.working_spaceman_free_extents.has_value())
            {
                working_spaceman_free_extents_ = std::move(*undo_log.working_spaceman_free_extents);
            }
            working_next_ephemeral_extent_ = undo_log.working_next_ephemeral_extent;
            working_free_extents_sanitized_ = undo_log.working_free_extents_sanitized;
            for (const auto& restore : undo_log.path_index_restores)
            {
                if (restore.previous.has_value())
                {
                    working_path_index_[restore.key] = restore.previous.value();
                }
                else
                {
                    working_path_index_.erase(restore.key);
                }
            }
            for (const auto& restore : undo_log.inode_restores)
            {
                if (restore.previous.has_value())
                {
                    working_inodes_.Edit(restore.object_id) = restore.previous.value();
                }
                else
                {
                    working_inodes_.erase(restore.object_id);
                }
            }
            restore_directory_links();
            RebuildPendingWriteObjectIds();
            RebuildPendingBasicInfoMutationIndex();
            RebuildPendingPayloadSummary();
            RebuildPendingCloseDelaySummary();
        }};
    const auto stage_file_extents = [&](std::uint64_t object_id, const std::vector<FileExtent>& extents) -> bool
    {
        remember_read_extents(object_id);
        clear_prepared_payload_ranges(object_id);
        if (extents.empty())
        {
            clear_pending_written_ranges(object_id);
            working_read_extents_.erase(object_id);
            pending_read_extent_updates_.erase(object_id);
            return true;
        }

        working_read_extents_[object_id] = extents;
        pending_read_extent_updates_[object_id] = extents;
        return true;
    };
    const auto try_consume_free_extent_for_pending_extension =
        [&](std::uint64_t physical_address, std::uint64_t bytes) -> bool
    {
        if (physical_address == 0 || bytes == 0)
        {
            return false;
        }
        if (physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes))
        {
            return false;
        }

        const auto request_end = physical_address + bytes;
        for (auto it = working_spaceman_free_extents_.begin(); it != working_spaceman_free_extents_.end(); ++it)
        {
            if (it->physical_address > physical_address ||
                it->physical_address > (std::numeric_limits<std::uint64_t>::max() - it->bytes) ||
                (it->physical_address + it->bytes) < request_end)
            {
                continue;
            }

            const auto free_end = it->physical_address + it->bytes;
            if (it->physical_address == physical_address && free_end == request_end)
            {
                working_spaceman_free_extents_.erase(it);
                return true;
            }
            if (it->physical_address == physical_address)
            {
                it->physical_address = request_end;
                it->bytes = free_end - request_end;
                return true;
            }
            if (free_end == request_end)
            {
                it->bytes = physical_address - it->physical_address;
                return true;
            }

            const auto tail = SpacemanAllocation{ request_end, free_end - request_end };
            it->bytes = physical_address - it->physical_address;
            working_spaceman_free_extents_.insert(std::next(it), tail);
            return true;
        }

        return false;
    };
    const auto try_extend_single_pending_file_extent =
        [&](std::uint64_t object_id, std::uint64_t required_logical_size) -> bool
    {
        if (required_logical_size == 0)
        {
            return true;
        }

        auto extents_it = pending_read_extent_updates_.find(object_id);
        if (extents_it == pending_read_extent_updates_.end() ||
            extents_it->second.size() != 1)
        {
            return false;
        }

        auto& extent = extents_it->second.front();
        if (extent.logical_offset != 0 ||
            extent.physical_address == 0 ||
            extent.bytes == 0)
        {
            return false;
        }

        const auto required_aligned = AlignExtentBytes(required_logical_size);
        const auto current_aligned = AlignExtentBytes(extent.bytes);
        if (required_aligned == 0 || current_aligned == 0)
        {
            return false;
        }
        if (required_aligned <= current_aligned)
        {
            remember_read_extents(object_id);
            clear_prepared_payload_ranges(object_id);
            const auto updated_extent_bytes = std::max(extent.bytes, required_logical_size);
            extent.bytes = updated_extent_bytes;
            working_read_extents_[object_id] = extents_it->second;
            return true;
        }

        const auto next_reserved = StreamingGrowthReservationBytes(current_aligned, required_aligned);
        if (next_reserved < required_aligned ||
            extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - next_reserved))
        {
            return false;
        }
        if (total_blocks_ != 0)
        {
            if (block_size_ == 0 ||
                total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
            {
                return false;
            }

            const auto container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
            if ((extent.physical_address + next_reserved) > container_bytes)
            {
                return false;
            }
        }

        const auto old_end = extent.physical_address + current_aligned;
        const auto additional_bytes = next_reserved - current_aligned;
        if (additional_bytes == 0 ||
            old_end > (std::numeric_limits<std::uint64_t>::max() - additional_bytes) ||
            ExtentOverlapsReservedMetadata(old_end, additional_bytes) ||
            ExtentOverlapsLiveAllocation(old_end, additional_bytes))
        {
            return false;
        }

        const auto allocation_index = FindPendingSpacemanAllocationIndex(extent.physical_address);
        if (!allocation_index.has_value())
        {
            return false;
        }
        if (pending_spaceman_allocations_[allocation_index.value()].bytes != current_aligned)
        {
            return false;
        }

        remember_working_free_extents();
        if (!SanitizeWorkingFreeExtents())
        {
            return false;
        }

        if (working_next_ephemeral_extent_ == old_end)
        {
            ExtentAllocator::ContiguousAllocationUndo undo{};
            undo.source = ExtentAllocator::ContiguousAllocationUndo::Source::EphemeralTail;
            undo.previous_next_ephemeral_extent = working_next_ephemeral_extent_;
            undo_log.working_spaceman_allocation_undos.push_back(undo);
            working_next_ephemeral_extent_ += additional_bytes;
        }
        else
        {
            remember_working_free_extents();
            if (!try_consume_free_extent_for_pending_extension(old_end, additional_bytes))
            {
                return false;
            }
        }

        undo_log.resized_pending_allocations.push_back(
            {
                allocation_index.value(),
                pending_spaceman_allocations_[allocation_index.value()].bytes,
            });
        ResizePendingSpacemanAllocationAt(allocation_index.value(), next_reserved);
        remember_read_extents(object_id);
        clear_prepared_payload_ranges(object_id);
        extent.bytes = next_reserved;
        working_read_extents_[object_id] = extents_it->second;
        return true;
    };
    const auto stage_committed_file_extents_for_removal = [&](const InodeRecord& inode) -> bool
    {
        remember_read_extents(inode.object_id);
        clear_prepared_payload_ranges(inode.object_id);
        auto extents = CommittedFileExtentsForMutation(inode);
        if (!extents.has_value() || !StageCommittedFileExtentDeallocations(extents.value()))
        {
            return false;
        }
        working_read_extents_.erase(inode.object_id);
        pending_read_extent_updates_.erase(inode.object_id);
        return true;
    };
    const auto stage_retained_committed_file_extents_for_removal =
        [&](const std::vector<FileExtent>& extents)
    {
        for (const auto& extent : extents)
        {
            if (extent.physical_address != 0 && !StageSpacemanDeallocation(extent.physical_address, extent.bytes))
            {
                return false;
            }
        }
        return true;
    };
    enum class PartialCommittedOverwriteResult
    {
        NotApplicable,
        Applied,
        Failed,
    };
    const auto pending_allocation_contains_range =
        [&](std::uint64_t physical_address, std::uint64_t bytes) -> bool
    {
        if (physical_address == 0 ||
            bytes == 0 ||
            physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes) ||
            pending_spaceman_allocation_index_.size() != pending_spaceman_allocations_.size())
        {
            return false;
        }

        auto allocation_it = pending_spaceman_allocation_index_.upper_bound(physical_address);
        if (allocation_it == pending_spaceman_allocation_index_.begin())
        {
            return false;
        }
        --allocation_it;
        if (allocation_it->second >= pending_spaceman_allocations_.size())
        {
            return false;
        }

        const auto& allocation = pending_spaceman_allocations_[allocation_it->second];
        return allocation.physical_address == allocation_it->first &&
               PhysicalRangeContains(allocation.physical_address, allocation.bytes, physical_address, bytes);
    };
    // A saved file that keeps growing: only the new end needs space.
    // Keeps the blocks a file already has, saved or waiting, and adds only
    // what is missing at its end. Apple's layout is built when saving, so an
    // uneven end or a write into saved blocks needs nothing reserved here.
    const auto try_append_file_extent = [&](const InodeRecord& inode, std::uint64_t required_bytes) -> bool
    {
        const auto object_id = inode.object_id;
        const auto found = pending_read_extent_updates_.find(object_id);
        std::vector<FileExtent> extents;
        if (found != pending_read_extent_updates_.end())
        {
            extents = found->second;
            // The old test layout keeps what it reserved, so it only adds to blocks not saved yet.
            if (extents.empty() || (!CanUseAppleTransactionWriter() && (extents.size() < 2 ||
                    !std::ranges::all_of(extents, [&](const FileExtent& extent) {
                        return pending_allocation_contains_range(extent.physical_address, extent.bytes); })))) return false;
        }
        else
        {
            if (!CanUseAppleTransactionWriter()) return false;
            auto saved = CommittedFileExtentsForMutation(inode);
            if (!saved || saved->file_extents.empty()) return false;
            extents = std::move(saved->file_extents);
            extents.back().bytes = AlignExtentBytes(extents.back().bytes);
        }
        std::uint64_t end = 0;
        for (const auto& extent : extents)
        {
            if (extent.logical_offset != end || extent.physical_address == 0 || extent.bytes == 0 ||
                extent.bytes > UINT64_MAX - end) return false;
            end += extent.bytes;
        }
        if (required_bytes <= end) return stage_file_extents(object_id, extents);
        auto& last = extents.back();
        const auto in_last = required_bytes - last.logical_offset;
        if (pending_allocation_contains_range(last.physical_address, in_last)) last.bytes = in_last;
        else
        {
            // Reserve ahead, so that a long run of small appends takes few extents.
            const auto missing = required_bytes - end;
            auto tail = allocate_file_extents(StreamingGrowthReservationBytes(AlignExtentBytes(last.bytes), AlignExtentBytes(missing)));
            if (!tail || tail->empty()) tail = allocate_file_extents(missing);
            if (!tail || tail->empty()) return false;
            for (const auto& extent : *tail)
            {
                if (!stage_spaceman_allocation(extent.physical_address, extent.bytes)) return false;
                if (end >= required_bytes) continue;
                const auto used = (std::min)(extent.bytes, required_bytes - end);
                extents.push_back({end, extent.physical_address, used});
                end += used;
            }
            if (end < required_bytes) return false;
        }
        return stage_file_extents(object_id, extents);
    };
    const auto try_stage_partial_committed_overwrite = [&](const InodeRecord& inode,
                                                             std::uint64_t previous_size,
                                                             std::uint64_t offset,
                                                             std::uint64_t length) -> PartialCommittedOverwriteResult
    {
        if (previous_size == 0 || length == 0 || offset >= previous_size ||
            offset > (std::numeric_limits<std::uint64_t>::max() - length))
        {
            return PartialCommittedOverwriteResult::NotApplicable;
        }

        auto request_end = offset + length;
        if (request_end > previous_size || block_size_ == 0)
        {
            return PartialCommittedOverwriteResult::NotApplicable;
        }

        const auto block_bytes = static_cast<std::uint64_t>(block_size_);
        // The Apple writer saves whole blocks and reads the untouched part of
        // them itself, so only the touched blocks need new space.
        const bool whole_blocks = CanUseAppleTransactionWriter();
        if (!whole_blocks && ((offset % block_bytes) != 0 || (length % block_bytes) != 0))
        {
            return PartialCommittedOverwriteResult::NotApplicable;
        }

        const auto source = CommittedFileExtentsForMutation(inode);
        if (!source.has_value() || source->file_extents.empty())
        {
            return PartialCommittedOverwriteResult::NotApplicable;
        }
        auto stored_size = previous_size;
        if (whole_blocks)
        {
            const auto& last = source->file_extents.back();
            if (last.logical_offset > (std::numeric_limits<std::uint64_t>::max() - last.bytes) ||
                last.logical_offset + last.bytes < previous_size)
            {
                return PartialCommittedOverwriteResult::NotApplicable;
            }
            stored_size = last.logical_offset + last.bytes;
            offset -= offset % block_bytes;
            const auto rest = request_end % block_bytes;
            request_end = rest == 0 || stored_size - request_end < block_bytes - rest
                ? (rest == 0 ? request_end : stored_size) : request_end + (block_bytes - rest);
        }

        std::vector<FileExtent> final_extents;
        final_extents.reserve(source->file_extents.size() + 2);
        std::vector<FileExtent> replaced_committed_extents;
        replaced_committed_extents.reserve(source->file_extents.size());
        std::uint64_t covered_until = 0;
        bool intersects_request = false;
        for (const auto& extent : source->file_extents)
        {
            if (extent.bytes == 0 || extent.physical_address == 0 ||
                extent.logical_offset != covered_until ||
                extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes) ||
                extent.logical_offset >= stored_size ||
                extent.bytes > (stored_size - extent.logical_offset) ||
                (extent.logical_offset % block_bytes) != 0 ||
                (extent.physical_address % block_bytes) != 0 ||
                extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
            {
                return PartialCommittedOverwriteResult::NotApplicable;
            }

            const auto extent_end = extent.logical_offset + extent.bytes;
            const auto overlap_begin = std::max(extent.logical_offset, offset);
            const auto overlap_end = std::min(extent_end, request_end);
            if (overlap_begin >= overlap_end)
            {
                final_extents.push_back(extent);
                covered_until = extent_end;
                continue;
            }

            intersects_request = true;
            if (overlap_begin > extent.logical_offset)
            {
                final_extents.push_back(
                    {
                        extent.logical_offset,
                        extent.physical_address,
                        overlap_begin - extent.logical_offset,
                    });
            }

            const auto physical_overlap = extent.physical_address + (overlap_begin - extent.logical_offset);
            if (physical_overlap > (std::numeric_limits<std::uint64_t>::max() - (overlap_end - overlap_begin)))
            {
                return PartialCommittedOverwriteResult::NotApplicable;
            }
            const auto overlap_bytes = overlap_end - overlap_begin;
            if (pending_allocation_contains_range(physical_overlap, overlap_bytes))
            {
                final_extents.push_back(
                    {
                        overlap_begin,
                        physical_overlap,
                        overlap_bytes,
                    });
            }
            else
            {
                auto replacement_extents = allocate_file_extents(overlap_bytes);
                if (!replacement_extents.has_value() || replacement_extents->empty())
                {
                    return PartialCommittedOverwriteResult::Failed;
                }

                std::uint64_t replacement_cursor = 0;
                for (const auto& replacement_extent : replacement_extents.value())
                {
                    if (replacement_extent.bytes == 0 || replacement_extent.physical_address == 0 ||
                        replacement_extent.bytes > (overlap_bytes - replacement_cursor) ||
                        (replacement_extent.physical_address % block_bytes) != 0)
                    {
                        return PartialCommittedOverwriteResult::Failed;
                    }

                    if (!stage_spaceman_allocation(
                            replacement_extent.physical_address,
                            replacement_extent.bytes))
                    {
                        return PartialCommittedOverwriteResult::Failed;
                    }

                    final_extents.push_back(
                        {
                            overlap_begin + replacement_cursor,
                            replacement_extent.physical_address,
                            replacement_extent.bytes,
                        });
                    replacement_cursor += replacement_extent.bytes;
                }
                if (replacement_cursor != overlap_bytes)
                {
                    return PartialCommittedOverwriteResult::Failed;
                }

                replaced_committed_extents.push_back(
                    {
                        overlap_begin,
                        physical_overlap,
                        overlap_bytes,
                    });
            }

            if (overlap_end < extent_end)
            {
                final_extents.push_back(
                    {
                        overlap_end,
                        physical_overlap + (overlap_end - overlap_begin),
                        extent_end - overlap_end,
                    });
            }
            covered_until = extent_end;
        }

        if (!intersects_request || covered_until != stored_size)
        {
            return PartialCommittedOverwriteResult::NotApplicable;
        }

        std::uint64_t final_coverage = 0;
        for (const auto& extent : final_extents)
        {
            if (extent.bytes == 0 || extent.logical_offset != final_coverage ||
                extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
            {
                return PartialCommittedOverwriteResult::Failed;
            }
            final_coverage += extent.bytes;
        }
        if (final_coverage != stored_size)
        {
            return PartialCommittedOverwriteResult::Failed;
        }

        for (const auto& extent : replaced_committed_extents)
        {
            if (extent.physical_address != 0 && !StageSpacemanDeallocation(extent.physical_address, extent.bytes))
            {
                return PartialCommittedOverwriteResult::Failed;
            }
        }
        if (!stage_file_extents(inode.object_id, final_extents))
        {
            return PartialCommittedOverwriteResult::Failed;
        }

        return PartialCommittedOverwriteResult::Applied;
    };
    const auto adopt_committed_extents_for_write = [&](const InodeRecord& inode,
                                                       std::uint64_t previous_size,
                                                       std::uint64_t requested_end) -> bool
    {
        if (previous_size == 0 || requested_end == 0 || requested_end <= previous_size)
        {
            return false;
        }

        auto committed = CommittedFileExtentsForMutation(inode);
        if (!committed.has_value() || committed->file_extents.empty())
        {
            return false;
        }

        std::vector<FileExtent> combined;
        combined.reserve(committed->file_extents.size() + 2);
        auto cursor = static_cast<std::uint64_t>(0);
        for (const auto& extent : committed->file_extents)
        {
            if (extent.logical_offset != cursor ||
                extent.physical_address == 0 ||
                extent.bytes == 0 ||
                extent.bytes > (previous_size - cursor))
            {
                return false;
            }
            cursor += extent.bytes;
            combined.push_back(extent);
        }
        if (cursor != previous_size || cursor >= requested_end)
        {
            return false;
        }

        const auto tail_bytes = requested_end - cursor;
        auto tail = allocate_file_extents(tail_bytes);
        if (!tail.has_value() || tail->empty())
        {
            return false;
        }
        for (const auto& extent : tail.value())
        {
            if (!stage_spaceman_allocation(extent.physical_address, extent.bytes))
            {
                return false;
            }
        }
        for (const auto& extent : tail.value())
        {
            if (cursor > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
            {
                return false;
            }
            combined.push_back(FileExtent{ cursor, extent.physical_address, extent.bytes });
            cursor += extent.bytes;
        }
        if (cursor < requested_end)
        {
            return false;
        }

        return stage_file_extents(inode.object_id, combined);
    };

    // Deletion and replacement share one alias-aware unlink operation. The
    // caller's undo log owns all namespace, inode and extent changes.
    const auto unlink_entry = [&](const InodeRecord& snapshot,
                                  const std::wstring& entry_path,
                                  const std::wstring& entry_key) -> MutationStatus
    {
        const auto* parent = LookupWorkingInodeByCanonicalPathKeyView(
            CanonicalPathKeyFromNormalizedPath(ParentPath(entry_path)));
        if (parent == nullptr || !parent->is_directory)
        {
            return reject(L"UnlinkParentMissing");
        }
        const auto index = working_directory_link_index_.find(
            BuildWorkingDirectoryLinkIndexKey(parent->object_id, LeafName(entry_path)));
        if (index == working_directory_link_index_.end() ||
            index->second >= working_directory_links_.size() ||
            working_directory_links_[index->second].child_object_id != snapshot.object_id)
        {
            return reject(L"UnlinkDirectoryLinkMissing");
        }
        if (snapshot.is_directory || snapshot.link_count <= 1)
        {
            const auto original_fork = LookupCommittedExtendedAttribute(snapshot.object_id, "com.apple.ResourceFork");
            const auto working_fork = LookupWorkingExtendedAttribute(snapshot.object_id, "com.apple.ResourceFork");
            if ((original_fork && !IsContentIndependentAttributeForOwner(*original_fork)) ||
                (working_fork && !IsContentIndependentAttributeForOwner(*working_fork)))
                return MutationStatus::UnsupportedOperation;
        }
        const auto removed_link = working_directory_links_[index->second];
        remove_working_directory_link(removed_link.parent_object_id, removed_link.entry_name);
        erase_working_path_index(entry_key);
        if (after_unlink_hook_for_tests_ && !after_unlink_hook_for_tests_())
        {
            return MutationStatus::AllocationFailed;
        }

        if (!snapshot.is_directory && snapshot.link_count > 1)
        {
            auto& remaining = mutable_working_inode(snapshot.object_id);
            --remaining.link_count;
            remaining.xid = target_xid;
            if (snapshot.parent_object_id == removed_link.parent_object_id &&
                CanonicalNameKey(snapshot.name) == CanonicalNameKey(removed_link.entry_name))
            {
                const DirectoryLink* replacement = nullptr;
                std::wstring replacement_path;
                std::wstring replacement_key;
                for (const auto& candidate : working_directory_links_)
                {
                    if (candidate.child_object_id != snapshot.object_id)
                    {
                        continue;
                    }
                    const auto replacement_parent = working_inodes_.find(candidate.parent_object_id);
                    if (replacement_parent == working_inodes_.end() || !replacement_parent->second.is_directory)
                    {
                        return reject(L"UnlinkReplacementParentMissing");
                    }
                    auto candidate_path = replacement_parent->second.full_path;
                    if (!IsRootPath(candidate_path))
                    {
                        candidate_path.push_back(L'\\');
                    }
                    candidate_path.append(candidate.entry_name);
                    const auto candidate_key = CanonicalPathKeyFromNormalizedPath(candidate_path);
                    if (candidate_key.empty())
                    {
                        return reject(L"UnlinkReplacementPathInvalid");
                    }
                    if (replacement == nullptr || candidate_key < replacement_key)
                    {
                        replacement = &candidate;
                        replacement_path = std::move(candidate_path);
                        replacement_key = candidate_key;
                    }
                }
                if (replacement == nullptr)
                {
                    return reject(L"UnlinkReplacementLinkMissing");
                }
                remaining.parent_object_id = replacement->parent_object_id;
                remaining.name = replacement->entry_name;
                remaining.name_utf8 = replacement->entry_name_utf8;
                remaining.full_path = std::move(replacement_path);
            }
            return stage_object_map_update(remaining.object_id, remaining.data_physical_address, remaining.logical_size)
                ? MutationStatus::Applied : MutationStatus::AllocationFailed;
        }

        erase_working_inode(snapshot.object_id);
        if (snapshot.node_type == NodeType::RegularFile &&
            (snapshot.logical_size > 0 || snapshot.allocation_size.value_or(0) > 0))
        {
            if (pending_read_extent_updates_.contains(snapshot.object_id))
            {
                std::vector<FileExtent> retained_committed_extents;
                if (!release_pending_file_extents(snapshot.object_id, retained_committed_extents))
                {
                    return MutationStatus::AllocationFailed;
                }
                clear_pending_written_ranges(snapshot.object_id);
                if (!stage_retained_committed_file_extents_for_removal(retained_committed_extents))
                {
                    return MutationStatus::AllocationFailed;
                }
            }
            else if (!stage_committed_file_extents_for_removal(snapshot))
            {
                return MutationStatus::AllocationFailed;
            }
        }
        return stage_object_map_update(snapshot.object_id, 0, 0)
            ? MutationStatus::Applied : MutationStatus::AllocationFailed;
    };

    switch (request.operation)
    {
    case MutationOperation::CreateFile:
    case MutationOperation::CreateDirectory:
    {
        if (IsRootPath(normalized_path))
        {
            return reject(L"CreateRootPath");
        }

        const auto parent_path = ParentPath(normalized_path);
        const auto* parent_inode = LookupWorkingInodeByCanonicalPathKeyView(CanonicalPathKeyFromNormalizedPath(parent_path));
        if (parent_inode == nullptr || !parent_inode->is_directory)
        {
            return reject(L"CreateParentMissingOrNotDirectory:" + parent_path);
        }

        const auto leaf_name = LeafName(normalized_path);
        if (leaf_name.empty())
        {
            return reject(L"CreateLeafNameEmpty");
        }
        const auto encoded_leaf_name = ApfsNameCodec::EncodeWindowsName(leaf_name);
        if (!encoded_leaf_name.ok())
        {
            return reject(L"CreateNameInvalid");
        }

        if (identity_bound && request.generation != target_xid)
        {
            return reject(L"ReplayCreateGenerationMismatch");
        }
        constexpr auto maximum_replay_object_id = 0x0fffffffffffffffull;
        if (reserve_replay_create_id && request.object_id > maximum_replay_object_id)
        {
            return reject(L"ReplayCreateObjectIdOutOfRange");
        }

        const auto* existing = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        std::optional<std::uint64_t> replacement_id;
        if (existing != nullptr)
        {
            const auto existing_generation = existing->xid == 0
                ? existing->object_id
                : existing->xid;
            if (identity_bound &&
                (existing->object_id != request.object_id ||
                 existing_generation != request.generation))
            {
                return reject(L"ReplayCreateIdentityMismatch");
            }
            if (!request.replace_if_exists)
            {
                return reject(L"CreateDestinationExists");
            }
            if (existing->is_directory != (request.operation == MutationOperation::CreateDirectory))
            {
                return reject(L"CreateReplacementTypeMismatch");
            }
            if (!existing->is_directory && existing->node_type != NodeType::RegularFile)
            {
                return reject(L"CreateReplacementNotRegularFile");
            }
            if (existing->is_directory && HasWorkingChildren(existing->object_id))
            {
                return reject(L"CreateReplacementDirectoryNotEmpty");
            }
            if (!existing->is_directory && existing->link_count > 1)
            {
                // The existing replay contract binds only the created inode;
                // superseding one alias needs separate old/new identities.
                return MutationStatus::UnsupportedOperation;
            }

            const auto existing_snapshot = *existing;
            replacement_id = existing_snapshot.object_id;
            const auto unlink_status = unlink_entry(existing_snapshot, normalized_path, path_key);
            if (unlink_status != MutationStatus::Applied)
            {
                return unlink_status;
            }
        }

        InodeRecord inode{};
        inode.object_id = identity_bound
            ? request.object_id
            : replacement_id ? *replacement_id : ResolveUniqueObjectId(normalized_path);
        if (inode.object_id == 0) return reject(L"CreateObjectIdExhausted");
        if (identity_bound && working_inodes_.contains(inode.object_id))
        {
            return reject(L"ReplayCreateObjectIdCollision");
        }
        inode.parent_object_id = parent_inode->object_id;
        inode.name = leaf_name;
        inode.name_utf8 = *encoded_leaf_name.value;
        inode.full_path = path_below(*parent_inode, leaf_name);
        inode.is_directory = request.operation == MutationOperation::CreateDirectory;
        inode.node_type = inode.is_directory ? NodeType::Directory : NodeType::RegularFile;
        if (CanUseAppleTransactionWriter())
        {
            // Match publication defaults before same-transaction owner checks.
            inode.private_id = inode.object_id;
            inode.mode = static_cast<std::uint16_t>(
                AppleModeTypeForNode(inode.node_type) | (inode.is_directory ? 0755 : 0644));
        }
        inode.directory_symlink_metadata_safe = inode.is_directory && CanUseAppleTransactionWriter() &&
            !committed_inodes_.contains(inode.object_id);
        inode.logical_size = 0;
        if (!inode.is_directory && CanUseAppleTransactionWriter()) inode.allocation_size = 0;
        inode.data_physical_address = 0;
        inode.xid = target_xid;

        set_working_inode(inode);
        set_working_path_index(path_key, inode.object_id);
        upsert_working_directory_link(
            inode.parent_object_id,
            inode.name,
            inode.object_id,
            target_xid,
            inode.name_utf8);

        if (!stage_object_map_update(inode.object_id, inode.data_physical_address, inode.logical_size))
        {
            return MutationStatus::AllocationFailed;
        }
        resolved_mutation_object_id = inode.object_id;
        set_staged_identity(inode.object_id, inode.xid);
        if (reserve_replay_create_id)
        {
            // Replayed IDs must reserve the same namespace as normal creates,
            // including objects later deleted before external xattrs allocate.
            if (inode.object_id == maximum_replay_object_id)
                next_generated_object_id_ = 0;
            else if (next_generated_object_id_ != 0)
                next_generated_object_id_ = (std::max)(next_generated_object_id_, inode.object_id + 1);
        }
        break;
    }
    case MutationOperation::RewriteCompressedContent:
    {
        MutationRequest validated;
        if (!identity_bound || request.offset != 0 || request.length != request.inline_payload.size() ||
            !request.secondary_path.empty() || request.replace_if_exists || request.timestamp_utc != 0 ||
            !pending_mutations_.empty() || !PrepareCompressionRewrite(request.path, validated) ||
            validated.object_id != request.object_id || validated.generation != request.generation ||
            validated.inline_payload != request.inline_payload)
            return reject(L"CompressionRewriteSourceMismatch");
        auto& inode = mutable_working_inode(request.object_id);
        inode.bsd_flags &= ~kAppleBsdCompressedFlag;
        inode.allocation_size = AlignExtentBytes(inode.logical_size);
        inode.xid = target_xid;
        resolved_mutation_object_id = inode.object_id;
        set_staged_identity(inode.object_id, inode.xid);
        break;
    }
    case MutationOperation::Write:
    {
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr || inode->node_type != NodeType::RegularFile)
        {
            return reject(L"WriteTargetMissingOrNotRegularFile");
        }
        if (!validate_existing_replay_identity(*inode, false))
        {
            return reject(L"ReplayWriteIdentityMismatch");
        }
        if (HasUnsupportedContentTransform(inode->object_id))
        {
            last_mutation_failure_reason_ = L"UnsupportedContentTransform";
            return MutationStatus::UnsupportedOperation;
        }
        if (request.length == 0)
        {
            break;
        }

        if (request.offset > (std::numeric_limits<std::uint64_t>::max() - request.length))
        {
            return reject(L"WriteRangeOverflow");
        }

        const bool native_sparse = IsCommittedNativeSparseFile(inode->object_id) &&
            !pending_read_extent_updates_.contains(inode->object_id);
        std::uint64_t sparse_allocation = 0;
        if (native_sparse)
        {
            const auto preflight = PreflightNativeSparseMutation(request, &sparse_allocation);
            if (preflight != MutationStatus::Applied) return preflight;
        }
        const auto requested_end = request.offset + request.length;
        const auto target_logical_size = std::max<std::uint64_t>(inode->logical_size, requested_end);
        auto& inode_ref = mutable_working_inode(inode->object_id);
        const auto previous_physical = inode_ref.data_physical_address;
        const auto previous_size = inode_ref.logical_size;
        const auto previous_storage_size = inode_ref.allocation_size.value_or(previous_size);
        const auto target_storage_size = inode_ref.allocation_size.has_value()
            ? (std::max)(previous_storage_size, AlignExtentBytes(target_logical_size)) : target_logical_size;
        auto next_physical = previous_physical;
        const auto previous_extent_is_pending =
            previous_physical != 0 &&
            previous_storage_size > 0 &&
            !committed_read_extents_.contains(inode_ref.object_id) &&
            !working_read_extents_.contains(inode_ref.object_id) &&
            HasPendingSpacemanAllocation(previous_physical, previous_storage_size);
        const auto pending_extents_cover_request = PendingReadExtentsCoverLogicalRange(
            inode_ref.object_id,
            request.offset,
            request.length);
        const auto can_extend_pending_extents =
            target_storage_size > previous_storage_size &&
            pending_read_extent_updates_.contains(inode_ref.object_id);
        if (!native_sparse && (next_physical == 0 ||
            target_storage_size > previous_storage_size ||
            (!previous_extent_is_pending && !pending_extents_cover_request)))
        {
            if (can_extend_pending_extents &&
                (try_extend_single_pending_file_extent(inode_ref.object_id, target_storage_size) ||
                    try_append_file_extent(inode_ref, target_storage_size)))
            {
                next_physical = pending_read_extent_updates_.at(inode_ref.object_id).front().physical_address;
            }
            else if (!pending_read_extent_updates_.contains(inode_ref.object_id) &&
                     !previous_extent_is_pending &&
                     previous_physical != 0 &&
                     previous_size > 0 &&
                     previous_storage_size == AlignExtentBytes(previous_size) &&
                     request.offset == previous_size &&
                     adopt_committed_extents_for_write(inode_ref, previous_size, requested_end))
            {
                // Exact appends can retain the already durable prefix and add
                // only a new tail extent. In-body overwrites must continue to
                // use copy-on-write so an interrupted commit cannot modify
                // the old committed bytes.
                next_physical = previous_physical;
            }
            else
            {
                const auto partial_overwrite_result =
                    try_stage_partial_committed_overwrite(
                        inode_ref,
                        previous_size,
                        request.offset,
                        request.length);
                if (partial_overwrite_result == PartialCommittedOverwriteResult::Applied)
                {
                    next_physical = pending_read_extent_updates_.at(inode_ref.object_id).front().physical_address;
                }
                else if (partial_overwrite_result == PartialCommittedOverwriteResult::NotApplicable &&
                         !pending_read_extent_updates_.contains(inode_ref.object_id) &&
                         !previous_extent_is_pending && previous_size > 0 &&
                         try_append_file_extent(inode_ref, target_storage_size))
                {
                    next_physical = pending_read_extent_updates_.at(inode_ref.object_id).front().physical_address;
                }
                else
                {
                    if (partial_overwrite_result == PartialCommittedOverwriteResult::Failed)
                    {
                        return MutationStatus::AllocationFailed;
                    }

                    const auto old_extents_were_pending = pending_read_extent_updates_.contains(inode_ref.object_id);
                    std::vector<FileExtent> retained_committed_extents;
                    if (old_extents_were_pending &&
                        !release_pending_file_extents(
                            inode_ref.object_id,
                            retained_committed_extents))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                    if (old_extents_were_pending)
                    {
                        if (!stage_retained_committed_file_extents_for_removal(
                                retained_committed_extents))
                        {
                            return MutationStatus::AllocationFailed;
                        }
                    }
                    const auto old_committed_extents_need_removal =
                        previous_physical != 0 &&
                        previous_storage_size > 0 &&
                        !old_extents_were_pending &&
                        !previous_extent_is_pending;
                    const auto must_materialize_existing_payload =
                        old_committed_extents_need_removal ||
                        !retained_committed_extents.empty();
                    if (old_committed_extents_need_removal &&
                        !stage_committed_file_extents_for_removal(*inode))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                    auto extents = allocate_file_extents(target_storage_size);
                    if (!extents.has_value() || extents->empty())
                    {
                        return MutationStatus::AllocationFailed;
                    }
                    for (const auto& extent : extents.value())
                    {
                        if (!stage_spaceman_allocation(extent.physical_address, extent.bytes))
                        {
                            return MutationStatus::AllocationFailed;
                        }
                    }
                    if (!stage_file_extents(inode_ref.object_id, extents.value()))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                    // The Apple transaction writer obtains complete replacement
                    // extents from the provider itself. Keep its dirty ranges as
                    // actual writes even if this staging allocator reserved a
                    // whole-file scratch extent for an unaligned overwrite.
                    // The scaffold writer still needs its materialization range.
                    if (must_materialize_existing_payload && !CanUseAppleTransactionWriter())
                    {
                        mark_pending_written_range(inode_ref.object_id, 0, target_logical_size);
                    }
                    next_physical = extents->front().physical_address;
                }
            }
        }

        inode_ref.data_physical_address = next_physical;
        inode_ref.logical_size = target_logical_size;
        if (inode_ref.allocation_size.has_value())
            inode_ref.allocation_size = native_sparse ? sparse_allocation :
                (std::max)(*inode_ref.allocation_size, AlignExtentBytes(target_logical_size));
        if (native_sparse) inode_ref.internal_flags |= kAppleInodeSparseFlag;
        inode_ref.xid = target_xid;
        if (!stage_object_map_update(inode_ref.object_id, inode_ref.data_physical_address, inode_ref.logical_size))
        {
            return MutationStatus::AllocationFailed;
        }
        if (previous_extent_is_pending &&
            previous_physical != 0 &&
            previous_physical != inode_ref.data_physical_address &&
            previous_storage_size > 0)
        {
            const auto released_pending_extent = release_pending_spaceman_allocation(previous_physical, previous_storage_size);
            if (!released_pending_extent && !stage_committed_file_extents_for_removal(*inode))
            {
                return MutationStatus::AllocationFailed;
            }
        }
        (void)CoalescePendingWriteMutation(
            inode_ref.object_id,
            request,
            &path_key,
            &normalized_path);
        mark_pending_written_range(inode_ref.object_id, request.offset, request.length);
        TrackPendingPayloadSummaryMutation(
            request,
            normalized_path,
            normalized_secondary,
            inode_ref.object_id,
            &path_key,
            secondary_key);
        TrackPendingCloseDelaySummaryMutation(request, normalized_path, inode_ref.object_id, &path_key);
        if (out_staged_payload_identity)
        {
            *out_staged_payload_identity = {
                inode_ref.object_id,
                inode_ref.xid == 0 ? inode_ref.object_id : inode_ref.xid,
            };
        }
        if (capacity_preview)
        {
            const auto admission = finish_capacity_preview();
            if (admission != MutationStatus::Applied) return admission;
        }
        mutation_applied = !capacity_preview;
        if (mutation_applied) pending_mutations_.NoteContent(inode_ref);
        return MutationStatus::Applied;
    }
    case MutationOperation::SetAllocationSize:
    case MutationOperation::SetFileSize:
    {
        const bool allocation_request = request.operation == MutationOperation::SetAllocationSize;
        if (allocation_request && !CanUseAppleTransactionWriter()) return MutationStatus::UnsupportedOperation;
        if (request.length > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
            (allocation_request && (block_size_ == 0 || request.length % block_size_ != 0 ||
                request.offset != 0 || !request.secondary_path.empty() || request.replace_if_exists)))
        {
            return reject(L"InvalidFileAllocationSize");
        }
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr || inode->node_type != NodeType::RegularFile)
        {
            return reject(L"SetFileSizeTargetMissingOrNotRegularFile");
        }
        if (!validate_existing_replay_identity(*inode, false))
        {
            return reject(L"ReplaySetFileSizeIdentityMismatch");
        }
        if (HasUnsupportedContentTransform(inode->object_id))
        {
            last_mutation_failure_reason_ = L"UnsupportedContentTransform";
            return MutationStatus::UnsupportedOperation;
        }

        if (IsCommittedNativeSparseFile(inode->object_id))
        {
            std::uint64_t allocation = 0;
            const auto preflight = PreflightNativeSparseMutation(request, &allocation);
            if (preflight != MutationStatus::Applied) return preflight;
            try
            {
                const auto object_id = inode->object_id;
                const auto old_size = inode->logical_size;
                const auto retained_end = (std::min)(old_size, request.length);
                bool rewrite_tail = false;
                // Resolve the partial physical block before changing any working state.
                if (old_size != request.length && retained_end % block_size_ &&
                    retained_end <= NativeSparseRetainedSize(object_id))
                {
                    const auto extents = CommittedFileExtentsForMutation(committed_inodes_.at(object_id));
                    if (!extents) return MutationStatus::UnsupportedOperation;
                    rewrite_tail = std::any_of(extents->file_extents.begin(), extents->file_extents.end(),
                        [&](const auto& extent) {
                            return extent.physical_address && extent.logical_offset < retained_end &&
                                extent.bytes >= retained_end - extent.logical_offset;
                        });
                }
                std::optional<std::vector<PreparedPayloadRange>> clipped;
                if (request.length < old_size)
                {
                    const auto dirty = pending_written_ranges_.find(object_id);
                    if (dirty != pending_written_ranges_.end())
                    {
                        clipped = dirty->second;
                        std::erase_if(*clipped, [&](const auto& range) { return range.offset >= request.length; });
                        for (auto& range : *clipped)
                            range.bytes = (std::min)(range.bytes, request.length - range.offset);
                    }
                    remember_pending_written_ranges(object_id);
                }
                auto& next = mutable_working_inode(object_id);
                next.logical_size = request.length; next.allocation_size = allocation; next.xid = target_xid;
                next.internal_flags |= kAppleInodeSparseFlag;
                if (request.length < old_size)
                    ReplacePendingWrittenRanges(object_id, std::move(clipped));
                if (sparse_resize_publication_hook_for_tests_) sparse_resize_publication_hook_for_tests_();
                // Retain a zeroed tail so later regrowth cannot expose truncated bytes.
                if (rewrite_tail)
                    mark_pending_written_range(object_id, retained_end / block_size_ * block_size_, retained_end % block_size_);
                resolved_mutation_object_id = next.object_id;
                set_staged_identity(next.object_id, next.xid);
            }
            catch (const std::bad_alloc&)
            {
                return MutationStatus::AllocationFailed;
            }
            catch (const std::length_error&)
            {
                return MutationStatus::AllocationFailed;
            }
            break;
        }
        auto& inode_ref = mutable_working_inode(inode->object_id);
        const auto previous_physical = inode_ref.data_physical_address;
        const auto previous_size = inode_ref.allocation_size.value_or(inode_ref.logical_size);
        const auto new_logical_size = allocation_request
            ? (std::min)(inode_ref.logical_size, request.length) : request.length;
        const auto storage_size = allocation_request || !inode_ref.allocation_size.has_value() ||
            new_logical_size < inode_ref.logical_size
            ? request.length : (std::max)(previous_size, AlignExtentBytes(request.length));
        const auto committed_extents_it = committed_read_extents_.find(inode_ref.object_id);
        const bool preserve_committed_extents_for_same_size =
            storage_size == previous_size &&
            previous_size > 0 &&
            previous_physical != 0 &&
            committed_extents_it != committed_read_extents_.end() &&
            !committed_extents_it->second.empty() &&
            !pending_read_extent_updates_.contains(inode_ref.object_id) &&
            !pending_written_ranges_.contains(inode_ref.object_id) &&
            !prepared_payload_ranges_.contains(inode_ref.object_id);
        if (storage_size == 0)
        {
            if (previous_physical != 0 && previous_size > 0)
            {
                const auto pending_extents_it = pending_read_extent_updates_.find(inode_ref.object_id);
                if (pending_extents_it != pending_read_extent_updates_.end())
                {
                    std::vector<FileExtent> retained_committed_extents;
                    if (!release_pending_file_extents(
                            inode_ref.object_id,
                            retained_committed_extents))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                    clear_pending_written_ranges(inode_ref.object_id);
                    if (!stage_retained_committed_file_extents_for_removal(
                            retained_committed_extents))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                }
                else if (!stage_committed_file_extents_for_removal(*inode))
                {
                    return MutationStatus::AllocationFailed;
                }
            }
            inode_ref.data_physical_address = 0;
        }
        else if (!preserve_committed_extents_for_same_size)
        {
            const auto old_extents_were_pending = pending_read_extent_updates_.contains(inode_ref.object_id);
            if (old_extents_were_pending &&
                pending_read_extent_updates_.at(inode_ref.object_id).size() == 1 &&
                (!inode_ref.allocation_size.has_value() || AlignExtentBytes(storage_size) >=
                    AlignExtentBytes(pending_read_extent_updates_.at(inode_ref.object_id).front().bytes)) &&
                try_extend_single_pending_file_extent(inode_ref.object_id, storage_size))
            {
                inode_ref.data_physical_address =
                    pending_read_extent_updates_.at(inode_ref.object_id).front().physical_address;
            }
            else
            {
                std::vector<FileExtent> retained_committed_extents;
                if (old_extents_were_pending &&
                    !release_pending_file_extents(
                        inode_ref.object_id,
                        retained_committed_extents))
                {
                    return MutationStatus::AllocationFailed;
                }
                if (old_extents_were_pending)
                {
                    if (!stage_retained_committed_file_extents_for_removal(
                            retained_committed_extents))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                }
                const auto old_committed_extents_need_removal =
                    previous_physical != 0 &&
                    previous_size > 0 &&
                    !old_extents_were_pending &&
                    !(!committed_read_extents_.contains(inode_ref.object_id) &&
                      !working_read_extents_.contains(inode_ref.object_id) &&
                      HasPendingSpacemanAllocation(previous_physical, previous_size));
                if (old_committed_extents_need_removal &&
                    !stage_committed_file_extents_for_removal(*inode))
                {
                    return MutationStatus::AllocationFailed;
                }
                auto extents = allocate_file_extents(storage_size);
                if (!extents.has_value() || extents->empty())
                {
                    return MutationStatus::AllocationFailed;
                }
                for (const auto& extent : extents.value())
                {
                    if (!stage_spaceman_allocation(extent.physical_address, extent.bytes))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                }

                if (previous_physical != 0 &&
                    previous_size > 0 &&
                    (extents->size() != 1 || previous_physical != extents->front().physical_address))
                {
                    const auto released_pending_extent =
                        old_extents_were_pending ||
                        (!committed_read_extents_.contains(inode_ref.object_id) &&
                         !working_read_extents_.contains(inode_ref.object_id) &&
                         release_pending_spaceman_allocation(previous_physical, previous_size));
                    if (!released_pending_extent && !old_committed_extents_need_removal &&
                        !stage_committed_file_extents_for_removal(*inode))
                    {
                        return MutationStatus::AllocationFailed;
                    }
                }

                if (!stage_file_extents(inode_ref.object_id, extents.value()))
                {
                    return MutationStatus::AllocationFailed;
                }
                inode_ref.data_physical_address = extents->front().physical_address;
            }
        }
        if (const auto dirty = pending_written_ranges_.find(inode_ref.object_id);
            new_logical_size < inode_ref.logical_size && dirty != pending_written_ranges_.end())
        {
            // What was written past the new end is gone, also if the file grows again later.
            auto kept = dirty->second;
            std::erase_if(kept, [&](const auto& range) { return range.offset >= new_logical_size; });
            for (auto& range : kept) range.bytes = (std::min)(range.bytes, new_logical_size - range.offset);
            remember_pending_written_ranges(inode_ref.object_id);
            ReplacePendingWrittenRanges(inode_ref.object_id, std::move(kept));
        }
        inode_ref.logical_size = new_logical_size;
        if (inode_ref.allocation_size.has_value())
            inode_ref.allocation_size = storage_size == 0 ? 0 : AlignExtentBytes(storage_size);
        inode_ref.xid = target_xid;
        if (!stage_object_map_update(inode_ref.object_id, inode_ref.data_physical_address, inode_ref.logical_size))
        {
            return MutationStatus::AllocationFailed;
        }
        pending_mutation_recorded = !allocation_request &&
            CoalescePendingSetFileSizeMutation(inode_ref.object_id, request, &path_key);
        if (pending_mutation_recorded && !preserve_committed_extents_for_same_size)
        {
            TrackPendingPayloadSummaryMutation(
                request,
                normalized_path,
                normalized_secondary,
                inode_ref.object_id,
                &path_key,
                secondary_key);
        }
        resolved_mutation_object_id = inode_ref.object_id;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    case MutationOperation::Rename:
    {
        normalized_secondary = NormalizePath(request.secondary_path);
        if (normalized_secondary.empty() || IsRootPath(normalized_path))
        {
            return reject(normalized_secondary.empty() ? L"RenameDestinationEmpty" : L"RenameRootPath");
        }
        secondary_key_storage = CanonicalPathKeyFromNormalizedPath(normalized_secondary);
        if (secondary_key_storage.empty())
        {
            return reject(L"RenameDestinationNameInvalid");
        }
        secondary_key = &secondary_key_storage;

        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr)
        {
            return reject(L"RenameSourceMissing");
        }
        const auto source_path_key = path_key;
        const auto destination_path_key = secondary_key_storage;
        const auto source_parent_path = ParentPath(normalized_path);
        const auto* source_parent = LookupWorkingInodeByCanonicalPathKeyView(
            CanonicalPathKeyFromNormalizedPath(source_parent_path));
        const auto source_leaf_name = LeafName(normalized_path);
        if (source_parent == nullptr || !source_parent->is_directory || source_leaf_name.empty())
        {
            return reject(L"RenameSourceParentMissingOrNotDirectory");
        }
        const auto source_link_index = working_directory_link_index_.find(
            BuildWorkingDirectoryLinkIndexKey(source_parent->object_id, source_leaf_name));
        if (source_link_index == working_directory_link_index_.end() ||
            source_link_index->second >= working_directory_links_.size() ||
            working_directory_links_[source_link_index->second].child_object_id != inode->object_id)
        {
            return reject(L"RenameSourceDirectoryLinkMissing");
        }
        const auto source_link = working_directory_links_[source_link_index->second];

        const auto destination_parent_path = ParentPath(normalized_secondary);
        const auto destination_parent_key = CanonicalPathKeyFromNormalizedPath(destination_parent_path);
        const auto* destination_parent = LookupWorkingInodeByCanonicalPathKeyView(destination_parent_key);
        if (destination_parent == nullptr || !destination_parent->is_directory)
        {
            return reject(L"RenameDestinationParentMissingOrNotDirectory:" + destination_parent_path);
        }
        const auto destination_leaf_name = LeafName(normalized_secondary);
        if (destination_leaf_name.empty())
        {
            return reject(L"RenameDestinationLeafNameEmpty");
        }
        const auto encoded_destination_name =
            ApfsNameCodec::EncodeWindowsName(destination_leaf_name);
        if (!encoded_destination_name.ok())
        {
            return reject(L"RenameDestinationNameInvalid");
        }
        if (inode->is_directory &&
            (IsDescendantPath(destination_parent_path, normalized_path) ||
             CanonicalPathKeyFromNormalizedPath(destination_parent_path) == source_path_key))
        {
            return reject(L"RenameDirectoryIntoSelf");
        }

        const auto destination_path = path_below(*destination_parent, destination_leaf_name);
        const auto* destination_inode = LookupWorkingInodeByCanonicalPathKeyView(secondary_key_storage);
        const auto destination_is_same_object = destination_inode != nullptr &&
                                                destination_inode->object_id == inode->object_id;
        if (destination_is_same_object &&
            (source_path_key != destination_path_key || normalized_secondary == normalized_path))
        {
            // Renaming one alias over another alias of the same inode is a
            // no-op; a spelling change of the same canonical name is not.
            if (!validate_existing_replay_identity(*inode, true))
            {
                return reject(L"ReplayRenameIdentityMismatch");
            }
            set_staged_identity(inode->object_id, inode->xid);
            return MutationStatus::Applied;
        }
        if (!validate_existing_replay_identity(*inode, false))
        {
            return reject(L"ReplayRenameIdentityMismatch");
        }
        if (destination_inode != nullptr)
        {
            if (!destination_is_same_object && !request.replace_if_exists)
            {
                return reject(L"RenameDestinationExists");
            }
            if (!destination_is_same_object &&
                destination_inode->is_directory != inode->is_directory)
            {
                return reject(L"RenameDestinationTypeMismatch");
            }
            if (!destination_is_same_object &&
                destination_inode->is_directory && HasWorkingChildren(destination_inode->object_id))
            {
                return reject(L"RenameDestinationDirectoryNotEmpty");
            }
            if (!destination_is_same_object)
            {
                const auto destination_snapshot = *destination_inode;
                const auto unlink_status = unlink_entry(destination_snapshot, normalized_secondary, destination_path_key);
                if (unlink_status != MutationStatus::Applied)
                {
                    return unlink_status;
                }
            }
        }

        const auto source_prefix = IsRootPath(normalized_path) ? normalized_path : normalized_path + L"\\";
        const auto source_prefix_key = IsRootPath(normalized_path) ? source_path_key : source_path_key + L"\\";
        struct DescendantRename
        {
            std::uint64_t object_id = 0;
            std::wstring old_path;
            std::wstring new_path;
        };
        std::vector<DescendantRename> descendant_renames;
        if (inode->is_directory)
        {
            const auto descendant_object_ids = SnapshotWorkingDirectoryDescendantObjectIds(inode->object_id);
            descendant_renames.reserve(descendant_object_ids.size());
            for (const auto object_id : descendant_object_ids)
            {
                if (object_id == inode->object_id)
                {
                    continue;
                }

                auto child_it = working_inodes_.find(object_id);
                if (child_it == working_inodes_.end())
                {
                    continue;
                }
                const auto& child_inode = child_it->second;
                const auto child_path = child_inode.full_path;
                const auto child_path_key = CanonicalPathKeyFromNormalizedPath(child_path);
                if (child_path.size() >= source_prefix.size() &&
                    child_path_key.rfind(source_prefix_key, 0) == 0)
                {
                    descendant_renames.push_back(DescendantRename{
                        object_id,
                        child_path,
                        destination_path + L"\\" + child_path.substr(source_prefix.size()) });
                }
            }
        }

        remove_working_directory_link(source_link.parent_object_id, source_link.entry_name);
        erase_working_path_index(source_path_key);

        auto& inode_ref = mutable_working_inode(inode->object_id);
        const auto source_is_primary =
            inode_ref.parent_object_id == source_link.parent_object_id &&
            CanonicalNameKey(inode_ref.name) == CanonicalNameKey(source_link.entry_name) &&
            CanonicalPathKeyFromNormalizedPath(inode_ref.full_path) == source_path_key;
        if (source_is_primary)
        {
            inode_ref.parent_object_id = destination_parent->object_id;
            inode_ref.name = destination_leaf_name;
            inode_ref.name_utf8 = *encoded_destination_name.value;
            inode_ref.full_path = destination_path;
        }
        inode_ref.xid = target_xid;
        set_working_path_index(destination_path_key, inode_ref.object_id);
        upsert_working_directory_link(
            destination_parent->object_id,
            destination_leaf_name,
            inode_ref.object_id,
            target_xid,
            *encoded_destination_name.value,
            source_link.sibling_id,
            source_link.date_added,
            source_link.flags);

        for (const auto& rename : descendant_renames)
        {
            const auto old_descendant_key = CanonicalPathKeyFromNormalizedPath(rename.old_path);
            const auto new_descendant_key = CanonicalPathKeyFromNormalizedPath(rename.new_path);
            erase_working_path_index(old_descendant_key);
            auto& descendant_inode = mutable_working_inode(rename.object_id);
            descendant_inode.full_path = rename.new_path;
            descendant_inode.xid = target_xid;
            set_working_path_index(new_descendant_key, rename.object_id);
            if (!stage_object_map_update(
                    descendant_inode.object_id,
                    descendant_inode.data_physical_address,
                    descendant_inode.logical_size))
            {
                return MutationStatus::AllocationFailed;
            }
        }

        if (!stage_object_map_update(inode_ref.object_id, inode_ref.data_physical_address, inode_ref.logical_size))
        {
            return MutationStatus::AllocationFailed;
        }
        if (!inode_ref.is_directory && !request.replace_if_exists)
        {
            pending_mutation_recorded = CoalescePendingRenameMutation(
                inode_ref.object_id,
                request,
                source_path_key,
                destination_path_key);
            if (pending_mutation_recorded)
            {
                TrackPendingPayloadSummaryMutation(
                    request,
                    normalized_path,
                    normalized_secondary,
                    inode_ref.object_id,
                    &path_key,
                    secondary_key);
            }
        }
        resolved_mutation_object_id = inode_ref.object_id;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    case MutationOperation::Delete:
    {
        if (IsRootPath(normalized_path))
        {
            return reject(L"DeleteRootPath");
        }

        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr)
        {
            return reject(L"DeleteTargetMissing");
        }
        if (inode->is_directory && HasWorkingChildren(inode->object_id))
        {
            // Name the first remaining entries: the failure report is the only
            // evidence of which child the working view still holds.
            std::wstring reason = L"DeleteDirectoryNotEmpty";
            std::size_t named = 0;
            for (const auto& link : working_directory_links_)
            {
                if (link.parent_object_id != inode->object_id) continue;
                reason += named == 0 ? L": " : L", ";
                if (++named > 3) { reason += L"..."; break; }
                reason += link.entry_name + L"#" + std::to_wstring(link.child_object_id);
            }
            if (named == 0) reason += L": index-only";
            return reject(reason.c_str());
        }

        const auto inode_snapshot = *inode;
        if (!validate_existing_replay_identity(inode_snapshot, true))
        {
            return reject(L"ReplayDeleteIdentityMismatch");
        }

        const auto* parent = LookupWorkingInodeByCanonicalPathKeyView(
            CanonicalPathKeyFromNormalizedPath(ParentPath(normalized_path)));
        if (!parent || !parent->is_directory) return reject(L"UnlinkParentMissing");
        UnlinkOutcome outcome;
        outcome.object_id = inode_snapshot.object_id;
        outcome.generation_before = inode_snapshot.xid == 0 ? inode_snapshot.object_id : inode_snapshot.xid;
        outcome.generation_after = target_xid;
        outcome.parent_object_id = parent->object_id;
        outcome.links_before = inode_snapshot.is_directory ? 1 : inode_snapshot.link_count;
        if (outcome.links_before == 0 || !WideToUtf8Strict(normalized_path, outcome.path_utf8))
        {
            return reject(L"UnlinkOutcomeInvalid");
        }
        outcome.links_after = outcome.links_before - 1;
        if (request.expected_unlink_outcome &&
            (request.object_id == 0 || request.generation == 0 ||
             *request.expected_unlink_outcome != outcome))
        {
            return reject(L"ReplayUnlinkOutcomeMismatch");
        }

        const auto unlink_status = unlink_entry(inode_snapshot, normalized_path, path_key);
        if (unlink_status != MutationStatus::Applied)
        {
            return unlink_status;
        }
        staged_unlink_outcome = std::move(outcome);
        resolved_mutation_object_id = inode_snapshot.object_id;
        set_staged_identity(
            inode_snapshot.object_id,
            inode_snapshot.xid == 0 ? inode_snapshot.object_id : inode_snapshot.xid);
        break;
    }
    case MutationOperation::SetBasicInfo:
    {
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr)
        {
            return reject(L"SetBasicInfoTargetMissing");
        }
        if (!validate_existing_replay_identity(*inode, false))
        {
            return reject(L"ReplaySetBasicInfoIdentityMismatch");
        }

        auto& inode_ref = mutable_working_inode(inode->object_id);
        inode_ref.xid = target_xid;
        inode_ref.timestamp_utc = request.timestamp_utc;
        inode_ref.modification_time_utc = request.timestamp_utc;
        pending_mutation_recorded = CoalescePendingBasicInfoMutation(inode_ref.object_id, request, &path_key);
        resolved_mutation_object_id = inode_ref.object_id;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    case MutationOperation::SetInodeMetadata:
    {
        if (!CanUseAppleTransactionWriter()) return MutationStatus::UnsupportedOperation;
        InodeMetadataPatch patch;
        if (!DecodeInodeMetadataPatch(request.inline_payload, patch) ||
            request.offset != 0 || request.length != request.inline_payload.size() ||
            request.timestamp_utc != 0 || request.replace_if_exists || !request.secondary_path.empty())
            return reject(L"InodeMetadataPatchInvalid");
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (!inode || !validate_existing_replay_identity(*inode, false))
            return reject(L"InodeMetadataIdentityMismatch");
        if ((patch.mask & InodeMetadataPatch::BsdFlags) &&
            ((patch.bsd_flags ^ inode->bsd_flags) & kAppleBsdCompressedFlag) != 0)
        {
            // This bit describes the data representation, not an independent
            // user attribute. Changing it needs an atomic compression rewrite.
            last_mutation_failure_reason_ = L"CompressionFlagRequiresContentRewrite";
            return MutationStatus::UnsupportedOperation;
        }
        auto& updated = mutable_working_inode(inode->object_id);
        if (patch.mask & InodeMetadataPatch::Owner) updated.owner = patch.owner;
        if (patch.mask & InodeMetadataPatch::Group) updated.group = patch.group;
        if (patch.mask & InodeMetadataPatch::Mode)
            updated.mode = static_cast<std::uint16_t>(AppleModeTypeForNode(updated.node_type) | patch.mode);
        if (patch.mask & InodeMetadataPatch::BsdFlags) updated.bsd_flags = patch.bsd_flags;
        if (patch.mask & InodeMetadataPatch::CreateTime) updated.create_time_utc = patch.create_time_utc;
        if (patch.mask & InodeMetadataPatch::ModificationTime)
            updated.timestamp_utc = updated.modification_time_utc = patch.modification_time_utc;
        if (patch.mask & InodeMetadataPatch::ChangeTime) updated.change_time_utc = patch.change_time_utc;
        if (patch.mask & InodeMetadataPatch::AccessTime) updated.access_time_utc = patch.access_time_utc;
        updated.xid = target_xid;
        resolved_mutation_object_id = updated.object_id;
        set_staged_identity(updated.object_id, updated.xid);
        break;
    }
    case MutationOperation::SetExtendedAttribute:
    case MutationOperation::RemoveExtendedAttribute:
    {
        if (!CanUseAppleTransactionWriter())
            return MutationStatus::UnsupportedOperation;
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr || !validate_existing_replay_identity(*inode, false))
            return reject(L"ExtendedAttributeIdentityMismatch");
        AppleXattrRecord attribute;
        attribute.object_id = inode->object_id;
        attribute.flags = kAppleXattrDataEmbedded;
        if (request.inline_payload.size() > WriteAheadLog::MaxExtendedAttributePayloadBytes ||
            request.secondary_path.size() > 821 ||
            !WideToUtf8Strict(request.secondary_path, attribute.name_utf8) ||
            attribute.name_utf8.starts_with("com.apple.fs.") ||
            attribute.name_utf8 == "com.apple.decmpfs" ||
            request.offset != 0 || request.replace_if_exists ||
            request.length != request.inline_payload.size())
            return reject(L"ExtendedAttributeRequestInvalid");
        const bool external_value = request.inline_payload.size() > kMaximumAppleEmbeddedXattrBytes;
        if (!IsContentIndependentAttributeForOwner(attribute))
            return MutationStatus::UnsupportedOperation;
        // Validate the key with the existing codec; large logical values are
        // serialized as a separate stream by the transaction builder.
        if (!external_value) attribute.data = request.inline_payload;
        catalog::BtreeRecord encoded;
        std::string error;
        if (!EncodeAppleXattrRecord(attribute, encoded, error))
            return reject(L"ExtendedAttributeEncodingInvalid");
        const auto previous = LookupWorkingExtendedAttribute(inode->object_id, attribute.name_utf8);
        const bool validated_external_retirement = previous && previous->flags == kAppleXattrDataStream &&
            IsContentIndependentAttributeForOwner(*previous) &&
            previous->data.size() == kAppleXattrDataStreamBytes &&
            committed_attribute_stream_extents_.contains(catalog::ReadU64LE(previous->data, 0).value_or(0));
        const auto committed_inode = committed_inodes_.find(inode->object_id);
        if ((previous && previous->name_utf8 == "com.apple.ResourceFork" &&
                !IsContentIndependentAttributeForOwner(*previous)) ||
            (inode->bsd_flags & kAppleBsdCompressedFlag) != 0 ||
            (committed_inode != committed_inodes_.end() &&
                (committed_inode->second.bsd_flags & kAppleBsdCompressedFlag) != 0) ||
            (previous && previous->flags != kAppleXattrDataEmbedded && !validated_external_retirement) ||
            LookupCommittedExtendedAttribute(inode->object_id, "com.apple.decmpfs") ||
            LookupWorkingExtendedAttribute(inode->object_id, "com.apple.decmpfs"))
            return MutationStatus::UnsupportedOperation;
        if (request.operation == MutationOperation::RemoveExtendedAttribute && !request.inline_payload.empty())
            return reject(L"ExtendedAttributeRemovePayloadInvalid");
        if (request.operation == MutationOperation::RemoveExtendedAttribute && !previous)
            return reject(L"ExtendedAttributeMissing");
        resolved_mutation_object_id = inode->object_id;
        auto& inode_ref = mutable_working_inode(inode->object_id);
        inode_ref.xid = target_xid;
        if (request.timestamp_utc != 0) inode_ref.change_time_utc = request.timestamp_utc;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    case MutationOperation::SetSymbolicLinkTarget:
    {
        if (!CanUseAppleTransactionWriter())
        {
            return MutationStatus::UnsupportedOperation;
        }
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr)
        {
            return reject(L"SetSymbolicLinkTargetMissing");
        }
        if (!validate_existing_replay_identity(*inode, false))
        {
            return reject(L"ReplaySetSymbolicLinkTargetIdentityMismatch");
        }
        if (inode->is_directory &&
            (inode->node_type != NodeType::Directory || !inode->directory_symlink_metadata_safe ||
             inode->object_id == RootDirectoryObjectId() || inode->link_count != 1 ||
             HasWorkingChildren(inode->object_id) || inode->logical_size != 0 ||
             inode->data_physical_address != 0 || inode->allocation_size.value_or(0) != 0 ||
             LookupWorkingExtendedAttribute(inode->object_id, "com.apple.ResourceFork") ||
             LookupWorkingExtendedAttribute(inode->object_id, "com.apple.decmpfs")))
        {
            return reject(L"SetSymbolicLinkTargetUnsafeDirectory");
        }
        // A removed committed fork still needs its regular owner for retirement
        // in this transaction. Permit conversion after that removal is committed.
        if (inode->node_type == NodeType::RegularFile &&
            (LookupCommittedExtendedAttribute(inode->object_id, "com.apple.ResourceFork") ||
             LookupWorkingExtendedAttribute(inode->object_id, "com.apple.ResourceFork") ||
             std::any_of(pending_mutations_.begin(), pending_mutations_.end(), [&](const auto& mutation) {
                 return mutation.object_id == inode->object_id && mutation.secondary_path == L"com.apple.ResourceFork" &&
                     (mutation.operation == MutationOperation::SetExtendedAttribute ||
                      mutation.operation == MutationOperation::RemoveExtendedAttribute);
             }) ||
             !IsResourceForkOwnerSupported(inode->object_id)))
            return reject(L"SetSymbolicLinkTargetUnsafeResourceForkOwner");
        if (!inode->is_directory && inode->node_type != NodeType::SymbolicLink &&
            (inode->node_type != NodeType::RegularFile ||
             inode->logical_size != 0 || inode->data_physical_address != 0))
        {
            return reject(L"SetSymbolicLinkTargetRequiresSymlinkOrEmptyRegularFile");
        }
        const auto has_extents = [&](const auto& extent_table)
        {
            const auto found = extent_table.find(inode->object_id);
            return found != extent_table.end() && !found->second.empty();
        };
        if (has_extents(committed_read_extents_) ||
            has_extents(working_read_extents_) ||
            has_extents(pending_read_extent_updates_))
        {
            return reject(L"SetSymbolicLinkTargetHasFileExtents");
        }
        // A sparse source would carry storage state (sparse flag/field)
        // into the link: refuse the conversion instead of publishing a
        // symlink macOS would not emit. Independent review finding.
        if ((inode->internal_flags & kAppleInodeSparseFlag) != 0)
        {
            return reject(L"SetSymbolicLinkTargetSparseSource");
        }

        std::string target_utf8;
        if (!WideToUtf8Strict(request.secondary_path, target_utf8) || target_utf8.empty() ||
            target_utf8.size() > kMaximumAppleEmbeddedXattrBytes ||
            target_utf8.find('\0') != std::string::npos)
        {
            return reject(L"SetSymbolicLinkTargetInvalid");
        }

        auto& inode_ref = mutable_working_inode(inode->object_id);
        inode_ref.node_type = NodeType::SymbolicLink;
        inode_ref.is_directory = false;
        inode_ref.directory_entry_count = 0;
        const auto previous_mode = inode_ref.mode;
        inode_ref.mode = static_cast<std::uint16_t>(
            (previous_mode & ~kAppleModeTypeMask) | kAppleModeSymbolicLink);
        if (previous_mode == 0)
        {
            inode_ref.mode = static_cast<std::uint16_t>(kAppleModeSymbolicLink | 0777);
        }
        inode_ref.symlink_target_utf8 = std::move(target_utf8);
        inode_ref.allocation_size.reset();
        inode_ref.logical_size = inode_ref.symlink_target_utf8.size();
        inode_ref.data_physical_address = 0;
        // The size field is padding unless flagged (Apple APFS reference
        // j_inode_val_t p77): a symlink with a target claims its length,
        // so the flag must be set for the commit writer and the reopen
        // projection to agree. Without it the commit publishes a target
        // the reader refuses (AppleCommitReopenFailed).
        inode_ref.internal_flags |= kAppleInodeHasUncompressedSize;
        inode_ref.xid = target_xid;
        resolved_mutation_object_id = inode_ref.object_id;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    case MutationOperation::RestoreDirectoryFromSymbolicLink:
    {
        if (!CanUseAppleTransactionWriter()) return MutationStatus::UnsupportedOperation;
        if (!request.secondary_path.empty() || request.offset != 0 || request.length != 0 ||
            request.replace_if_exists || request.timestamp_utc != 0)
            return reject(L"DirectoryRestoreRequestInvalid");
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (!inode || inode->node_type != NodeType::SymbolicLink || inode->is_directory)
            return reject(L"DirectoryRestoreTargetNotSymbolicLink");
        if (!validate_existing_replay_identity(*inode, false))
            return reject(L"ReplayDirectoryRestoreIdentityMismatch");
        const auto* extents = LookupSortedReadExtents(inode->object_id);
        if (!inode->directory_symlink_metadata_safe || inode->object_id == RootDirectoryObjectId() ||
            inode->link_count != 1 || HasWorkingChildren(inode->object_id) ||
            inode->data_physical_address != 0 || inode->allocation_size.value_or(0) != 0 ||
            (extents && !extents->empty()) ||
            LookupWorkingExtendedAttribute(inode->object_id, "com.apple.ResourceFork") ||
            LookupWorkingExtendedAttribute(inode->object_id, "com.apple.decmpfs"))
            return reject(L"DirectoryRestoreUnsafeMetadata");
        auto& inode_ref = mutable_working_inode(inode->object_id);
        inode_ref.node_type = NodeType::Directory;
        inode_ref.is_directory = true;
        inode_ref.mode = static_cast<std::uint16_t>(
            (inode_ref.mode & ~kAppleModeTypeMask) | kAppleModeDirectory);
        inode_ref.directory_entry_count = 0;
        inode_ref.symlink_target_utf8.clear();
        inode_ref.logical_size = 0;
        inode_ref.allocation_size.reset();
        inode_ref.data_physical_address = 0;
        inode_ref.xid = target_xid;
        resolved_mutation_object_id = inode_ref.object_id;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    case MutationOperation::RemoveSymbolicLinkTarget:
    {
        if (!CanUseAppleTransactionWriter())
        {
            return MutationStatus::UnsupportedOperation;
        }
        const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key);
        if (inode == nullptr || inode->node_type != NodeType::SymbolicLink)
        {
            return reject(L"RemoveSymbolicLinkTargetMissingOrNotSymbolicLink");
        }
        if (!validate_existing_replay_identity(*inode, false))
        {
            return reject(L"ReplayRemoveSymbolicLinkTargetIdentityMismatch");
        }

        auto& inode_ref = mutable_working_inode(inode->object_id);
        inode_ref.node_type = NodeType::RegularFile;
        inode_ref.is_directory = false;
        const auto previous_mode = inode_ref.mode;
        inode_ref.mode = static_cast<std::uint16_t>(
            (previous_mode & ~kAppleModeTypeMask) | kAppleModeRegular);
        if (previous_mode == 0)
        {
            inode_ref.mode = static_cast<std::uint16_t>(kAppleModeRegular | 0644);
        }
        inode_ref.symlink_target_utf8.clear();
        inode_ref.logical_size = 0;
        inode_ref.allocation_size = 0;
        inode_ref.data_physical_address = 0;
        inode_ref.xid = target_xid;
        resolved_mutation_object_id = inode_ref.object_id;
        set_staged_identity(inode_ref.object_id, inode_ref.xid);
        break;
    }
    default:
        return MutationStatus::UnsupportedOperation;
    }

    if (!pending_mutation_recorded)
    {
        AddPendingMutation(request);
        if (request.operation == MutationOperation::SetExtendedAttribute ||
            request.operation == MutationOperation::RemoveExtendedAttribute ||
            request.operation == MutationOperation::SetInodeMetadata ||
            request.operation == MutationOperation::SetAllocationSize ||
            // A save has to know how short a file was in between: see NativeSparseRetainedSize.
            (request.operation == MutationOperation::SetFileSize && resolved_mutation_object_id) ||
            request.operation == MutationOperation::RestoreDirectoryFromSymbolicLink)
        {
            pending_mutations_.BindLast(*resolved_mutation_object_id, target_xid);
        }
        TrackPendingPayloadSummaryMutation(
            request,
            normalized_path,
            normalized_secondary,
            resolved_mutation_object_id,
            &path_key,
            secondary_key);
        TrackPendingCloseDelaySummaryMutation(request, normalized_path, resolved_mutation_object_id, &path_key);
        if (request.operation == MutationOperation::SetBasicInfo &&
            resolved_mutation_object_id.has_value() &&
            *resolved_mutation_object_id != 0)
        {
            pending_basic_info_mutation_index_by_object_id_[*resolved_mutation_object_id] = pending_mutations_.size() - 1;
        }
        if (request.operation == MutationOperation::SetAllocationSize ||
            request.operation == MutationOperation::RestoreDirectoryFromSymbolicLink)
        {
            // Keep writes on either side of an allocation/EOF boundary in replay order.
            pending_write_object_ids_.erase(*resolved_mutation_object_id);
            pending_write_mutation_index_by_object_id_.erase(*resolved_mutation_object_id);
        }
    }
    if (capacity_preview)
    {
        const auto admission = finish_capacity_preview();
        if (admission != MutationStatus::Applied) return admission;
    }
    mutation_applied = !capacity_preview;
    if (mutation_applied && (request.operation == MutationOperation::CreateFile || request.operation == MutationOperation::Write ||
        request.operation == MutationOperation::SetFileSize || request.operation == MutationOperation::SetAllocationSize))
    {
        if (const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(path_key))
            pending_mutations_.NoteContent(*inode);
    }
    if (out_unlink_outcome) *out_unlink_outcome = std::move(staged_unlink_outcome);
    return MutationStatus::Applied;
}

// One coordinator invocation owns this ticket. Shared ownership permits an
// opaque incomplete type across translation units; consumption remains once.
struct MetadataStore::PreparedAppleMetadataPlan
{
    const MetadataStore* store = nullptr;
    const BlockDevice* device = nullptr;
    std::uint64_t state_epoch = 0;
    std::vector<std::byte> checkpoint_bytes;
    BlockDevice::WriteSourceObservation source;
    AppleVolumeTransactionRequest request;
    AppleCheckpointPublicationPlan publication;
    std::vector<MutationRequest> mutations;
    bool consumed = false;
    bool only_changed_objects = false; // how the request and the publication were made

    static bool MetadataOnly(const AppleVolumeTransactionRequest& request)
    {
        return !request.volume_reserve_quota && request.data_writes.empty() &&
            request.compression_rewrites.empty() &&
            request.released_data_blocks.empty();
    }

    static bool SamePins(const std::vector<std::uint64_t>& left, const std::vector<std::uint64_t>& right)
    {
        if (std::find(left.begin(), left.end(), 0) != left.end() ||
            std::find(right.begin(), right.end(), 0) != right.end()) return false;
        if (std::is_sorted(left.begin(), left.end()) && std::is_sorted(right.begin(), right.end()))
        {
            auto a = left.begin(), b = right.begin();
            while (a != left.end() && b != right.end())
            {
                if (*a != *b) return false;
                const auto value = *a;
                while (a != left.end() && *a == value) ++a;
                while (b != right.end() && *b == value) ++b;
            }
            return a == left.end() && b == right.end();
        }
        const auto contains = [](const auto& haystack, const auto& values) {
            return std::all_of(values.begin(), values.end(), [&](auto value) {
                return std::find(haystack.begin(), haystack.end(), value) != haystack.end();
            });
        };
        return contains(left, right) && contains(right, left);
    }

    bool MatchesMutations(const PendingMutationList& pending) const
    {
        return std::equal(mutations.begin(), mutations.end(), pending.begin(), pending.end());
    }

    bool MatchesRequest(const AppleVolumeTransactionRequest& current) const
    {
        return MetadataOnly(current) && request.volume_object_id == current.volume_object_id &&
            request.file_count_delta == current.file_count_delta &&
            request.directory_count_delta == current.directory_count_delta &&
            request.symlink_count_delta == current.symlink_count_delta &&
            request.other_object_count_delta == current.other_object_count_delta &&
            request.last_modification_time == current.last_modification_time &&
            request.preserve_source_metadata == current.preserve_source_metadata &&
            std::equal(request.filesystem_records.begin(), request.filesystem_records.end(),
                current.filesystem_records.begin(), current.filesystem_records.end(),
                [](const auto& left, const auto& right) { return left.key == right.key && left.value == right.value; });
    }

    // Bound retained dynamic storage, including vector capacities and exact
    // request evidence. A large plan uses the unchanged replanning path.
    template<class Pending>
    static bool Fits(const AppleVolumeTransactionRequest& request,
        const AppleCheckpointPublicationPlan& publication,
        const Pending& pending, const std::vector<std::byte>& checkpoint)
    {
        std::size_t remaining = 16 * 1024 * 1024;
        const auto charge = [&](std::size_t count, std::size_t width = 1) {
            if (width != 0 && count > remaining / width) return false;
            remaining -= count * width;
            return true;
        };
        const auto bytes = [&](const auto& buffer) {
            using Buffer = std::decay_t<decltype(buffer)>;
            if constexpr (requires { typename Buffer::traits_type; })
                if (!charge(1, sizeof(typename Buffer::value_type))) return false;
            return charge(buffer.capacity(), sizeof(typename Buffer::value_type));
        };
        const auto records = [&](const auto& values) {
            if (!bytes(values)) return false;
            for (const auto& value : values) if (!bytes(value.key) || !bytes(value.value)) return false;
            return true;
        };
        const auto writes = [&](const auto& values) {
            if (!bytes(values)) return false;
            for (const auto& value : values) if (!bytes(value.bytes)) return false;
            return true;
        };
        const auto& published = publication.published_checkpoint;
        if (!charge(sizeof(PreparedAppleMetadataPlan) + 1024) || !bytes(checkpoint) ||
            !bytes(request.required_checkpoint_xids) || !records(request.filesystem_records) ||
            !bytes(request.data_writes) || !bytes(request.compression_rewrites) ||
            !bytes(request.released_data_blocks) || !writes(publication.guard_blocks) ||
            !writes(publication.before_superblock_writes) || !bytes(publication.superblock_write.bytes) ||
            !bytes(published.superblock_bytes) ||
            !bytes(published.checkpoint_map_blocks) || !bytes(published.mappings) ||
            !bytes(published.superblock.fs_oids) || !bytes(published.superblock.uuid_hex)) return false;
        if constexpr (requires { pending.capacity(); })
        {
            if (!bytes(pending)) return false;
        }
        else if (!charge(pending.size(), sizeof(MutationRequest) * 2)) return false;
        for (const auto& mutation : pending)
        {
            if (!bytes(mutation.path) || !bytes(mutation.secondary_path) || !bytes(mutation.inline_payload) ||
                !mutation.deferred_payload.empty() ||
                (mutation.expected_unlink_outcome && !bytes(mutation.expected_unlink_outcome->path_utf8))) return false;
        }
        return true;
    }
};

MetadataStore::CommitStatus MetadataStore::CommitApplePendingMutations(
    const std::vector<std::uint64_t>& required_checkpoint_xids, bool capacity_only,
    std::shared_ptr<PreparedAppleMetadataPlan>* out_prepared,
    std::shared_ptr<PreparedAppleMetadataPlan> prepared,
    bool only_changed_objects)
{
    const auto fail = [this](
        CommitStatus status,
        std::string_view stage,
        std::wstring reason,
        std::wstring detail = {},
        bool require_recovery = false)
    {
        last_commit_stage_ = std::string(stage);
        last_commit_failure_reason_ = std::move(reason);
        last_commit_failure_detail_ = std::move(detail);
        if (require_recovery)
        {
            MarkRecoveryRequired(last_commit_failure_reason_);
            canonical_state_loaded_ = false;
            canonical_commit_ready_ = false;
            commit_path_ready_ = false;
        }
        return status;
    };

    if (!authoritative_apple_checkpoint_view_.has_value())
    {
        return fail(CommitStatus::NotReady, "apple-checkpoint-missing",
            L"NativeAppleTransactionWriterUnavailable");
    }
    if (prepared)
    {
        if (capacity_only || prepared->consumed || prepared->store != this || prepared->device != device_.get() ||
            prepared->state_epoch != StateEpoch() ||
            prepared->checkpoint_bytes != authoritative_apple_checkpoint_view_->container.superblock_bytes)
            return fail(CommitStatus::InvariantFailed, "apple-prepared-owner-changed", L"ApplePreparedPlanOwnerChanged", {}, true);
        prepared->consumed = true;
        if (!prepared->MatchesMutations(pending_mutations_))
            return fail(CommitStatus::InvariantFailed, "apple-prepared-staging-changed", L"ApplePreparedPlanStagingChanged", {}, true);
        if (!device_->IsExclusiveWriteSourceObservationCurrent(prepared->source))
            return fail(CommitStatus::InvariantFailed, "apple-prepared-source-changed", L"ApplePreparedPlanSourceChanged", {}, true);
    }
    // The coordinator supplies an output ticket only for eligible immediate
    // publication. Keep the existing accepted-worker proof path as well.
    const auto planning_source = capacity_only && out_prepared
        ? device_->CaptureExclusiveWriteSourceObservation() : std::nullopt;
    const auto planning_state_epoch = StateEpoch();
    const auto prepared_owner_current = [&] {
        return prepared && prepared->store == this && prepared->device == device_.get() &&
            prepared->state_epoch == StateEpoch() &&
            authoritative_apple_checkpoint_view_ &&
            prepared->checkpoint_bytes == authoritative_apple_checkpoint_view_->container.superblock_bytes;
    };
    if (!capacity_only && !AllowCommitStage("before-apple-preflight"))
    {
        return fail(CommitStatus::InvariantFailed,
            "apple-preflight-stage-blocked",
            L"AppleCommitInterruptedBeforePreflight");
    }
    const auto& checkpoint = authoritative_apple_checkpoint_view_.value();
    const auto volume_it = std::find_if(
        checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [this](const auto& volume)
        {
            return volume.superblock.object_id == context_.volume_object_id;
        });
    if (volume_it == checkpoint.volumes.end())
    {
        return fail(CommitStatus::InvariantFailed,
            "apple-volume-missing", L"AppleCommitVolumeMissing");
    }
    const auto& volume = *volume_it;
    const bool compact_plain_layout =
        (volume.superblock.fs_flags & catalog::kFsFlagUnencrypted) &&
        volume.superblock.role_raw != 0x0180;
    const auto name_policy = ApfsNamePolicy::FromIncompatibleFeatures(
        volume.superblock.incompatible_features);
    const auto block_size = checkpoint.container.superblock.block_size;
    MetadataStoreDeviceSource device_source(*device_, known_chunks_);
    const catalog::RandomAccessSource& source = device_source;

    const auto read_tree = [&](
        const catalog::AppleObjectLocation& root,
        std::uint64_t object_map_oid,
        std::vector<catalog::BtreeRecord>& records,
        std::string& error)
    {
        catalog::BtreeReadPolicy policy;
        policy.enforce_object_identity = true;
        policy.root_object_id = root.object_id;
        policy.storage_type = root.type;
        policy.subtype = root.subtype;
        const auto physical =
            (root.type & catalog::kObjectStorageTypeMask) ==
            catalog::kObjectPhysical;
        return catalog::ReadBtreeLeafRecords(
            source, block_size, root.physical_block, physical,
            physical ? 0 : object_map_oid,
            checkpoint.container.superblock.xid, policy, records, error);
    };

    std::string apple_error;
    // Only touched objects can differ from the last save.
    std::unordered_set<std::uint64_t> every_object;
    const auto* touched = working_inodes_.Touched();
    if (!touched)
    {
        for (const auto& [id, _] : committed_inodes_) every_object.insert(id);
        for (const auto& [id, _] : working_inodes_) every_object.insert(id);
        touched = &every_object;
    }
    const auto committed_links = LinksOf(*touched, committed_inodes_, committed_directory_links_, committed_directory_link_index_);
    const auto working_links = LinksOf(*touched, working_inodes_, working_directory_links_, working_directory_link_index_);
    const bool everything = touched == &every_object || verify_adopted_changes_for_test_;
    if ((everything && (!ValidateInodeGraphState(committed_inodes_, committed_path_index_, committed_directory_links_, true) ||
            !ValidateInodeGraphState(working_inodes_, working_path_index_, working_directory_links_, true))) ||
        (touched != &every_object && !ValidateTouchedInodes(*touched, committed_links, working_links)))
        return fail(CommitStatus::InvariantFailed,
            "apple-inode-graph-invalid", L"AppleCommitInodeGraphInvalid");
    if (verify_adopted_changes_for_test_ && touched != &every_object)
        if (const auto id = UntrackedChange())
            return fail(CommitStatus::InvariantFailed, "apple-untracked-change", L"AppleCommitUntrackedChange", std::to_wstring(id));

    std::unordered_set<std::uint64_t> inode_changes;
    std::unordered_set<std::uint64_t> drec_changes;
    std::unordered_set<std::uint64_t> deleted_objects;
    std::unordered_set<std::uint64_t> symlink_changes;
    std::unordered_set<std::uint64_t> content_changes =
        pending_payload_object_ids_;
    // Sparse staging retains physical addresses: dirty bytes themselves are content changes.
    for (const auto& [id, ranges] : pending_written_ranges_)
        if (!ranges.empty() && IsCommittedNativeSparseFile(id) && working_inodes_.contains(id)) content_changes.insert(id);
    for (const auto& mutation : pending_mutations_)
        if (mutation.operation == MutationOperation::SetFileSize && IsCommittedNativeSparseFile(mutation.object_id) &&
            working_inodes_.contains(mutation.object_id)) content_changes.insert(mutation.object_id);
    inode_changes.reserve(touched->size());
    std::int64_t file_count_delta = 0, directory_count_delta = 0;
    for (const auto object_id : *touched)
    {
        const auto original = committed_inodes_.find(object_id);
        const auto current = working_inodes_.find(object_id);
        const auto* committed = original == committed_inodes_.end() ? nullptr : &original->second;
        const auto* working = current == working_inodes_.end() ? nullptr : &current->second;
        for (const auto [inode, sign] : {std::pair{working, 1}, std::pair{committed, -1}})
            if (inode) (inode->is_directory ? directory_count_delta : file_count_delta) += sign;
        if (!committed && !working) continue;
        if (!working) deleted_objects.insert(object_id);
        if (!working || !committed || !SameProjectedInode(*committed, *working)) inode_changes.insert(object_id);
        if (working && working->node_type == NodeType::RegularFile &&
            (committed ? committed->node_type == NodeType::RegularFile &&
                (committed->logical_size != working->logical_size || committed->allocation_size != working->allocation_size)
                : working->logical_size != 0 || working->allocation_size.value_or(0) != 0)) content_changes.insert(object_id);
        const auto is_link = [](const InodeRecord* inode) { return inode && inode->node_type == NodeType::SymbolicLink; };
        const bool new_type = committed && working && committed->node_type != working->node_type;
        if (new_type || (committed && working ? is_link(committed) && committed->symlink_target_utf8 != working->symlink_target_utf8
                : is_link(committed) || is_link(working))) symlink_changes.insert(object_id);
        if (new_type) drec_changes.insert(object_id);
    }
    // Made longer and back again without a write: only its record is new, not its contents.
    if (compact_plain_layout) std::erase_if(content_changes, [&](auto id) {
        const auto original = committed_inodes_.find(id);
        const auto current = working_inodes_.find(id);
        const auto& changes = pending_mutations_.WithObject(id);
        const bool same = original != committed_inodes_.end() && current != working_inodes_.end() && !changes.empty() &&
            original->second.logical_size == current->second.logical_size &&
            original->second.allocation_size == current->second.allocation_size &&
            !pending_written_ranges_.contains(id) && !IsCommittedNativeSparseFile(id) &&
            std::all_of(changes.begin(), changes.end(), [&](auto index) {
                const auto& change = pending_mutations_[index];
                return change.operation == MutationOperation::SetInodeMetadata ||
                    (change.operation == MutationOperation::SetFileSize && change.length >= original->second.logical_size); });
        if (same) inode_changes.insert(id);
        return same; });

    using AttributeKey = std::pair<std::uint64_t, std::string>;
    std::map<AttributeKey, std::optional<AppleXattrRecord>> attribute_changes;
    std::map<std::uint64_t, CompressionRewrite> compression_rewrites;
    std::map<std::uint64_t, CommittedFileReadPlan> compression_sources;
    for (const auto& mutation : pending_mutations_)
    {
        if (mutation.operation != MutationOperation::RewriteCompressedContent) continue;
        MutationRequest validated;
        CompressionRewrite proof;
        if (!PrepareCompressionRewrite(mutation.path, validated) ||
            mutation.inline_payload != validated.inline_payload ||
            !DecodeCompressionRewrite(mutation.inline_payload, proof) ||
            !working_inodes_.contains(proof.object) ||
            working_inodes_.at(proof.object).node_type != NodeType::RegularFile ||
            working_inodes_.at(proof.object).logical_size > CompressionRewrite::MaxLogicalBytes ||
            !compression_rewrites.emplace(proof.object, proof).second)
            return fail(CommitStatus::InvariantFailed, "apple-compression-source-stale", L"CompressionRewriteSourceMismatch");
        compression_sources.emplace(proof.object, *SnapshotCommittedFileReadPlan(CanonicalPathKeyFromPath(mutation.path)));
        attribute_changes[{proof.object, "com.apple.decmpfs"}] = std::nullopt;
        if (CompressionRewrite::UsesResourceFork(proof.type))
            attribute_changes[{proof.object, "com.apple.ResourceFork"}] = std::nullopt;
        content_changes.insert(proof.object);
        inode_changes.insert(proof.object);
    }
    const auto compression_owned = [&](const AppleXattrRecord& attribute) {
        const auto found = compression_rewrites.find(attribute.object_id);
        return found != compression_rewrites.end() &&
            (attribute.name_utf8 == "com.apple.decmpfs" ||
                (CompressionRewrite::UsesResourceFork(found->second.type) && attribute.name_utf8 == "com.apple.ResourceFork"));
    };
    const auto independent_attribute = [&](const AppleXattrRecord& attribute, bool deleted = false) {
        if (IsContentIndependentAttributeForOwner(attribute, deleted)) return true;
        const auto found = compression_rewrites.find(attribute.object_id);
        return found != compression_rewrites.end() && !CompressionRewrite::UsesResourceFork(found->second.type) &&
            attribute.name_utf8 == "com.apple.ResourceFork";
    };
    for (const auto& mutation : pending_mutations_)
    {
        if (mutation.operation != MutationOperation::SetExtendedAttribute &&
            mutation.operation != MutationOperation::RemoveExtendedAttribute) continue;
        if (!working_inodes_.contains(mutation.object_id)) continue;
        std::string name;
        if (mutation.object_id == 0 || !WideToUtf8Strict(mutation.secondary_path, name))
            return fail(CommitStatus::InvariantFailed,
                "apple-xattr-identity-invalid", L"AppleCommitXattrIdentityInvalid");
        const AttributeKey key{mutation.object_id, name};
        if (mutation.operation == MutationOperation::SetExtendedAttribute)
            attribute_changes[key] = AppleXattrRecord{mutation.object_id, name,
                kAppleXattrDataEmbedded, mutation.inline_payload};
        else
            attribute_changes[key] = std::nullopt;
        inode_changes.insert(mutation.object_id);
    }

    for (const auto& [key, attribute] : attribute_changes)
    {
        if (key.second == "com.apple.ResourceFork" && !IsResourceForkOwnerSupported(key.first) &&
            !compression_rewrites.contains(key.first))
            return fail(CommitStatus::InvariantFailed,
                "apple-fork-owner-unsupported", L"AppleCommitResourceForkOwnerUnsupported");
        if (attribute && content_changes.contains(key.first) &&
            !IsContentIndependentAttributeForOwner(*attribute))
            return fail(CommitStatus::InvariantFailed,
                "apple-content-record-unsupported",
                L"AppleCommitContentExtendedRecordsUnsupported",
                std::to_wstring(key.first));
    }

    for (const auto object_id : *touched)
    {
        const auto committed = committed_links.find(object_id);
        const auto working = working_links.find(object_id);
        if (committed == committed_links.end() && working == working_links.end()) continue;
        const auto same_link_set = committed != committed_links.end() &&
            working != working_links.end() &&
            committed->second.size() == working->second.size() &&
            std::equal(
                committed->second.begin(), committed->second.end(),
                working->second.begin(), working->second.end(),
                [](const auto& left, const auto& right)
                {
                    return SameDirectoryLink(left, right);
                });
        if (same_link_set)
        {
            continue;
        }
        drec_changes.insert(object_id);
        inode_changes.insert(object_id);
        if (committed != committed_links.end())
        {
            for (const auto& link : committed->second)
            {
                inode_changes.insert(link.parent_object_id);
            }
        }
        if (working != working_links.end())
        {
            for (const auto& link : working->second)
            {
                inode_changes.insert(link.parent_object_id);
            }
        }
    }
    for (const auto object_id : content_changes)
    {
        const auto original = committed_inodes_.find(object_id);
        const auto working = working_inodes_.find(object_id);
        if (!compression_rewrites.contains(object_id) && ((original != committed_inodes_.end() &&
                (original->second.bsd_flags & kAppleBsdCompressedFlag) != 0) ||
            (working != working_inodes_.end() &&
                (working->second.bsd_flags & kAppleBsdCompressedFlag) != 0)))
            return fail(CommitStatus::InvariantFailed,
                "apple-content-record-unsupported", L"AppleCommitContentExtendedRecordsUnsupported",
                std::to_wstring(object_id));
        inode_changes.insert(object_id);
    }

    std::vector<catalog::BtreeRecord> filesystem_records;
    // Explicit resets delimit inclusive phases without changing existing return paths.
    std::optional<ScopedPerfTimer> apple_phase_perf;
    apple_phase_perf.emplace(apple_filesystem_tree_read_perf_);
    // An ordinary volume needs only the records of the objects that change, and the planner then
    // rewrites only their tree nodes. A ticket's publication belongs to the way it was planned.
    only_changed_objects = only_changed_objects && compact_plain_layout && (!prepared || prepared->only_changed_objects) &&
        !LegacyRecordLayoutScope::Active() &&
        std::none_of(pending_mutations_.begin(), pending_mutations_.end(), [](const auto& mutation) {
            return mutation.operation == MutationOperation::RenameVolume || mutation.operation == MutationOperation::SetVolumeQuotaReserve;
        });
    std::vector<catalog::BtreeRecord> changed_references;
    if (only_changed_objects)
    {
        std::set<std::uint64_t> objects(inode_changes.begin(), inode_changes.end());
        if (objects.empty()) objects.insert(RootDirectoryObjectId()); // the planner needs a record to write again
        for (const auto& [key, _] : attribute_changes) objects.insert(key.first);
        for (const auto id : inode_changes)
            if (const auto inode = committed_inodes_.find(id); inode != committed_inodes_.end() && inode->second.private_id)
                objects.insert(inode->second.private_id);
        std::vector<catalog::BtreeRecord> entries;
        for (const auto id : drec_changes)
            if (const auto links = committed_links.find(id); links != committed_links.end())
                for (const auto& link : links->second)
                {
                    AppleDirectoryRecord entry;
                    entry.parent_id = link.parent_object_id;
                    entry.file_id = id;
                    entry.name_utf8 = link.entry_name_utf8;
                    entries.emplace_back();
                    if (entry.name_utf8.empty() ||
                        !EncodeAppleDirectoryRecord(entry, name_policy, entries.back(), apple_error)) only_changed_objects = false;
                }
        only_changed_objects = only_changed_objects && ReadPlainVolumeObjects(source, checkpoint, context_.volume_object_id,
            objects, entries, filesystem_records, changed_references, apple_error);
        apple_error.clear();
    }
    if (!only_changed_objects && !read_tree(volume.root_tree, volume.superblock.omap_oid,
            filesystem_records, apple_error))
    {
        return fail(CommitStatus::InvariantFailed,
            "apple-filesystem-read-failed", L"AppleCommitFilesystemReadFailed",
            WidenAppleError(apple_error));
    }
    apple_phase_perf.reset();
    apple_phase_perf.emplace(apple_record_preparation_perf_);
    if (!only_changed_objects && volume.file_extent_tree.has_value())
    {
        std::vector<catalog::BtreeRecord> file_extent_records;
        if (!read_tree(volume.file_extent_tree.value(), 0,
                file_extent_records, apple_error))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-file-extent-tree-read-failed",
                L"AppleCommitFileExtentTreeReadFailed",
                WidenAppleError(apple_error));
        }
        if (!file_extent_records.empty())
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-file-extent-tree-unsupported",
                L"AppleCommitFileExtentTreeUnsupported");
        }
    }

    std::unordered_map<std::uint64_t, AppleInodeRecord> raw_inodes;
    std::unordered_map<std::uint64_t, std::vector<AppleDirectoryRecord>> raw_drecs_by_child;
    std::unordered_map<std::uint64_t, std::vector<AppleSiblingLinkRecord>> raw_sibling_links_by_inode;
    std::unordered_map<std::uint64_t, AppleSiblingMapRecord> raw_sibling_maps;
    std::unordered_map<std::uint64_t, std::vector<AppleFileExtentRecord>> raw_extents;
    std::unordered_map<std::uint64_t, std::size_t> raw_private_owners;
    std::unordered_map<std::uint64_t, std::uint32_t> raw_stream_references;
    for (const auto& record : filesystem_records)
    {
        std::uint64_t object_id = 0;
        std::uint64_t record_type = 0;
        if (!ParseAppleFsKey(record, object_id, record_type))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-record-key-invalid", L"AppleCommitRecordKeyInvalid");
        }
        if (record_type == kAppleFsRecordTypeInode)
        {
            AppleInodeRecord inode;
            if (!DecodeAppleInodeRecord(record, inode) ||
                !raw_inodes.emplace(inode.object_id, std::move(inode)).second)
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-inode-record-invalid",
                    L"AppleCommitInodeRecordInvalid");
            }
            ++raw_private_owners[raw_inodes.at(object_id).private_id];
        }
        else if (record_type == kAppleFsRecordTypeDirectory)
        {
            AppleDirectoryRecord directory;
            if (!DecodeAppleDirectoryRecord(record, name_policy, directory))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-record-invalid",
                    L"AppleCommitDirectoryRecordInvalid");
            }
            raw_drecs_by_child[directory.file_id].push_back(std::move(directory));
        }
        else if (record_type == kAppleFsRecordTypeFileExtent)
        {
            AppleFileExtentRecord extent;
            if (!DecodeAppleFileExtentRecord(record, extent, block_size))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-file-extent-record-invalid",
                    L"AppleCommitFileExtentRecordInvalid");
            }
            raw_extents[extent.object_id].push_back(std::move(extent));
        }
        else if (record_type == kAppleFsRecordTypeDstreamId)
        {
            AppleDataStreamIdRecord stream;
            if (!DecodeAppleDataStreamIdRecord(record, stream, apple_error) ||
                !raw_stream_references.emplace(stream.object_id, stream.reference_count).second)
                return fail(CommitStatus::InvariantFailed,
                    "apple-data-stream-invalid", L"AppleCommitDataStreamInvalid");
        }
        else if (record_type == kAppleFsRecordTypeSiblingLink)
        {
            AppleSiblingLinkRecord sibling;
            if (!ApfsExtendedRecordCodec::DecodeSiblingLink(record, sibling, apple_error))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-sibling-link-invalid", L"AppleCommitSiblingLinkInvalid",
                    WidenAppleError(apple_error));
            }
            raw_sibling_links_by_inode[sibling.inode_id].push_back(std::move(sibling));
        }
        else if (record_type == kAppleFsRecordTypeSiblingMap)
        {
            AppleSiblingMapRecord sibling_map;
            if (!ApfsExtendedRecordCodec::DecodeSiblingMap(record, sibling_map, apple_error) ||
                !raw_sibling_maps.emplace(sibling_map.sibling_id, sibling_map).second)
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-sibling-map-invalid", L"AppleCommitSiblingMapInvalid",
                    WidenAppleError(apple_error));
            }
        }
    }

    std::unordered_set<std::uint64_t> raw_sibling_ids;
    raw_sibling_ids.reserve(raw_sibling_maps.size());
    for (const auto& [inode_id, links] : raw_sibling_links_by_inode)
    {
        for (const auto& link : links)
        {
            const auto map = raw_sibling_maps.find(link.sibling_id);
            if (link.inode_id != inode_id ||
                map == raw_sibling_maps.end() ||
                map->second.file_id != inode_id ||
                !raw_sibling_ids.insert(link.sibling_id).second)
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-sibling-pair-invalid", L"AppleCommitSiblingPairInvalid");
            }
        }
    }
    if (raw_sibling_ids.size() != raw_sibling_maps.size())
    {
        return fail(CommitStatus::InvariantFailed,
            "apple-sibling-map-orphaned", L"AppleCommitSiblingMapOrphaned");
    }

    for (const auto object_id : inode_changes)
    {
        if (committed_inodes_.contains(object_id) &&
            !raw_inodes.contains(object_id))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-raw-inode-missing", L"AppleCommitRawInodeMissing",
                std::to_wstring(object_id));
        }
    }

    // Only writes and canonical content-time patches on those same existing
    // inodes may retain committed ordinary extents. Inspect saved mutations:
    // metadata staging can clear the write-compaction index, and compaction
    // retains only the latest write while dirty ranges retain every write.
    // Index by stable private ID; paths (including aliases) are payload hints,
    // never evidence that an old extent belongs to the pending writer.
    std::unordered_map<std::uint64_t, std::vector<PreparedPayloadRange>> partial_rewrites;
    std::unordered_set<std::uint64_t> block_partial_rewrites;
    std::unordered_set<std::uint64_t> sparse_rewrites;
    for (const auto id : content_changes)
        if (working_inodes_.contains(id) && working_inodes_.at(id).node_type == NodeType::RegularFile &&
            IsCommittedNativeSparseFile(id)) sparse_rewrites.insert(id);
    // Explicit allocation requests retain their existing full-reservation semantics.
    for (const auto& mutation : pending_mutations_)
        if (mutation.operation == MutationOperation::SetAllocationSize)
            sparse_rewrites.erase(mutation.object_id);
    bool write_only_batch = !pending_mutations_.empty() && !content_changes.empty() &&
        deleted_objects.empty() && drec_changes.empty() && symlink_changes.empty() &&
        attribute_changes.empty();
    std::unordered_set<std::uint64_t> written_objects;
    for (const auto& mutation : pending_mutations_)
    {
        const auto* next = LookupWorkingInodeByCanonicalPathKeyView(
            CanonicalPathKeyFromNormalizedPath(NormalizePath(mutation.path)));
        if (!next || !content_changes.contains(next->object_id) ||
            !committed_inodes_.contains(next->object_id) || next->xid != checkpoint_xid_ + 1 ||
            ((mutation.object_id != 0 || mutation.generation != 0) &&
                (mutation.object_id != next->object_id || mutation.generation != next->xid)))
        {
            write_only_batch = false;
            break;
        }
        const auto object_id = next->object_id;
        if (mutation.operation == MutationOperation::SetInodeMetadata)
        {
            if (mutation.object_id != object_id || mutation.generation != next->xid ||
                !IsCanonicalContentTimeMutation(mutation))
            {
                write_only_batch = false;
                break;
            }
            continue;
        }
        const auto prior = committed_inodes_.find(object_id);
        const auto ranges = pending_written_ranges_.find(object_id);
        if (mutation.operation != MutationOperation::Write || mutation.length == 0 ||
            prior == committed_inodes_.end() || mutation.offset > prior->second.logical_size ||
            mutation.length > prior->second.logical_size - mutation.offset ||
            ranges == pending_written_ranges_.end() ||
            !std::any_of(ranges->second.begin(), ranges->second.end(), [&](const auto& range) {
                return range.offset <= mutation.offset && mutation.offset - range.offset < range.bytes &&
                    mutation.length <= range.bytes - (mutation.offset - range.offset);
            }))
        {
            write_only_batch = false;
            break;
        }
        written_objects.insert(object_id);
    }
    const bool sparse_batch = !sparse_rewrites.empty();
    write_only_batch = sparse_batch || (write_only_batch && written_objects.size() == content_changes.size());
    // The current layout decides file by file: one that was only written to,
    // also past its old end, keeps every block it already has, whatever else
    // is saved with it. An older publication keeps the all-or-nothing rule.
    const bool by_file = compact_plain_layout && !sparse_batch;
    std::unordered_set<std::uint64_t> plain_writes;
    if (by_file)
    {
        written_objects.clear();
        std::unordered_set<std::uint64_t> other_attributes;
        for (const auto& [key, _] : attribute_changes) other_attributes.insert(key.first);
        for (const auto id : content_changes)
            if (committed_inodes_.contains(id) && working_inodes_.contains(id) && !drec_changes.contains(id) &&
                !symlink_changes.contains(id) && !compression_rewrites.contains(id) &&
                !other_attributes.contains(id))
                plain_writes.insert(id);
        const bool names_moved = std::any_of(pending_mutations_.begin(), pending_mutations_.end(), [](const auto& mutation) {
            return mutation.operation == MutationOperation::Rename || mutation.operation == MutationOperation::Delete; });
        for (const auto& mutation : pending_mutations_)
        {
            auto id = mutation.object_id;
            if (id == 0 && !names_moved)
                if (const auto* found = LookupWorkingInodeByCanonicalPathKeyView(CanonicalPathKeyFromNormalizedPath(NormalizePath(mutation.path))))
                    id = found->object_id;
            if (id == 0) { plain_writes.clear(); break; } // A change that belongs to no known file proves nothing.
            if (!plain_writes.contains(id) || mutation.operation == MutationOperation::SetInodeMetadata ||
                mutation.operation == MutationOperation::SetBasicInfo) continue;
            const auto& next = working_inodes_.at(id);
            // Made longer, or never shorter than what is saved: every block it has stays.
            if (mutation.operation == MutationOperation::SetFileSize &&
                mutation.length >= committed_inodes_.at(id).logical_size) continue;
            const auto ranges = pending_written_ranges_.find(id);
            if (mutation.operation != MutationOperation::Write || mutation.length == 0 || next.xid != checkpoint_xid_ + 1 ||
                (mutation.generation != 0 && mutation.generation != next.xid) || mutation.offset > next.logical_size ||
                mutation.length > next.logical_size - mutation.offset || ranges == pending_written_ranges_.end() ||
                std::none_of(ranges->second.begin(), ranges->second.end(), [&](const auto& range) {
                    return range.offset <= mutation.offset && mutation.offset - range.offset < range.bytes &&
                        mutation.length <= range.bytes - (mutation.offset - range.offset); }))
                plain_writes.erase(id);
            else written_objects.insert(id);
        }
        std::erase_if(plain_writes, [&](auto id) { return !written_objects.contains(id); });
        write_only_batch = !plain_writes.empty();
    }
    const auto grew = [&](const InodeRecord& prior, const InodeRecord& next) {
        return by_file && next.logical_size > prior.logical_size && prior.allocation_size && next.allocation_size &&
            *next.allocation_size == (std::max)(*prior.allocation_size, AlignExtentBytes(next.logical_size)); };
    if (write_only_batch)
    {
        for (const auto object_id : content_changes)
        {
            if (sparse_batch && !sparse_rewrites.contains(object_id)) continue;
            if (by_file && !plain_writes.contains(object_id)) continue;
            const auto prior = committed_inodes_.find(object_id);
            const auto next = working_inodes_.find(object_id);
            const auto raw = raw_inodes.find(object_id);
            const auto ranges = pending_written_ranges_.find(object_id);
            if (sparse_rewrites.contains(object_id))
            {
                const auto* stream = raw == raw_inodes.end() ? nullptr :
                    FindAppleExtendedField(raw->second.extended_fields, kAppleInodeDataStreamField);
                if (prior == committed_inodes_.end() || next == working_inodes_.end() ||
                    !stream || stream->data.size() != 40 || block_size == 0 ||
                    prior->second.private_id != object_id || next->second.private_id != object_id ||
                    raw->second.private_id != object_id || raw_private_owners[object_id] != 1 ||
                    (raw_stream_references[object_id] != 1 &&
                        !(raw_stream_references[object_id] == 0 && prior->second.allocation_size == 0)) ||
                    catalog::ReadU64LE(stream->data, 0) != prior->second.logical_size ||
                    catalog::ReadU64LE(stream->data, 8) != prior->second.allocation_size ||
                    catalog::ReadU64LE(stream->data, 16).value_or(1) != 0 ||
                    HasUnsupportedContentTransform(object_id))
                    return fail(CommitStatus::InvariantFailed, "apple-sparse-owner-invalid", L"NativeSparseOwnerInvalid");
                auto& extents = raw_extents[object_id];
                std::sort(extents.begin(), extents.end(), [](const auto& a, const auto& b) {
                    return a.logical_address < b.logical_address;
                });
                std::uint64_t end = 0, physical_bytes = 0;
                const auto limit = AlignExtentBytes(prior->second.logical_size);
                if (!limit && prior->second.logical_size)
                    return fail(CommitStatus::InvariantFailed, "apple-sparse-size-invalid", L"NativeSparseSizeInvalid");
                for (const auto& extent : extents)
                {
                    if (extent.object_id != object_id || extent.logical_address < end ||
                        extent.logical_address % block_size || !extent.length_bytes || extent.length_bytes % block_size ||
                        extent.logical_address > limit || extent.length_bytes > limit - extent.logical_address ||
                        extent.crypto_id || extent.physical_block >= checkpoint.container.superblock.block_count ||
                        (extent.physical_block && extent.length_bytes / block_size >
                            checkpoint.container.superblock.block_count - extent.physical_block))
                        return fail(CommitStatus::InvariantFailed, "apple-sparse-extent-invalid", L"NativeSparseExtentInvalid");
                    end = extent.logical_address + extent.length_bytes;
                    if (extent.physical_block) physical_bytes += extent.length_bytes;
                }
                if (physical_bytes != prior->second.allocation_size)
                    return fail(CommitStatus::InvariantFailed, "apple-sparse-allocation-invalid", L"NativeSparseAllocationInvalid");
                auto& selected = partial_rewrites[object_id];
                if (ranges != pending_written_ranges_.end()) for (const auto& range : ranges->second)
                {
                    if (!range.bytes || range.offset > next->second.logical_size ||
                        range.bytes > next->second.logical_size - range.offset)
                        return fail(CommitStatus::InvariantFailed, "apple-sparse-range-invalid", L"NativeSparseRangeInvalid");
                    const auto begin = range.offset / block_size * block_size;
                    const auto finish = AlignExtentBytes(range.offset + range.bytes);
                    if (!selected.empty() && begin <= selected.back().offset + selected.back().bytes)
                        selected.back().bytes = (std::max)(finish, selected.back().offset + selected.back().bytes) - selected.back().offset;
                    else selected.push_back({begin, finish - begin});
                }
                const auto expected = NativeSparseWriteAllocation(object_id, 0, 0);
                if (!expected || expected != next->second.allocation_size)
                    return fail(CommitStatus::InvariantFailed, "apple-sparse-allocation-invalid", L"NativeSparseAllocationInvalid");
                continue;
            }
            const auto keeps_its_blocks = [&]() -> bool
            {
                if (prior == committed_inodes_.end() || next == working_inodes_.end() ||
                    raw == raw_inodes.end() || ranges == pending_written_ranges_.end() || ranges->second.empty() ||
                    prior->second.node_type != NodeType::RegularFile || next->second.node_type != NodeType::RegularFile ||
                    prior->second.private_id != object_id || next->second.private_id != object_id ||
                    raw->second.private_id != object_id || raw_private_owners[object_id] != 1 ||
                    raw_stream_references[object_id] != 1 ||
                    !prior->second.allocation_size || (!grew(prior->second, next->second) &&
                        (prior->second.allocation_size != next->second.allocation_size || prior->second.logical_size != next->second.logical_size)) ||
                    ((prior->second.bsd_flags | next->second.bsd_flags) & kAppleBsdCompressedFlag) != 0 ||
                    LookupCommittedExtendedAttribute(object_id, "com.apple.decmpfs"))
                {
                    return false;
                }
                const auto allocation = *prior->second.allocation_size;
                const auto* stream = FindAppleExtendedField(raw->second.extended_fields, kAppleInodeDataStreamField);
                auto extents = raw_extents.find(object_id);
                if (allocation == 0 || block_size == 0 || allocation % block_size != 0 ||
                    allocation < prior->second.logical_size || !stream || stream->data.size() < 40 ||
                    catalog::ReadU64LE(stream->data, 0).value_or(UINT64_MAX) != prior->second.logical_size ||
                    catalog::ReadU64LE(stream->data, 8).value_or(UINT64_MAX) != allocation ||
                    catalog::ReadU64LE(stream->data, 16).value_or(1) != 0 ||
                    extents == raw_extents.end())
                {
                    return false;
                }
                std::uint64_t range_end = 0;
                for (const auto& range : ranges->second)
                {
                    if (range.bytes == 0 || range.offset < range_end || range.offset > next->second.logical_size ||
                        range.bytes > next->second.logical_size - range.offset)
                    {
                        return false;
                    }
                    range_end = range.offset + range.bytes;
                }
                std::sort(extents->second.begin(), extents->second.end(), [](const auto& a, const auto& b) {
                    return a.logical_address < b.logical_address;
                });
                std::uint64_t covered = 0;
                std::size_t range_index = 0;
                auto& replaced = partial_rewrites[object_id];
                for (const auto& extent : extents->second)
                {
                    if (extent.object_id != object_id || extent.logical_address != covered ||
                        extent.logical_address % block_size != 0 || extent.length_bytes == 0 ||
                        extent.length_bytes % block_size != 0 || covered > allocation ||
                        extent.length_bytes > allocation - covered || extent.physical_block == 0 ||
                        extent.crypto_id != 0 || extent.physical_block >= checkpoint.container.superblock.block_count ||
                        extent.length_bytes / block_size > checkpoint.container.superblock.block_count - extent.physical_block)
                    {
                        return false;
                    }
                    covered += extent.length_bytes;
                    while (range_index < ranges->second.size() &&
                        ranges->second[range_index].offset + ranges->second[range_index].bytes <= extent.logical_address)
                        ++range_index;
                    if (range_index < ranges->second.size() && ranges->second[range_index].offset < covered)
                        replaced.push_back({extent.logical_address, extent.length_bytes});
                }
                return covered == allocation && (!replaced.empty() || grew(prior->second, next->second));
            };
            if (!keeps_its_blocks())
            {
                partial_rewrites.erase(object_id);
                if (by_file) continue;
                write_only_batch = false;
                break;
            }
        }
    }
    if (write_only_batch)
    {
        // A private dstream ID alone does not rule out a partially cloned file.
        // Check every old extent against the committed physical reference tree,
        // including the extents we intend to retain. This is an eligibility
        // veto only; the planner still owns release/refcount/allocation authority.
        std::vector<catalog::BtreeRecord> reference_records;
        std::map<std::uint64_t, ApplePhysicalExtentRecord> references;
        if (only_changed_objects) reference_records = changed_references;
        else if (!volume.extentref_tree || !read_tree(*volume.extentref_tree, 0, reference_records, apple_error))
            write_only_batch = false;
        for (const auto& record : reference_records)
        {
            ApplePhysicalExtentRecord reference;
            if (!DecodeApplePhysicalExtentRecord(record, reference, apple_error) ||
                !references.emplace(reference.physical_block, reference).second)
            {
                write_only_batch = false;
                break;
            }
        }
        if (!sparse_rewrites.empty())
        {
            std::uint64_t end = 0;
            for (const auto& [physical, reference] : references)
            {
                if (!physical || physical < end || physical >= checkpoint.container.superblock.block_count ||
                    !reference.block_count || reference.block_count > checkpoint.container.superblock.block_count - physical)
                {
                    write_only_batch = false;
                    break;
                }
                end = physical + reference.block_count;
            }
        }
        if (write_only_batch)
        {
            for (auto selected = partial_rewrites.begin(); selected != partial_rewrites.end();)
            {
                const auto private_id = selected->first;
                for (const auto& extent : raw_extents.at(private_id))
                {
                    if (extent.physical_block == 0) continue;
                    auto physical = extent.physical_block;
                    const auto end = physical + extent.length_bytes / block_size;
                    auto reference = references.upper_bound(physical);
                    if (reference != references.begin()) --reference;
                    while (physical < end)
                    {
                        if (reference == references.end() || reference->first > physical ||
                            reference->second.block_count == 0 ||
                            reference->first >= checkpoint.container.superblock.block_count ||
                            reference->second.block_count > checkpoint.container.superblock.block_count - reference->first ||
                            reference->second.kind != kApplePhysicalExtentKindNew ||
                            reference->first + reference->second.block_count <= physical)
                        {
                            write_only_batch = false;
                            break;
                        }
                        if (reference->second.reference_count > 1)
                            block_partial_rewrites.insert(private_id);
                        physical = (std::min)(end, reference->first + reference->second.block_count);
                        ++reference;
                    }
                    if (!write_only_batch) break;
                }
                if (write_only_batch) ++selected;
                else if (by_file)
                {
                    block_partial_rewrites.erase(private_id);
                    selected = partial_rewrites.erase(selected);
                    write_only_batch = true;
                }
                else break;
            }
        }
    }
    if (!write_only_batch && !sparse_rewrites.empty())
        return fail(CommitStatus::InvariantFailed, "apple-sparse-transaction-unsupported", L"NativeSparseTransactionUnsupported");
    if (!write_only_batch)
    {
        partial_rewrites.clear();
        block_partial_rewrites.clear();
    }
    // Eligible ordinary extents need only the dirty blocks copied. The complete
    // old mapping and byte identity have already passed eligibility checks;
    // the planner independently proves every retained subrange and refcount.
    // Preserve the legacy selection when reconstructing an older publication.
    if (compact_plain_layout && write_only_batch)
        for (const auto& [object_id, ranges] : partial_rewrites)
            block_partial_rewrites.insert(object_id);
    for (const auto object_id : block_partial_rewrites)
    {
        if (sparse_rewrites.contains(object_id)) continue;
        auto& selected = partial_rewrites.at(object_id);
        selected.clear();
        std::vector<PreparedPayloadRange> changed;
        for (const auto& range : pending_written_ranges_.at(object_id)) changed.push_back({range.offset, range.bytes});
        const auto& prior = committed_inodes_.at(object_id);
        const auto& next = working_inodes_.at(object_id);
        // Everything after the old end is new, also what no write touched.
        if (grew(prior, next))
        {
            changed.push_back({prior.logical_size, next.logical_size - prior.logical_size});
            std::sort(changed.begin(), changed.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
        }
        for (const auto& range : changed)
        {
            const auto begin = range.offset / block_size * block_size;
            const auto finish = AlignExtentBytes(range.offset + range.bytes);
            if (!selected.empty() && begin <= selected.back().offset + selected.back().bytes)
                selected.back().bytes = (std::max)(finish, selected.back().offset + selected.back().bytes) - selected.back().offset;
            else selected.push_back({begin, finish - begin});
        }
    }

    std::unordered_set<std::uint64_t> rewritten_private_ids;
    for (const auto object_id : deleted_objects)
    {
        const auto raw = raw_inodes.find(object_id);
        if (raw != raw_inodes.end() && !committed_inodes_.at(object_id).is_directory)
        {
            rewritten_private_ids.insert(raw->second.private_id);
        }
    }
    for (const auto object_id : content_changes)
    {
        const auto raw = raw_inodes.find(object_id);
        if (raw != raw_inodes.end())
        {
            rewritten_private_ids.insert(raw->second.private_id);
        }
    }

    std::unordered_map<std::uint64_t, std::size_t> retained_attribute_owners;
    std::unordered_set<std::uint64_t> removed_attribute_streams;
    for (const auto& record : filesystem_records)
    {
        std::uint64_t object_id = 0, record_type = 0;
        (void)ParseAppleFsKey(record, object_id, record_type);
        if (record_type != kAppleFsRecordTypeXattr) continue;
        AppleXattrRecord attribute;
        if (!ApfsExtendedRecordCodec::DecodeXattr(record, attribute, apple_error))
            return fail(CommitStatus::InvariantFailed, "apple-xattr-record-invalid", L"AppleCommitXattrRecordInvalid");
        if ((attribute.flags & kAppleXattrDataStream) == 0) continue;
        const auto id = catalog::ReadU64LE(attribute.data, 0).value_or(0);
        if (deleted_objects.contains(object_id) || attribute_changes.contains({object_id, attribute.name_utf8}))
        {
            if (attribute.flags != kAppleXattrDataStream ||
                (!independent_attribute(attribute, true) && !compression_owned(attribute)) ||
                attribute.data.size() != kAppleXattrDataStreamBytes || id == 0 || !committed_attribute_stream_extents_.contains(id))
                return fail(CommitStatus::InvariantFailed, "apple-xattr-retirement-invalid", L"AppleCommitXattrRetirementInvalid");
            removed_attribute_streams.insert(id);
        }
        else ++retained_attribute_owners[id];
    }
    for (const auto id : removed_attribute_streams)
        if (!retained_attribute_owners.contains(id)) rewritten_private_ids.insert(id);

    for (const auto& record : filesystem_records)
    {
        std::uint64_t object_id = 0;
        std::uint64_t record_type = 0;
        (void)ParseAppleFsKey(record, object_id, record_type);
        const auto changed_content = content_changes.contains(object_id);
        bool is_symlink_target = false;
        bool is_embedded_attribute = false;
        bool is_content_independent_attribute = false;
        bool is_retired_external_attribute = false;
        bool is_rewritten_directory_entry = false;
        if (record_type == kAppleFsRecordTypeDirectory && deleted_objects.contains(object_id))
        {
            AppleDirectoryRecord directory;
            if (!DecodeAppleDirectoryRecord(record, name_policy, directory))
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-record-invalid", L"AppleCommitDirectoryRecordInvalid");
            is_rewritten_directory_entry = drec_changes.contains(directory.file_id);
        }
        if (record_type == kAppleFsRecordTypeXattr)
        {
            AppleXattrRecord xattr;
            if (!ApfsExtendedRecordCodec::DecodeXattr(record, xattr, apple_error))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-xattr-record-invalid",
                    L"AppleCommitXattrRecordInvalid",
                    WidenAppleError(apple_error));
            }
            if (deleted_objects.contains(object_id) && xattr.name_utf8 == "com.apple.ResourceFork" &&
                !IsContentIndependentAttributeForOwner(xattr, true))
                return fail(CommitStatus::InvariantFailed,
                    "apple-fork-retirement-unsupported", L"AppleCommitResourceForkOwnerUnsupported");
            is_symlink_target = xattr.name_utf8 == kAppleSymbolicLinkXattr;
            is_embedded_attribute = (xattr.flags & kAppleXattrDataEmbedded) != 0;
            is_content_independent_attribute = compression_owned(xattr) ||
                (xattr.flags == kAppleXattrDataEmbedded && independent_attribute(xattr));
            is_retired_external_attribute = deleted_objects.contains(object_id) &&
                xattr.flags == kAppleXattrDataStream && IsContentIndependentAttributeForOwner(xattr, true) &&
                xattr.data.size() == kAppleXattrDataStreamBytes &&
                removed_attribute_streams.contains(catalog::ReadU64LE(xattr.data, 0).value_or(0));
            const auto committed_owner = committed_inodes_.find(object_id);
            const auto working_owner = working_inodes_.find(object_id);
            if (changed_content && committed_owner != committed_inodes_.end() &&
                working_owner != working_inodes_.end() &&
                committed_owner->second.node_type == NodeType::RegularFile &&
                working_owner->second.node_type == NodeType::RegularFile &&
                !symlink_changes.contains(object_id) && xattr.flags == kAppleXattrDataStream &&
                independent_attribute(xattr) && xattr.data.size() == kAppleXattrDataStreamBytes)
            {
                // Retain only the exact descriptor whose complete extent and
                // reference ownership was validated by the committed reader.
                const auto original = LookupCommittedExtendedAttribute(object_id, xattr.name_utf8);
                const auto stream_id = catalog::ReadU64LE(xattr.data, 0).value_or(0);
                is_content_independent_attribute = original && original->flags == xattr.flags &&
                    original->data == xattr.data && stream_id != 0 &&
                    committed_attribute_stream_extents_.contains(stream_id);
            }
        }
        if (deleted_objects.contains(object_id) &&
            record_type != kAppleFsRecordTypeInode &&
            record_type != kAppleFsRecordTypeFileExtent &&
            record_type != kAppleFsRecordTypeDstreamId &&
            !is_embedded_attribute &&
            !is_retired_external_attribute &&
            !is_rewritten_directory_entry &&
            !(record_type == kAppleFsRecordTypeSiblingLink && drec_changes.contains(object_id)) &&
            !(is_symlink_target && symlink_changes.contains(object_id)))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-delete-record-unsupported",
                L"AppleCommitDeleteExtendedRecordsUnsupported",
                std::to_wstring(object_id));
        }
        if (changed_content &&
            ((record_type == kAppleFsRecordTypeXattr && !is_content_independent_attribute) ||
             record_type == kAppleFsRecordTypeCryptoState ||
             record_type == kAppleFsRecordTypeFileInfo) &&
            !(is_symlink_target && symlink_changes.contains(object_id) &&
              working_inodes_.contains(object_id) &&
              working_inodes_.at(object_id).node_type == NodeType::RegularFile &&
              working_inodes_.at(object_id).symlink_target_utf8.empty()))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-content-record-unsupported",
                L"AppleCommitContentExtendedRecordsUnsupported",
                std::to_wstring(object_id));
        }
        if (inode_changes.contains(object_id) &&
            record_type == kAppleFsRecordTypeDirectoryStats)
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-directory-stats-unsupported",
                L"AppleCommitDirectoryStatsUnsupported",
                std::to_wstring(object_id));
        }
    }

    std::vector<catalog::BtreeRecord> replacement_records;
    replacement_records.reserve(
        filesystem_records.size() + inode_changes.size() +
        drec_changes.size() + symlink_changes.size());
    AppleVolumeTransactionRequest request;
    request.volume_object_id = context_.volume_object_id;
    request.required_checkpoint_xids = required_checkpoint_xids;
    for (const auto& [id, proof] : compression_rewrites)
        request.compression_rewrites.push_back(proof);
    for (const auto& record : filesystem_records)
    {
        std::uint64_t object_id = 0;
        std::uint64_t record_type = 0;
        (void)ParseAppleFsKey(record, object_id, record_type);
        if (record_type == kAppleFsRecordTypeInode &&
            inode_changes.contains(object_id))
        {
            continue;
        }
        if (record_type == kAppleFsRecordTypeDirectory)
        {
            AppleDirectoryRecord directory;
            if (!DecodeAppleDirectoryRecord(record, name_policy, directory))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-record-invalid",
                    L"AppleCommitDirectoryRecordInvalid");
            }
            if (drec_changes.contains(directory.file_id))
            {
                continue;
            }
        }
        if (record_type == kAppleFsRecordTypeFileExtent &&
            rewritten_private_ids.contains(object_id))
        {
            AppleFileExtentRecord extent;
            if (!DecodeAppleFileExtentRecord(record, extent, block_size))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-file-extent-record-invalid",
                    L"AppleCommitFileExtentRecordInvalid");
            }
            if (sparse_rewrites.contains(object_id) || block_partial_rewrites.contains(object_id))
            {
                const auto old_end = extent.logical_address + extent.length_bytes;
                const auto retained_end = block_partial_rewrites.contains(object_id) && !sparse_rewrites.contains(object_id)
                    ? working_inodes_.at(object_id).allocation_size.value_or(0)
                    : AlignExtentBytes((std::min)(NativeSparseRetainedSize(object_id), working_inodes_.at(object_id).logical_size));
                const auto end = (std::min)(old_end, retained_end);
                auto cursor = (std::min)(extent.logical_address, end);
                if (extent.physical_block && old_end > (std::max)(extent.logical_address, end))
                    request.released_data_blocks.push_back({extent.physical_block +
                        ((std::max)(extent.logical_address, end) - extent.logical_address) / block_size,
                        (old_end - (std::max)(extent.logical_address, end)) / block_size});
                const auto retain = [&](std::uint64_t begin, std::uint64_t finish) {
                    if (begin == finish) return true;
                    auto fragment = extent;
                    fragment.logical_address = begin;
                    fragment.length_bytes = finish - begin;
                    if (fragment.physical_block) fragment.physical_block += (begin - extent.logical_address) / block_size;
                    catalog::BtreeRecord encoded;
                    if (!EncodeAppleFileExtentRecord(fragment, encoded, apple_error)) return false;
                    replacement_records.push_back(std::move(encoded));
                    return true;
                };
                const auto& selected = partial_rewrites.at(object_id);
                auto range = std::lower_bound(selected.begin(), selected.end(), cursor,
                    [](const auto& part, auto at) { return part.offset + part.bytes <= at; });
                for (; range != selected.end() && range->offset < end; ++range)
                {
                    const auto begin = (std::max)(cursor, range->offset);
                    const auto finish = (std::min)(end, range->offset + range->bytes);
                    if (!retain(cursor, begin))
                        return fail(CommitStatus::InvariantFailed, "apple-sparse-encode", L"NativeSparseExtentInvalid");
                    if (extent.physical_block && begin < finish)
                        request.released_data_blocks.push_back({extent.physical_block +
                            (begin - extent.logical_address) / block_size, (finish - begin) / block_size});
                    cursor = finish;
                }
                if (!retain(cursor, end))
                    return fail(CommitStatus::InvariantFailed, "apple-sparse-encode", L"NativeSparseExtentInvalid");
                continue;
            }
            if (const auto partial = partial_rewrites.find(object_id); partial != partial_rewrites.end())
            {
                const auto replaced = std::lower_bound(partial->second.begin(), partial->second.end(),
                    extent.logical_address, [](const auto& range, auto offset) { return range.offset < offset; });
                if (replaced == partial->second.end() || replaced->offset != extent.logical_address)
                {
                    // Retain the exact key/value bytes; the planner independently
                    // checks retention, physical ownership and the release set.
                    replacement_records.push_back(record);
                    continue;
                }
            }
            if (extent.physical_block != 0)
            {
                request.released_data_blocks.push_back({
                    extent.physical_block,
                    extent.length_bytes / block_size,
                });
            }
            continue;
        }
        if (record_type == kAppleFsRecordTypeDstreamId &&
            rewritten_private_ids.contains(object_id))
        {
            // Sparse resize can retain every extent without a data write. Keep
            // its exact stream identity for the planner's ownership validation.
            if (sparse_rewrites.contains(object_id)) replacement_records.push_back(record);
            // The transaction planner validates the old stream refcount and
            // either restores one private record for a rewrite or removes it
            // with the last private extent.
            continue;
        }
        if (record_type == kAppleFsRecordTypeSiblingLink)
        {
            AppleSiblingLinkRecord sibling;
            if (!ApfsExtendedRecordCodec::DecodeSiblingLink(record, sibling, apple_error))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-sibling-link-invalid", L"AppleCommitSiblingLinkInvalid",
                    WidenAppleError(apple_error));
            }
            if (drec_changes.contains(sibling.inode_id))
            {
                continue;
            }
        }
        if (record_type == kAppleFsRecordTypeSiblingMap)
        {
            AppleSiblingMapRecord sibling_map;
            if (!ApfsExtendedRecordCodec::DecodeSiblingMap(record, sibling_map, apple_error))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-sibling-map-invalid", L"AppleCommitSiblingMapInvalid",
                    WidenAppleError(apple_error));
            }
            if (drec_changes.contains(sibling_map.file_id))
            {
                continue;
            }
        }
        if (record_type == kAppleFsRecordTypeXattr)
        {
            AppleXattrRecord xattr;
            if (!ApfsExtendedRecordCodec::DecodeXattr(record, xattr, apple_error))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-xattr-record-invalid",
                    L"AppleCommitXattrRecordInvalid",
                    WidenAppleError(apple_error));
            }
            if (deleted_objects.contains(object_id) ||
                attribute_changes.contains({object_id, xattr.name_utf8}) ||
                (symlink_changes.contains(object_id) && xattr.name_utf8 == kAppleSymbolicLinkXattr))
            {
                continue;
            }
        }
        replacement_records.push_back(record);
    }

    auto next_attribute_id = next_generated_object_id_;
    for (const auto& [key, attribute] : attribute_changes)
    {
        if (!attribute) continue;
        auto serialized = *attribute;
        if (attribute->data.size() > kMaximumAppleEmbeddedXattrBytes)
        {
            if (!IsContentIndependentAttributeForOwner(*attribute) ||
                attribute->data.size() > WriteAheadLog::MaxExtendedAttributePayloadBytes ||
                next_attribute_id < volume.superblock.next_object_id || next_attribute_id == 0 ||
                next_attribute_id >= 0x0fffffffffffffffULL)
                return fail(CommitStatus::InvariantFailed,
                    "apple-xattr-allocation-invalid", L"AppleCommitXattrAllocationInvalid");
            const auto stream_id = next_attribute_id++;
            serialized.flags = kAppleXattrDataStream;
            serialized.data.assign(kAppleXattrDataStreamBytes, std::byte{0});
            WriteAppleFieldU64(serialized.data, 0, stream_id);
            WriteAppleFieldU64(serialized.data, 8, attribute->data.size());
            WriteAppleFieldU64(serialized.data, 16, AlignExtentBytes(attribute->data.size()));
            WriteAppleFieldU64(serialized.data, 32, attribute->data.size());
            AppleVolumeDataWrite data;
            data.file_private_id = stream_id;
            data.bytes = attribute->data;
            request.data_writes.push_back(std::move(data));
        }
        catalog::BtreeRecord encoded;
        if (!EncodeAppleXattrRecord(serialized, encoded, apple_error))
            return fail(CommitStatus::InvariantFailed,
                "apple-xattr-encode-failed", L"AppleCommitXattrEncodeFailed",
                WidenAppleError(apple_error));
        replacement_records.push_back(std::move(encoded));
    }

    std::unordered_map<std::uint64_t, std::uint64_t> final_private_ids;
    final_private_ids.reserve(inode_changes.size());
    std::uint64_t latest_modification_time = 0;
    for (const auto object_id : inode_changes)
    {
        const auto working = working_inodes_.find(object_id);
        if (working == working_inodes_.end())
        {
            continue;
        }
        const auto& projected = working->second;
        AppleInodeRecord inode;
        const auto existing = raw_inodes.find(object_id);
        if (existing != raw_inodes.end())
        {
            inode = existing->second;
            if (inode.write_generation !=
                std::numeric_limits<std::uint32_t>::max())
            {
                ++inode.write_generation;
            }
        }
        else
        {
            inode.object_id = object_id;
            inode.private_id = projected.private_id == 0
                ? object_id
                : projected.private_id;
            inode.write_generation = projected.write_generation == 0
                ? 1
                : projected.write_generation;
            inode.mode = static_cast<std::uint16_t>(
                AppleModeTypeForNode(projected.node_type) |
                (projected.node_type == NodeType::Directory ? 0755 : 0644));
        }
        inode.object_id = object_id;
        // The projection reports root as its own parent; the record keeps
        // Apple's ROOT_DIR_PARENT exactly as found on disk.
        if (object_id != RootDirectoryObjectId() || existing == raw_inodes.end())
            inode.parent_id = projected.parent_object_id;
        if (projected.private_id != 0)
        {
            inode.private_id = projected.private_id;
        }
        else if (inode.private_id == 0)
        {
            inode.private_id = object_id;
        }
        inode.internal_flags = projected.internal_flags;
        // Every xattr change rewrites its inode, so recomputing the flags from the xattrs as they
        // stand after this transaction keeps them true for new and changed files alike.
        const auto has_attribute = [&](const char* name) {
            const auto change = attribute_changes.find({object_id, std::string(name)});
            return change != attribute_changes.end() ? change->second.has_value() :
                LookupCommittedExtendedAttribute(object_id, name).has_value();
        };
        ApplyAppleInodeAttributeFlags(inode, has_attribute("com.apple.ResourceFork"),
            has_attribute("com.apple.system.Security"));
        inode.default_protection_class = projected.default_protection_class;
        inode.bsd_flags = projected.bsd_flags;
        inode.owner = projected.owner;
        inode.group = projected.group;
        inode.reserved_pad = projected.reserved_pad;
        if (projected.mode != 0)
        {
            inode.mode = projected.mode;
        }
        inode.mode = static_cast<std::uint16_t>(
            (inode.mode & ~kAppleModeTypeMask) |
            AppleModeTypeForNode(projected.node_type));
        if (projected.is_directory)
        {
            const auto children = working_child_count_by_parent_.find(object_id);
            const auto count = children == working_child_count_by_parent_.end() ? 0 : children->second;
            if (count > static_cast<std::size_t>(
                    std::numeric_limits<std::int32_t>::max()))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-count-overflow",
                    L"AppleCommitDirectoryCountOverflow");
            }
            inode.children_or_links = static_cast<std::int32_t>(count);
            RemoveAppleExtendedField(
                inode.extended_fields, kAppleInodeDataStreamField);
            // Directories must carry a zero size field: the projection
            // refuses any directory with nonzero uncompressed_size, so a
            // directory restored from a size-claiming symlink must not
            // retain the stale claim (flag or bytes). A nonzero working
            // size here is a writer bug, not cleanable input: fail closed
            // instead of silently normalizing. Independent review finding.
            if (projected.logical_size != 0)
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-size-nonzero",
                    L"AppleCommitDirectorySizeInvalid");
            }
            inode.uncompressed_size = 0;
            inode.internal_flags &= ~kAppleInodeHasUncompressedSize;
        }
        else
        {
            if (projected.link_count == 0 ||
                projected.link_count > static_cast<std::uint32_t>(
                    std::numeric_limits<std::int32_t>::max()))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-link-count-invalid", L"AppleCommitLinkCountInvalid");
            }
            inode.children_or_links = static_cast<std::int32_t>(projected.link_count);
            // Without this flag the field is padding: preserve existing bytes;
            // newly constructed inodes already have zero-initialized padding.
            if ((inode.internal_flags & kAppleInodeHasUncompressedSize) != 0)
                inode.uncompressed_size = projected.logical_size;
        }
        const auto committed = committed_inodes_.find(object_id);
        const auto* prior = committed == committed_inodes_.end() ? nullptr : &committed->second;
        // Windows exposes only 100 ns ticks. Keep the original nanoseconds for
        // untouched fields rather than rounding them on every metadata commit.
        const auto update_time = [&](std::uint64_t value, std::uint64_t old_value,
                                     std::uint64_t& raw_value)
        {
            if (prior == nullptr)
            {
                raw_value = WindowsFileTimeToAppleNanoseconds(value);
            }
            else if (value != 0 && value != old_value)
            {
                raw_value = WindowsFileTimeToAppleNanoseconds(value);
            }
        };
        update_time(projected.create_time_utc, prior ? prior->create_time_utc : 0, inode.create_time);
        update_time(projected.modification_time_utc, prior ? prior->modification_time_utc : 0,
            inode.modification_time);
        update_time(projected.change_time_utc, prior ? prior->change_time_utc : 0, inode.change_time);
        update_time(projected.access_time_utc, prior ? prior->access_time_utc : 0, inode.access_time);
        latest_modification_time =
            (std::max)(latest_modification_time, inode.modification_time);
        if (object_id != RootDirectoryObjectId())
        {
            std::string name_utf8 = projected.name_utf8;
            if (name_utf8.empty())
            {
                const auto encoded = ApfsNameCodec::EncodeWindowsName(projected.name);
                if (encoded.ok())
                {
                    name_utf8 = *encoded.value;
                }
            }
            if (name_utf8.empty())
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-name-invalid", L"AppleCommitNameInvalid");
            }
            auto* name_field = FindAppleExtendedField(
                inode.extended_fields, kAppleInodeNameField);
            if (name_field == nullptr)
            {
                inode.extended_fields.push_back(
                    AppleExtendedField{kAppleInodeNameField, 0, {}});
                name_field = &inode.extended_fields.back();
            }
            ApplyAppleXfieldFlags(*name_field);
            name_field->data.assign(
                reinterpret_cast<const std::byte*>(name_utf8.data()),
                reinterpret_cast<const std::byte*>(
                    name_utf8.data() + name_utf8.size()));
            name_field->data.push_back(std::byte{0});
        }
        if (projected.node_type != NodeType::RegularFile)
        {
            RemoveAppleExtendedField(
                inode.extended_fields, kAppleInodeDataStreamField);
        }
        else if (content_changes.contains(object_id))
        {
            auto* data_stream = FindAppleExtendedField(
                inode.extended_fields, kAppleInodeDataStreamField);
            if (data_stream == nullptr)
            {
                inode.extended_fields.push_back(
                    AppleExtendedField{kAppleInodeDataStreamField, 0,
                        std::vector<std::byte>(40, std::byte{0})});
                data_stream = &inode.extended_fields.back();
            }
            ApplyAppleXfieldFlags(*data_stream);
            if (data_stream->data.size() < 40)
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-data-stream-invalid",
                    L"AppleCommitDataStreamInvalid");
            }
            const auto allocated_bytes = projected.allocation_size.value_or(
                projected.logical_size == 0 ? 0 : AlignExtentBytes(projected.logical_size));
            WriteAppleFieldU64(data_stream->data, 0, projected.logical_size);
            WriteAppleFieldU64(data_stream->data, 8, allocated_bytes);
            if (sparse_rewrites.contains(object_id))
            {
                // Keep sparse identity even when truncation leaves no holes (including EOF zero).
                auto* sparse_bytes = FindAppleExtendedField(inode.extended_fields, kAppleInodeSparseBytesField);
                if (!sparse_bytes)
                {
                    inode.extended_fields.push_back({kAppleInodeSparseBytesField, 0, std::vector<std::byte>(8)});
                    sparse_bytes = &inode.extended_fields.back();
                }
                if (sparse_bytes->data.size() != 8)
                    return fail(CommitStatus::InvariantFailed, "apple-sparse-field-invalid", L"NativeSparseFieldInvalid");
                WriteAppleFieldU64(sparse_bytes->data, 0, AlignExtentBytes(projected.logical_size) - allocated_bytes);
            }
        }
        final_private_ids[object_id] = inode.private_id;
        catalog::BtreeRecord encoded;
        if (!EncodeAppleInodeRecord(inode, encoded, apple_error))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-inode-encode-failed", L"AppleCommitInodeEncodeFailed",
                WidenAppleError(apple_error));
        }
        replacement_records.push_back(std::move(encoded));
    }

    for (const auto object_id : symlink_changes)
    {
        const auto working = working_inodes_.find(object_id);
        if (working == working_inodes_.end() ||
            working->second.node_type != NodeType::SymbolicLink)
        {
            continue;
        }

        AppleXattrRecord target;
        target.object_id = object_id;
        target.name_utf8 = std::string(kAppleSymbolicLinkXattr);
        target.flags = kAppleXattrDataEmbedded;
        target.data.assign(
            reinterpret_cast<const std::byte*>(
                working->second.symlink_target_utf8.data()),
            reinterpret_cast<const std::byte*>(
                working->second.symlink_target_utf8.data() +
                working->second.symlink_target_utf8.size()));
        catalog::BtreeRecord encoded;
        if (!EncodeAppleXattrRecord(target, encoded, apple_error))
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-symlink-target-encode-failed",
                L"AppleCommitSymbolicLinkTargetEncodeFailed",
                WidenAppleError(apple_error));
        }
        replacement_records.push_back(std::move(encoded));
    }

    for (const auto object_id : drec_changes)
    {
        const auto working_link_set = working_links.find(object_id);
        if (working_link_set == working_links.end())
        {
            continue;
        }
        const auto working_inode = working_inodes_.find(object_id);
        if (working_inode == working_inodes_.end())
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-directory-child-missing",
                L"AppleCommitDirectoryChildMissing");
        }
        std::unordered_set<std::uint64_t> sibling_ids;
        for (const auto& working_link : working_link_set->second)
        {
            AppleDirectoryRecord directory;
            const auto raw_drecs = raw_drecs_by_child.find(object_id);
            if (raw_drecs != raw_drecs_by_child.end())
            {
                auto existing = std::find_if(
                    raw_drecs->second.begin(), raw_drecs->second.end(),
                    [&](const auto& candidate)
                    {
                        return candidate.parent_id == working_link.parent_object_id &&
                            candidate.name_utf8 == working_link.entry_name_utf8;
                    });
                if (existing == raw_drecs->second.end() && working_link.sibling_id != 0)
                {
                    const auto raw_siblings = raw_sibling_links_by_inode.find(object_id);
                    if (raw_siblings != raw_sibling_links_by_inode.end())
                    {
                        const auto old_sibling = std::find_if(
                            raw_siblings->second.begin(), raw_siblings->second.end(),
                            [&](const auto& candidate)
                            {
                                return candidate.sibling_id == working_link.sibling_id;
                            });
                        if (old_sibling != raw_siblings->second.end())
                        {
                            existing = std::find_if(
                                raw_drecs->second.begin(), raw_drecs->second.end(),
                                [&](const auto& candidate)
                                {
                                    return candidate.parent_id == old_sibling->parent_id &&
                                        candidate.name_utf8 == old_sibling->name_utf8;
                                });
                        }
                    }
                }
                if (existing == raw_drecs->second.end() && raw_drecs->second.size() == 1)
                {
                    existing = raw_drecs->second.begin();
                }
                if (existing != raw_drecs->second.end())
                {
                    directory = *existing;
                }
            }

            directory.parent_id = working_link.parent_object_id;
            directory.file_id = object_id;
            directory.name_utf8 = working_link.entry_name_utf8;
            if (directory.name_utf8.empty())
            {
                const auto encoded_name = ApfsNameCodec::EncodeWindowsName(
                    working_link.entry_name);
                if (encoded_name.ok())
                {
                    directory.name_utf8 = *encoded_name.value;
                }
            }
            if (directory.name_utf8.empty())
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-name-invalid",
                    L"AppleCommitDirectoryNameInvalid");
            }
            if (working_link.flags != 0)
            {
                directory.flags = working_link.flags;
            }
            directory.flags = static_cast<std::uint16_t>(
                (directory.flags & ~kAppleDirectoryTypeMask) |
                AppleDirectoryTypeForNode(working_inode->second.node_type));
            // Imported links carry DREC type flags even when their timestamp
            // is Unix epoch. Only newly created links need a fallback date.
            if (working_link.flags != 0 || working_link.date_added != 0)
            {
                directory.date_added = working_link.date_added;
            }
            else if (directory.date_added == 0)
            {
                directory.date_added = WindowsFileTimeToAppleNanoseconds(
                    working_inode->second.timestamp_utc);
            }
            const auto prior_inode = raw_inodes.find(object_id);
            if (working_inode->second.node_type == NodeType::RegularFile &&
                working_inode->second.link_count == 1 && prior_inode != raw_inodes.end() &&
                prior_inode->second.children_or_links > 1 && raw_sibling_links_by_inode.contains(object_id))
            {
                // The last name no longer has a sibling-link/map pair.
                RemoveAppleExtendedField(directory.extended_fields, 1);
            }
            catalog::BtreeRecord encoded;
            if (!EncodeAppleDirectoryRecord(
                    directory, name_policy, encoded, apple_error))
            {
                return fail(CommitStatus::InvariantFailed,
                    "apple-directory-encode-failed",
                    L"AppleCommitDirectoryEncodeFailed",
                    WidenAppleError(apple_error));
            }
            replacement_records.push_back(std::move(encoded));

            if (!working_inode->second.is_directory &&
                working_inode->second.link_count > 1)
            {
                if (working_link.sibling_id == 0 ||
                    !sibling_ids.insert(working_link.sibling_id).second)
                {
                    return fail(CommitStatus::InvariantFailed,
                        "apple-sibling-id-invalid", L"AppleCommitSiblingIdInvalid");
                }
                AppleSiblingLinkRecord sibling{
                    object_id,
                    working_link.sibling_id,
                    working_link.parent_object_id,
                    directory.name_utf8};
                if (!EncodeAppleSiblingLinkRecord(sibling, encoded, apple_error))
                {
                    return fail(CommitStatus::InvariantFailed,
                        "apple-sibling-link-encode-failed",
                        L"AppleCommitSiblingLinkEncodeFailed",
                        WidenAppleError(apple_error));
                }
                replacement_records.push_back(std::move(encoded));

                AppleSiblingMapRecord sibling_map{working_link.sibling_id, object_id};
                if (!EncodeAppleSiblingMapRecord(sibling_map, encoded, apple_error))
                {
                    return fail(CommitStatus::InvariantFailed,
                        "apple-sibling-map-encode-failed",
                        L"AppleCommitSiblingMapEncodeFailed",
                        WidenAppleError(apple_error));
                }
                replacement_records.push_back(std::move(encoded));
            }
        }
        if (!working_inode->second.is_directory &&
            working_inode->second.link_count != working_link_set->second.size())
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-link-count-mismatch", L"AppleCommitLinkCountMismatch");
        }
    }

    const bool geometry_only_capacity = capacity_only && compact_plain_layout && !out_prepared &&
        request.data_writes.empty();
    std::vector<std::uint64_t> capacity_payload_bytes;
    std::wstring unavailable_path;
    for (const auto object_id : content_changes)
    {
        const auto working = working_inodes_.find(object_id);
        if (working == working_inodes_.end() ||
            working->second.node_type != NodeType::RegularFile)
        {
            continue;
        }
        const auto size = working->second.logical_size;
        const auto allocated_size = working->second.allocation_size.value_or(size);
        if (allocated_size == 0 || (sparse_rewrites.contains(object_id) && partial_rewrites.at(object_id).empty())) continue;
        if ((!sparse_rewrites.contains(object_id) && allocated_size < size) || allocated_size > static_cast<std::uint64_t>(
                std::numeric_limits<std::size_t>::max()))
        {
            return fail(CommitStatus::PersistFailed,
                "apple-payload-too-large", L"AppleCommitPayloadTooLarge");
        }
        const auto identity = PayloadIdentity{
            object_id,
            working->second.xid == 0 ? object_id : working->second.xid,
        };
        const auto private_id = final_private_ids.find(object_id);
        if (private_id == final_private_ids.end() || private_id->second == 0)
        {
            return fail(CommitStatus::InvariantFailed,
                "apple-private-id-missing", L"AppleCommitPrivateIdMissing");
        }
        // Pad physical EOF and explicit reservations ourselves. A range provider
        // is asked for logical bytes only, in bounded block-aligned windows.
        if (block_size == 0 || allocated_size > UINT64_MAX - (block_size - 1))
            return fail(CommitStatus::PersistFailed,
                "apple-payload-too-large", L"AppleCommitPayloadTooLarge");
        const auto physical_size = (allocated_size + block_size - 1) / block_size * block_size;
        const auto chunk_bytes = (std::max<std::uint64_t>)(1, (1024ull * 1024ull) / block_size) * block_size;
        const bool range_provider_configured = !!file_payload_range_provider_;
        std::optional<std::vector<std::byte>> legacy_payload;
        if (!capacity_only && size != 0 && !range_provider_configured && !compression_rewrites.contains(object_id))
        {
            if (sparse_rewrites.contains(object_id) && size > 1024ull * 1024ull)
                return fail(CommitStatus::PersistFailed, "apple-sparse-range-provider-required", L"NativeSparseRangeProviderRequired");
            if (file_payload_provider_)
                legacy_payload = file_payload_provider_(working->second.full_path, size);
            // A malformed provider must not silently fabricate missing bytes.
            if (!legacy_payload || legacy_payload->size() != size)
                return fail(CommitStatus::PersistFailed,
                    "apple-payload-unavailable", L"AppleCommitPayloadUnavailable", working->second.full_path);
        }
        // Content that need not be looked at stays where it waits until the drive is written.
        const bool copies_later = only_changed_objects && !capacity_only && range_provider_configured &&
            !compression_rewrites.contains(object_id) && !sparse_rewrites.contains(object_id);
        const auto partial = partial_rewrites.find(private_id->second);
        const std::vector<PreparedPayloadRange> full_rewrite{{0, physical_size}};
        const auto& rewrite_ranges = partial == partial_rewrites.end() ? full_rewrite : partial->second;
        // Keep exact old-record selection above intact. Only payload acquisition
        // joins adjacent selected extents; the planner still allocates blocks.
        std::vector<PreparedPayloadRange> acquisition_ranges;
        for (const auto& range : rewrite_ranges)
        {
            if (!acquisition_ranges.empty() &&
                acquisition_ranges.back().offset + acquisition_ranges.back().bytes == range.offset)
                acquisition_ranges.back().bytes += range.bytes;
            else
                acquisition_ranges.push_back(range);
        }
        for (const auto& range : acquisition_ranges)
        {
            const auto end = range.offset + range.bytes; // Proven bounded by allocation above.
            for (auto offset = range.offset; offset < end;)
            {
                const auto count = (std::min)(chunk_bytes, end - offset);
                AppleVolumeDataWrite data;
                data.file_private_id = private_id->second;
                data.logical_address = offset;
                const auto logical_count = offset < size ? (std::min)(count, size - offset) : 0;
                if (copies_later)
                {
                    data.waiting_bytes = count;
                    data.read = [this, &unavailable_path, path = working->second.full_path, identity, offset, logical_count](std::uint64_t at, std::span<std::byte> to) {
                        const auto known = to.first(static_cast<std::size_t>((std::min<std::uint64_t>)(to.size(), logical_count - (std::min)(at, logical_count))));
                        std::fill(to.begin() + static_cast<std::ptrdiff_t>(known.size()), to.end(), std::byte{0});
                        std::unique_lock<std::mutex> store;
                        if (others_read_) store = std::unique_lock(*read_store_);
                        if (known.empty() || file_payload_range_provider_(path, identity, offset + at, known)) return true;
                        unavailable_path = path;
                        return false;
                    };
                    request.data_writes.push_back(std::move(data));
                    offset += count;
                    continue;
                }
                if (geometry_only_capacity) capacity_payload_bytes.push_back(count);
                else data.bytes.assign(static_cast<std::size_t>(count), std::byte{0});
                if (!capacity_only && logical_count != 0)
                {
                    if (compression_rewrites.contains(object_id))
                    {
                        std::vector<std::byte> decoded;
                        const auto& source_plan = compression_sources.at(object_id);
                        const auto source_count = offset < source_plan.logical_size
                            ? (std::min)(logical_count, source_plan.logical_size - offset) : 0;
                        if (!DecodeCommittedCompressionRange(source_plan, offset,
                                static_cast<std::size_t>(source_count), decoded) || decoded.size() != source_count)
                            return fail(CommitStatus::PersistFailed, "apple-compression-decode", L"CompressionRewriteDecodeFailed");
                        std::copy(decoded.begin(), decoded.end(), data.bytes.begin());
                        const auto dirty = pending_written_ranges_.find(object_id);
                        if (dirty != pending_written_ranges_.end()) for (const auto& part : dirty->second)
                        {
                            const auto begin = (std::max)(offset, part.offset);
                            const auto finish = (std::min)(offset + logical_count, part.offset + part.bytes);
                            if (begin >= finish) continue;
                            if (!range_provider_configured || !file_payload_range_provider_(working->second.full_path,
                                    identity, begin, std::span<std::byte>(data.bytes).subspan(
                                        static_cast<std::size_t>(begin-offset), static_cast<std::size_t>(finish-begin))))
                                return fail(CommitStatus::PersistFailed, "apple-payload-unavailable", L"AppleCommitPayloadUnavailable");
                        }
                    }
                    else if (range_provider_configured)
                    {
                        // Never bypass an identity-bound refusal with a path-only provider.
                        if (!file_payload_range_provider_(working->second.full_path, identity, offset,
                                std::span<std::byte>(data.bytes).first(static_cast<std::size_t>(logical_count))))
                            return fail(CommitStatus::PersistFailed,
                                "apple-payload-unavailable", L"AppleCommitPayloadUnavailable", working->second.full_path);
                    }
                    else
                    {
                        std::copy_n(legacy_payload->begin() + static_cast<std::ptrdiff_t>(offset),
                            static_cast<std::size_t>(logical_count), data.bytes.begin());
                    }
                }
                if (!geometry_only_capacity && sparse_rewrites.contains(object_id))
                {
                    const auto retained = NativeSparseRetainedSize(object_id);
                    const auto dirty = pending_written_ranges_.find(object_id);
                    for (auto at = (std::max)(offset, retained); at < offset + logical_count; ++at)
                    {
                        const bool written = dirty != pending_written_ranges_.end() &&
                            std::any_of(dirty->second.begin(), dirty->second.end(), [&](const auto& part) {
                                return at >= part.offset && at - part.offset < part.bytes;
                            });
                        if (!written) data.bytes[static_cast<std::size_t>(at - offset)] = std::byte{0};
                    }
                }
                request.data_writes.push_back(std::move(data));
                offset += count;
            }
        }
    }

    request.file_count_delta = file_count_delta;
    request.directory_count_delta = directory_count_delta;
    request.last_modification_time = latest_modification_time;
    request.filesystem_records = std::move(replacement_records);
    apple_phase_perf.reset();

    if (!capacity_only && !AllowCommitStage("before-apple-plan"))
    {
        return fail(CommitStatus::InvariantFailed,
            "apple-plan-stage-blocked",
            L"AppleCommitInterruptedBeforePlan");
    }
    AppleVolumeTransactionPlan plan;
    const bool volume_rename = pending_mutations_.size() == 1 &&
        (pending_mutations_.front().operation == MutationOperation::RenameVolume ||
         pending_mutations_.front().operation == MutationOperation::SetVolumeQuotaReserve);
    NativeVolumeRename rename;
    if (prepared && !prepared_owner_current())
        return fail(CommitStatus::InvariantFailed, "apple-prepared-owner-changed", L"ApplePreparedPlanOwnerChanged", {}, true);
    if (prepared && (!prepared->MatchesMutations(pending_mutations_) || !prepared->MatchesRequest(request)))
        return fail(CommitStatus::InvariantFailed, "apple-prepared-staging-changed", L"ApplePreparedPlanStagingChanged", {}, true);
    if (prepared && !device_->IsExclusiveWriteSourceObservationCurrent(prepared->source))
        return fail(CommitStatus::InvariantFailed, "apple-prepared-source-changed", L"ApplePreparedPlanSourceChanged", {}, true);
    const bool reuse_plan = prepared && !volume_rename &&
        PreparedAppleMetadataPlan::SamePins(prepared->request.required_checkpoint_xids, request.required_checkpoint_xids);
    if (reuse_plan) plan.commit.publication = std::move(prepared->publication);
    else apple_phase_perf.emplace(apple_transaction_planning_perf_);
    const auto plan_full = [&] { return volume_rename
        ? DecodeNativeVolumeMetadata(pending_mutations_.front().inline_payload, rename) &&
            PlanVolumeMetadataCheckpoint(source, checkpoint, rename, required_checkpoint_xids, plan, apple_error)
        : (compact_plain_layout ? PlanApplePlainCompactTransaction : PlanAppleVolumeTransaction)
            (source, checkpoint, request, plan, apple_error); };
    std::optional<std::uint64_t> capacity_preview_blocks;
    bool needs_every_record = false;
    const auto plan_capacity_or_full = [&] {
        if (only_changed_objects) {
            const std::span<const std::uint64_t> sizes(capacity_payload_bytes);
            const auto result = PlanPlainVolumeSave(source, checkpoint, request, filesystem_records, plan, apple_error,
                geometry_only_capacity ? &sizes : nullptr);
            needs_every_record = result == PlainVolumeSaveResult::Unsupported;
            return result == PlainVolumeSaveResult::Planned;
        }
        if (geometry_only_capacity && !volume_rename) {
            AppleVolumeCapacityPreview preview;
            const auto result = PreviewApplePlainCompactCapacity(source, checkpoint, request,
                capacity_payload_bytes, preview, apple_error);
            if (result == AppleCapacityPreviewResult::Planned)
            {
                capacity_preview_blocks = preview.allocation.allocated_main_blocks.size() +
                    preview.allocation.allocated_internal_pool_blocks.size();
                return true;
            }
            if (result == AppleCapacityPreviewResult::Refused) return false;
        }
        if (geometry_only_capacity) {
            // Unsupported content-dependent profiles keep their original full
            // capacity path. No geometry receipt can reach publication.
            for (std::size_t i = 0; i < request.data_writes.size(); ++i)
                request.data_writes[i].bytes.assign(static_cast<std::size_t>(capacity_payload_bytes[i]), std::byte{0});
            apple_error.clear();
        }
        return plan_full();
    };
    const bool planned = reuse_plan || plan_capacity_or_full();
    apple_phase_perf.reset();
    if (needs_every_record)
    {
        if (prepared) prepared->consumed = false;
        return CommitApplePendingMutations(required_checkpoint_xids, capacity_only, out_prepared, std::move(prepared),
            false);
    }
    if (!planned)
    {
        if (apple_error == "AppleVolumeQuotaExceeded" ||
            apple_error == "AppleVolumeSiblingReserveProtected" ||
            apple_error == "AppleVolumeReserveCapacityProtected" ||
            apple_error == "AppleSpacemanMainPoolExhausted")
        {
            return fail(CommitStatus::CapacityBlocked,
                "apple-plan-capacity-blocked", WidenAppleError(apple_error));
        }
        if (IsAppleCheckpointRetentionCapacityError(apple_error))
        {
            return fail(CommitStatus::RetentionBlocked,
                "apple-plan-retention-blocked",
                L"CheckpointRetentionExhausted",
                WidenAppleError(apple_error));
        }
        return fail(CommitStatus::InvariantFailed,
            "apple-plan-failed", L"AppleCommitPlanFailed",
            WidenAppleError(apple_error));
    }
    // Only the plain single-pool planners report their whole allocation in
    // plan.allocation; every other profile leaves the measurement unset.
    const bool plain_volume_plan = !reuse_plan && !volume_rename &&
        (checkpoint.container.superblock.incompatible_features & 0x100 /* NX_INCOMPAT_FUSION */) == 0;
    const auto measured_blocks = capacity_preview_blocks ? *capacity_preview_blocks :
        plan.allocation.allocated_main_blocks.size() + plan.allocation.allocated_internal_pool_blocks.size();
    last_capacity_plan_blocks_ = plain_volume_plan && measured_blocks != 0
        ? std::optional<std::uint64_t>(measured_blocks) : std::nullopt;
    // Capacity previews use zero payload bytes solely to plan identical block
    // geometry. They must return before any publication hook or device write.
    if (capacity_only)
    {
        if (planning_source &&
            (!device_->IsExclusiveWriteSourceObservationCurrent(*planning_source) || planning_state_epoch != StateEpoch()))
            return fail(CommitStatus::InvariantFailed, "apple-prepared-source-changed", L"ApplePreparedPlanSourceChanged");
        if (planning_source && !volume_rename &&
            PreparedAppleMetadataPlan::MetadataOnly(request) &&
            PreparedAppleMetadataPlan::Fits(request, plan.commit.publication, pending_mutations_, checkpoint.container.superblock_bytes))
        {
            std::shared_ptr<PreparedAppleMetadataPlan> ticket;
            bool complete = false, retain = false;
            try
            {
                ticket = std::make_shared<PreparedAppleMetadataPlan>();
                ticket->store = this; ticket->device = device_.get(); ticket->state_epoch = planning_state_epoch;
                ticket->only_changed_objects = only_changed_objects;
                ticket->source = *planning_source;
                ticket->checkpoint_bytes = checkpoint.container.superblock_bytes;
                ticket->mutations.assign(pending_mutations_.begin(), pending_mutations_.end());
                ticket->request = std::move(request);
                ticket->publication = std::move(plan.commit.publication);
                complete = true;
                retain = AllowCommitStage("after-apple-prepared-plan-retain");
            }
            catch (const std::bad_alloc&) { retain = false; }
            if (complete && !device_->IsExclusiveWriteSourceObservationCurrent(*planning_source))
                return fail(CommitStatus::InvariantFailed, "apple-prepared-source-changed", L"ApplePreparedPlanSourceChanged");
            if (complete && (!ticket->MatchesMutations(pending_mutations_) ||
                planning_state_epoch != StateEpoch() ||
                !authoritative_apple_checkpoint_view_ ||
                ticket->checkpoint_bytes != authoritative_apple_checkpoint_view_->container.superblock_bytes))
                return fail(CommitStatus::InvariantFailed, "apple-prepared-staging-changed", L"ApplePreparedPlanStagingChanged");
            if (retain && PreparedAppleMetadataPlan::Fits(ticket->request, ticket->publication, ticket->mutations, ticket->checkpoint_bytes))
                *out_prepared = std::move(ticket);
        }
        return CommitStatus::NothingToCommit;
    }
    if (!AllowCommitStage("before-apple-publish"))
    {
        return fail(CommitStatus::PersistFailed,
            "apple-publish-stage-blocked",
            L"AppleCommitInterruptedBeforePublish");
    }
    if (prepared && !prepared_owner_current())
        return fail(CommitStatus::InvariantFailed, "apple-prepared-owner-changed", L"ApplePreparedPlanOwnerChanged", {}, true);
    if (prepared && (!prepared->MatchesMutations(pending_mutations_) || !prepared->MatchesRequest(request)))
        return fail(CommitStatus::InvariantFailed, "apple-prepared-staging-changed", L"ApplePreparedPlanStagingChanged", {}, true);
    if (prepared && !device_->IsExclusiveWriteSourceObservationCurrent(prepared->source))
        return fail(CommitStatus::InvariantFailed, "apple-prepared-source-changed", L"ApplePreparedPlanSourceChanged", {}, true);

    std::unordered_map<std::uint64_t, std::wstring> previous_paths;
    previous_paths.reserve(inode_changes.size());
    for (const auto object_id : inode_changes)
    {
        if (const auto existing = committed_inodes_.find(object_id);
            existing != committed_inodes_.end())
        {
            previous_paths.emplace(object_id, existing->second.full_path);
        }
        else
        {
            previous_paths.emplace(object_id, std::wstring{});
        }
    }
    apple_phase_perf.emplace(apple_checkpoint_publication_perf_);
    bool prepared_binding_changed = false;
    const auto let_others_read = [&](bool allowed) {
        if (allowed == others_read_ || !read_gate_ || !read_store_) return;
        if (allowed) { others_read_ = true; read_store_->unlock(); read_gate_->unlock(); }
        else { read_gate_->lock(); read_store_->lock(); others_read_ = false; }
    };
    const ScopeExit keep_out{[&] { let_others_read(false); }};
    const auto published = ExecuteAppleCheckpointPublication(
            *device_, plan.commit.publication, apple_error,
            [&](std::string_view stage)
            {
                let_others_read(false);
                const ScopeExit copying{[&] {
                    if (stage == "before-apple-device-write" || stage == "before-apple-prepublication-flush") let_others_read(true); }};
                const auto bound = [&] {
                    return !prepared || (prepared_owner_current() && prepared->MatchesMutations(pending_mutations_));
                };
                if (!bound()) { prepared_binding_changed = true; return false; }
                const auto allowed = AllowCommitStage(stage);
                std::array<std::uint8_t, 32> digest{};
                if (allowed && publication_note_hook_ && stage == "before-apple-checkpoint-switch" &&
                    Sha256(std::span<const std::byte>(plan.commit.publication.superblock_write.bytes), std::span(digest)))
                    publication_note_hook_(plan.commit.publication.transaction_xid, digest);
                if (!bound()) { prepared_binding_changed = true; return false; }
                return allowed;
            });
    let_others_read(false);
    if (!published)
    {
        if (prepared_binding_changed)
            return fail(CommitStatus::InvariantFailed, "apple-prepared-staging-changed", L"ApplePreparedPlanStagingChanged", {}, true);
        // Only free blocks were written so far.
        if (apple_error == "AppleCheckpointFileDataUnavailable")
            return fail(CommitStatus::PersistFailed, "apple-payload-unavailable", L"AppleCommitPayloadUnavailable", unavailable_path);
        const auto publication_stage = last_commit_stage_;
        return fail(CommitStatus::PersistFailed,
            publication_stage, L"AppleCommitPublishFailed",
            WidenAppleError(apple_error), true);
    }
    apple_phase_perf.reset();
    if (!AllowCommitStage("after-apple-publish"))
    {
        return fail(CommitStatus::PersistFailed,
            "apple-post-publish-stage-blocked",
            L"AppleCommitInterruptedAfterPublish", {}, true);
    }
    if (prepared && (!prepared_owner_current() || !prepared->MatchesMutations(pending_mutations_)))
        return fail(CommitStatus::InvariantFailed, "apple-prepared-staging-changed", L"ApplePreparedPlanStagingChanged", {}, true);

    apple_phase_perf.emplace(apple_canonical_state_reload_perf_);
    const bool adopted = only_changed_objects && AdoptCommittedChange(source, *touched, inode_changes);
    if (only_changed_objects && !adopted && verify_adopted_changes_for_test_)
        return fail(CommitStatus::PersistFailed, "apple-adopted-change-declined", L"AppleCommitAdoptedChangeDeclined", {}, true);
    if (adopted && verify_adopted_changes_for_test_)
        if (const auto difference = DifferenceFromReload(); !difference.empty())
            return fail(CommitStatus::PersistFailed, "apple-adopted-change-differs", L"AppleCommitAdoptedChangeDiffers",
                WidenAppleError(difference), true);
    if (!adopted && !LoadCanonicalState())
    {
        return fail(CommitStatus::PersistFailed,
            "apple-reopen-failed", L"AppleCommitReopenFailed",
            recovery_reason_, true);
    }
    apple_phase_perf.reset();
    native_write_ready_ = true;
    write_device_allowed_ = device_->IsWritable() &&
        (context_.allow_raw_physical_write ||
         !IsLikelyRawDevicePath(context_.device_path));
    commit_path_ready_ = write_device_allowed_ && !recovery_required_;
    ClearRecoveryRequired();
    canonical_state_loaded_ = true;
    canonical_commit_ready_ = CanReportCanonicalCommitReady(
        canonical_state_loaded_, commit_path_ready_, recovery_required_);

    last_committed_inode_changes_.clear();
    last_committed_inode_changes_.reserve(inode_changes.size());
    for (const auto object_id : inode_changes)
    {
        CommittedInodeChange change;
        change.object_id = object_id;
        if (const auto previous = previous_paths.find(object_id);
            previous != previous_paths.end())
        {
            change.previous_path = previous->second;
        }
        if (const auto current = committed_inodes_.find(object_id);
            current != committed_inodes_.end())
        {
            change.current = current->second;
        }
        last_committed_inode_changes_.push_back(std::move(change));
    }
    last_commit_failure_reason_.clear();
    last_commit_failure_detail_.clear();
    last_commit_failure_object_id_.reset();
    last_commit_stage_ = "finalize";
    return CommitStatus::Committed;
}

MetadataStore::CommitStatus MetadataStore::CommitPendingMutations(
    const std::vector<std::uint64_t>& required_checkpoint_xids)
{
    return CommitPendingMutations(required_checkpoint_xids, {});
}

MetadataStore::CommitStatus MetadataStore::CommitPendingMutations(
    const std::vector<std::uint64_t>& required_checkpoint_xids,
    std::shared_ptr<PreparedAppleMetadataPlan> prepared)
{
    if (immutable_snapshot_view_) return CommitStatus::NotWritable;
    ScopedPerfTimer perf_scope(commit_pending_perf_);

    last_commit_stage_ = "start";
    last_commit_failure_reason_.clear();
    last_commit_failure_detail_.clear();
    last_commit_failure_object_id_.reset();
    const auto fail_commit = [this](CommitStatus status, std::string_view stage) -> CommitStatus
    {
        if (!stage.empty())
        {
            last_commit_stage_ = std::string(stage);
        }
        return status;
    };

    if (!IsNativeWriteReady())
    {
        return fail_commit(CommitStatus::NotReady, "not-ready");
    }

    if (pending_mutations_.empty())
    {
        return fail_commit(CommitStatus::NothingToCommit, "nothing-to-commit");
    }

    if (!device_->ProbeUnderlyingDevice())
    {
        last_commit_failure_reason_ = L"PhysicalDeviceUnavailable";
        last_commit_failure_detail_ = L"raw-device-presence-probe-failed";
        MarkRecoveryRequired(last_commit_failure_reason_);
        return fail_commit(CommitStatus::NotWritable, "device-presence-probe-failed");
    }

    if (!commit_path_ready_ || !write_device_allowed_)
    {
        return fail_commit(CommitStatus::NotWritable, "not-writable");
    }
    std::wstring apple_writer_reason;
    if (CanUseAppleTransactionWriter(&apple_writer_reason))
    {
        return CommitApplePendingMutations(required_checkpoint_xids, false, nullptr, std::move(prepared));
    }
    last_commit_failure_reason_ = L"AppleTransactionWriterUnavailable";
    last_commit_failure_detail_ = std::move(apple_writer_reason);
    return fail_commit(CommitStatus::NotWritable, "apple-writer-unavailable");
}

MetadataStore::CommitStatus MetadataStore::CommitTransaction(
    const std::vector<std::uint64_t>& required_checkpoint_xids)
{
    if (immutable_snapshot_view_) return CommitStatus::NotWritable;
    ScopedPerfTimer perf_scope(commit_transaction_perf_);

    return CommitPendingMutations(required_checkpoint_xids);
}

MetadataStore::CommitStatus MetadataStore::CommitCanonicalTransaction(
    const std::vector<std::uint64_t>& required_checkpoint_xids)
{
    // Direct startup replay carries accepted incarnation IDs. The coordinator
    // supplies an explicit policy; ambiguous direct callers retain old layout.
    return CommitCanonicalTransaction(required_checkpoint_xids, {});
}

MetadataStore::CommitStatus MetadataStore::CommitCanonicalTransaction(
    const std::vector<std::uint64_t>& required_checkpoint_xids,
    std::shared_ptr<PreparedAppleMetadataPlan> prepared)
{
    if (immutable_snapshot_view_) return CommitStatus::NotWritable;
    ScopedPerfTimer perf_scope(commit_canonical_perf_);

    if (!canonical_state_loaded_)
    {
        return CommitStatus::NotReady;
    }

    if (!IsCanonicalCommitReady())
    {
        return CommitStatus::NotWritable;
    }

    auto status = CommitPendingMutations(required_checkpoint_xids, std::move(prepared));
    if (status == CommitStatus::Committed || status == CommitStatus::NothingToCommit)
    {
        canonical_commit_ready_ = CanReportCanonicalCommitReady(
            canonical_state_loaded_,
            commit_path_ready_,
            recovery_required_);
    }
    else if (status != CommitStatus::RetentionBlocked && status != CommitStatus::CapacityBlocked)
    {
        canonical_commit_ready_ = false;
    }

    return status;
}

bool MetadataStore::ReplayOrRecover()
{
    if (immutable_snapshot_view_) return false;
    last_replay_stage_ = "start";
    const auto set_replay_stage = [this](std::string_view stage)
    {
        last_replay_stage_ = std::string(stage);
    };

    const auto fail_recovery = [this](std::wstring reason) -> bool
    {
        if (!reason.empty())
        {
            MarkRecoveryRequired(std::move(reason));
        }
        canonical_state_loaded_ = false;
        canonical_commit_ready_ = false;
        return false;
    };

    if (!container_loaded_ || !object_map_loaded_ || !spaceman_loaded_)
    {
        set_replay_stage("load-volume-state");
        if (!LoadVolumeState())
        {
            if (recovery_reason_.empty())
            {
                return fail_recovery(L"RecoveryLoadVolumeStateFailed");
            }
            return false;
        }
    }
    else
    {
        set_replay_stage("volume-state-ready");
    }

    set_replay_stage("evaluate-recovery");
    native_write_ready_ = container_loaded_ && object_map_loaded_ && spaceman_loaded_;
    write_device_allowed_ = device_->IsWritable() &&
                            (context_.allow_raw_physical_write || !IsLikelyRawDevicePath(context_.device_path));
    commit_path_ready_ = native_write_ready_ && write_device_allowed_ && !recovery_required_;
    canonical_state_loaded_ = native_write_ready_ && !recovery_required_;
    canonical_commit_ready_ = CanReportCanonicalCommitReady(
        canonical_state_loaded_,
        commit_path_ready_,
        recovery_required_);

    if (!recovery_required_)
    {
        set_replay_stage("complete-no-recovery");
        return true;
    }

    const auto replay_if_safe = !_wcsicmp(context_.crash_replay_mode.c_str(), L"ReplayIfSafe");
    if (!replay_if_safe)
    {
        canonical_commit_ready_ = false;
        return false;
    }

    const auto superblock_in_sync = loaded_superblock_checkpoint_xid_ == checkpoint_xid_;
    if (superblock_in_sync &&
        last_committed_xid_.has_value() &&
        last_committed_xid_.value() == checkpoint_xid_)
    {
        set_replay_stage("integrity-fastpath");
        if (VerifyIntegrity())
        {
            ClearRecoveryRequired();
            commit_path_ready_ = native_write_ready_ && write_device_allowed_ && !recovery_required_;
            canonical_state_loaded_ = native_write_ready_ && !recovery_required_;
            canonical_commit_ready_ = CanReportCanonicalCommitReady(
                canonical_state_loaded_,
                commit_path_ready_,
                recovery_required_);
            set_replay_stage("complete-fastpath");
            return true;
        }

        return fail_recovery(L"ReplayIntegrityCheckFailed");
    }

    return fail_recovery(L"ReplayCanonicalCandidateMissing");
}

bool MetadataStore::VerifyIntegrity(bool graph_checked) const
{
    if (immutable_snapshot_view_) return container_loaded_;
    last_integrity_failure_reason_.clear();
    last_integrity_failure_object_id_.reset();

    if (!container_loaded_ || !object_map_loaded_ || !spaceman_loaded_)
    {
        RecordIntegrityFailure(L"Prerequisites");
        return false;
    }

    if (!graph_checked && !ValidateInodeGraphState(
            committed_inodes_,
            committed_path_index_,
            committed_directory_links_,
            true))
    {
        RecordIntegrityFailure(L"InodeGraph");
        return false;
    }

    for (const auto& [path_key, object_id] : committed_path_index_)
    {
        if (path_key.empty())
        {
            RecordIntegrityFailure(L"PathKeyEmpty");
            return false;
        }

        if (committed_inodes_.find(object_id) == committed_inodes_.end())
        {
            RecordIntegrityFailure(L"PathMissingInode", object_id);
            return false;
        }
    }

    for (const auto& [object_id, inode] : committed_inodes_)
    {
        if (object_id == 0 || inode.object_id != object_id)
        {
            RecordIntegrityFailure(L"InodeIdentity", object_id);
            return false;
        }

        if (inode.node_type == NodeType::RegularFile &&
            inode.logical_size > 0 &&
            inode.data_physical_address == 0 &&
            !committed_read_extents_.contains(object_id))
        {
            RecordIntegrityFailure(L"MissingReadExtent", object_id);
            return false;
        }
    }

    const auto xid_upper_bound = std::max<std::uint64_t>(
        1,
        std::max(checkpoint_xid_, last_committed_xid_.value_or(0)));

    const auto has_allocation_for_physical = [this](std::uint64_t physical_address, std::uint64_t logical_size) -> bool
    {
        if (physical_address == 0 || logical_size == 0)
        {
            return false;
        }

        const auto required_bytes = AlignExtentBytes(logical_size);
        if (required_bytes == 0)
        {
            return false;
        }

        return AllocationsCover(committed_spaceman_allocations_, physical_address, required_bytes);
    };
    const auto has_recovered_read_extent_coverage = [this](std::uint64_t object_id, std::uint64_t physical_address, std::uint64_t logical_size) -> bool
    {
        if (!context_.allow_raw_physical_write ||
            physical_address == 0 ||
            logical_size == 0)
        {
            return false;
        }

        const auto extents_it = committed_read_extents_.find(object_id);
        if (extents_it == committed_read_extents_.end())
        {
            return false;
        }

        const auto* extents = &extents_it->second;
        if (!HasLogicalExtentCoverage(*extents, logical_size) ||
            extents->empty() ||
            extents->front().logical_offset != 0 ||
            extents->front().physical_address != physical_address)
        {
            return false;
        }

        for (const auto& extent : *extents)
        {
            if (extent.physical_address == 0 || extent.bytes == 0)
            {
                return false;
            }

            const auto required_bytes = AlignExtentBytes(extent.bytes);
            if (required_bytes == 0)
            {
                return false;
            }

            if (ConservativePhysicalRangeContains(
                    extent.physical_address,
                    extent.bytes,
                    extent.physical_address,
                    required_bytes,
                    block_size_))
            {
                continue;
            }

            return false;
        }

        return true;
    };
    const auto relax_physical_read_projection =
        IsLikelyRawDevicePath(context_.device_path) &&
        !context_.allow_raw_physical_write &&
        !committed_read_extents_.empty();

    for (const auto& [object_id, inode] : committed_inodes_)
    {
        const auto extent_size = (std::max)(inode.logical_size, inode.allocation_size.value_or(0));
        if (inode.node_type != NodeType::RegularFile || extent_size == 0) continue;
        if (inode.data_physical_address == 0)
        {
            if (!committed_read_extents_.contains(object_id))
            {
                RecordIntegrityFailure(L"MissingCommittedReadExtents", object_id);
                return false;
            }
            continue;
        }
        const auto mapped = committed_object_map_.find(object_id);
        if (mapped == committed_object_map_.end())
        {
            RecordIntegrityFailure(L"MissingObjectMap", object_id);
            return false;
        }
        if (mapped->second.xid == 0 || mapped->second.xid > xid_upper_bound ||
            (!relax_physical_read_projection &&
             (mapped->second.physical_address != inode.data_physical_address ||
              mapped->second.logical_size != inode.logical_size)))
        {
            RecordIntegrityFailure(L"ObjectMapMismatch", object_id);
            return false;
        }
        if (context_.allow_raw_physical_write &&
            !has_allocation_for_physical(mapped->second.physical_address, extent_size) &&
            !has_recovered_read_extent_coverage(object_id, mapped->second.physical_address, extent_size))
        {
            RecordIntegrityFailure(L"MissingAllocation", object_id);
            return false;
        }
    }

    return true;
}

std::size_t MetadataStore::PendingMutationCount() const noexcept
{
    return pending_mutations_.size();
}

bool MetadataStore::PendingMutationsAreContentWritesOnly() const noexcept
{
    return !pending_mutations_.empty() &&
           pending_close_delay_write_count_ == pending_mutations_.size();
}

std::optional<MetadataStore::PayloadIdentity> MetadataStore::PendingWriteTimestampIdentity(
    const std::wstring& path, std::uint64_t object_id) const
{
    const auto key = CanonicalPathKeyFromPath(path);
    const auto* committed = LookupCommittedInodeByCanonicalPathKeyView(key);
    const auto* working = LookupWorkingInodeByCanonicalPathKeyView(key);
    if (!AuthoritativeAppleCheckpointView() || !committed || !working || object_id == 0 ||
        committed->object_id != object_id || working->object_id != object_id ||
        committed->node_type != NodeType::RegularFile || working->node_type != NodeType::RegularFile ||
        committed->is_directory || working->is_directory ||
        committed->link_count != 1 || working->link_count != 1 ||
        working->xid <= CheckpointXid().value_or(0) || HasUnsupportedContentTransform(object_id))
        return std::nullopt;

    bool has_write = false;
    constexpr auto time_fields = InodeMetadataPatch::CreateTime | InodeMetadataPatch::ModificationTime |
        InodeMetadataPatch::ChangeTime | InodeMetadataPatch::AccessTime;
    for (const auto& request : pending_mutations_)
    {
        if (CanonicalPathKeyFromPath(request.path) != key ||
            (request.object_id != 0 && request.object_id != object_id)) return std::nullopt;
        if (request.operation == MutationOperation::Write && request.length != 0)
        {
            has_write = true;
            continue;
        }
        InodeMetadataPatch patch;
        if (request.operation != MutationOperation::SetInodeMetadata ||
            !DecodeInodeMetadataPatch(request.inline_payload, patch) || (patch.mask & ~time_fields) != 0 ||
            request.offset != 0 || request.length != request.inline_payload.size() ||
            request.timestamp_utc != 0 || request.replace_if_exists || !request.secondary_path.empty())
            return std::nullopt;
    }
    return has_write ? std::optional<PayloadIdentity>{{object_id, working->xid}} : std::nullopt;
}

bool MetadataStore::PendingFreshFileCohortMatches(const FreshFileCohort& cohort) const
{
    return FreshFileCohortHistoryMatches(cohort, false);
}

bool MetadataStore::FreshFileCohortHistoryMatches(const FreshFileCohort& cohort, bool for_payload) const
{
    // Publication may include a synchronous fallback outside the admission
    // size/queue limits. Its unchanged file provenance still proves the base.
    const std::uint64_t limit = for_payload ? (std::numeric_limits<std::uint64_t>::max)() : 1ull << 20;
    const auto key = CanonicalPathKeyFromPath(cohort.path);
    const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(key);
    const auto object = cohort.identity.object_id;
    const auto generation = cohort.identity.generation;
    if (!AuthoritativeAppleCheckpointView() || !IsNativeWriteReady() || IsRecoveryRequired() ||
        object == 0 || cohort.source_checkpoint == 0 || cohort.source_checkpoint == UINT64_MAX ||
        CheckpointXid() != cohort.source_checkpoint || generation != cohort.source_checkpoint + 1 ||
        LookupCommittedInodeByCanonicalPathKeyView(key) || committed_inodes_.contains(object) ||
        !inode || inode->object_id != object || inode->xid != generation || inode->is_directory ||
        inode->node_type != NodeType::RegularFile || inode->link_count != 1 ||
        inode->logical_size > limit || !inode->allocation_size || *inode->allocation_size > limit ||
        HasUnsupportedContentTransform(object)) return false;

    // This union survives Write coalescing and is rolled back with staging.
    // A lower-offset last Write must not erase an earlier Write's logical end.
    const auto written = pending_written_ranges_.find(object);
    std::uint64_t written_end = 0;
    if (written != pending_written_ranges_.end())
    {
        for (const auto& range : written->second)
        {
            if (!range.bytes || range.offset > inode->logical_size ||
                range.bytes > inode->logical_size - range.offset) return false;
            written_end = (std::max)(written_end, range.offset + range.bytes);
        }
    }
    bool created = false, content_seen = false, write_seen = false, trimmed = false;
    std::uint64_t size = 0;
    std::size_t attribute_index = 0;
    constexpr auto time_fields = InodeMetadataPatch::CreateTime | InodeMetadataPatch::ModificationTime |
        InodeMetadataPatch::ChangeTime | InodeMetadataPatch::AccessTime;
    // Other files' pending work may share the batch. It must never name this
    // inode or move anything onto this path.
    for (const auto index : pending_mutations_.WithObject(object))
        if (pending_mutations_.KeysOf(index).path != key) return false;
    const auto first = FirstPendingIndexForCurrentName(key);
    for (const auto index : pending_mutations_.WithPath(key))
    {
        if (index < first) continue;
        const auto& request = pending_mutations_[index];
        if (pending_mutations_.KeysOf(index).path != key) return false;
        if ((request.object_id && request.object_id != object) ||
            (request.generation && request.generation != generation) ||
            request.replace_if_exists || request.expected_unlink_outcome || request.timestamp_utc)
            return false;
        if (request.operation == MutationOperation::CreateFile)
        {
            if (created || request.offset || request.length || !request.secondary_path.empty() ||
                !request.inline_payload.empty() || request.deferred_payload_bound || !request.deferred_payload.empty())
                return false;
            created = true;
            continue;
        }
        if (!created) return false;
        if (request.operation == MutationOperation::SetExtendedAttribute)
        {
            if (attribute_index < cohort.initial_attributes.size())
            {
                if (content_seen) return false;
                auto expected = cohort.initial_attributes[attribute_index++];
                expected.object_id = object;
                expected.generation = generation;
                if (request != expected) return false;
            }
            else if (!for_payload || request.offset || request.deferred_payload_bound ||
                !request.deferred_payload.empty() || request.length != request.inline_payload.size()) return false;
            continue;
        }
        if (!request.secondary_path.empty()) return false;
        if (request.operation == MutationOperation::Write)
        {
            if (trimmed || !request.length || request.offset > limit || request.length > limit - request.offset ||
                !request.inline_payload.empty()) return false;
            // Only a trim that came later can have taken away what lies past the end.
            const auto end = (std::min)(request.offset + request.length, inode->logical_size);
            if (request.offset < end && (written == pending_written_ranges_.end() ||
                !std::any_of(written->second.begin(), written->second.end(), [&](const auto& range) {
                    return range.offset <= request.offset && range.offset + range.bytes >= end;
                }))) return false;
            size = (std::max)(size, request.offset + request.length);
            content_seen = true;
            write_seen = true;
            continue;
        }
        if (request.deferred_payload_bound || !request.deferred_payload.empty() || request.offset) return false;
        if (request.operation == MutationOperation::SetFileSize ||
            request.operation == MutationOperation::SetAllocationSize)
        {
            // Allocation release is admissible only when it cannot discard file bytes, a trim only as
            // the last word about this file's bytes.
            const bool trims = request.operation == MutationOperation::SetFileSize && request.length < size &&
                request.length == inode->logical_size;
            if ((request.length < size && !trims) || request.length > limit || !request.inline_payload.empty() ||
                (trimmed && request.length > size)) return false;
            trimmed = trimmed || trims;
            if (request.operation == MutationOperation::SetFileSize) size = request.length;
            content_seen = true;
            continue;
        }
        InodeMetadataPatch patch;
        if (request.operation != MutationOperation::SetInodeMetadata ||
            request.length != request.inline_payload.size() || !DecodeInodeMetadataPatch(request.inline_payload, patch) ||
            !patch.mask || (!for_payload && (patch.mask & ~time_fields) != 0)) return false;
    }
    return created && attribute_index == cohort.initial_attributes.size() &&
        (write_seen == (written_end != 0) || (trimmed && write_seen)) && inode->logical_size == (std::max)(size, written_end);
}

bool MetadataStore::PendingFreshFileIsFullyWritten(const FreshFileCohort& cohort) const
{
    if (!FreshFileCohortHistoryMatches(cohort, true)) return false;
    const auto inode = LookupWorkingInodeByPath(cohort.path);
    if (!inode) return false;
    if (inode->logical_size == 0) return true;
    const auto written = pending_written_ranges_.find(cohort.identity.object_id);
    if (written == pending_written_ranges_.end()) return false;
    auto ranges = written->second;
    std::sort(ranges.begin(), ranges.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
    std::uint64_t covered = 0;
    for (const auto& range : ranges)
    {
        if (range.offset > covered) return false;
        covered = (std::max)(covered, range.offset + range.bytes);
    }
    return covered >= inode->logical_size;
}

std::size_t MetadataStore::FirstPendingIndexForCurrentName(const std::wstring& key) const
{
    const auto& named = pending_mutations_.WithPath(key);
    for (auto it = named.rbegin(); it != named.rend(); ++it)
    {
        const auto operation = pending_mutations_[*it].operation;
        if ((operation == MutationOperation::Rename || operation == MutationOperation::Delete) &&
            pending_mutations_.KeysOf(*it).path == key && pending_mutations_.KeysOf(*it).secondary != key) return *it + 1;
    }
    return 0;
}

std::uint64_t MetadataStore::PendingMutationOwner(std::size_t index) const
{
    if (const auto id = pending_mutations_[index].object_id) return id;
    const auto& key = pending_mutations_.KeysOf(index).path;
    if (index < FirstPendingIndexForCurrentName(key)) return 0;
    const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(key);
    return inode ? inode->object_id : 0;
}

bool MetadataStore::ReadPendingFileRange(const PayloadIdentity& identity, bool only_new_files,
    std::uint64_t offset, std::span<std::byte> destination,
    const std::function<bool(std::uint64_t, std::span<std::byte>)>& read_written_range) const
{
    const auto object = identity.object_id;
    const auto working = working_inodes_.find(object);
    if (object == 0 || !read_written_range || !AuthoritativeAppleCheckpointView() || IsRecoveryRequired() ||
        working == working_inodes_.end() || HasUnsupportedContentTransform(object)) return false;
    const auto& inode = working->second;
    if (inode.node_type != NodeType::RegularFile || inode.is_directory || inode.xid != identity.generation ||
        offset > inode.logical_size || destination.size() > inode.logical_size - offset) return false;
    const auto committed = committed_inodes_.find(object);
    if (committed != committed_inodes_.end() && only_new_files) return false;

    const auto end = offset + destination.size();
    std::vector<PreparedPayloadRange> written;
    if (const auto found = pending_written_ranges_.find(object); found != pending_written_ranges_.end())
        for (const auto& range : found->second)
            if (range.offset < end && range.offset + range.bytes > offset) written.push_back(range);
    std::sort(written.begin(), written.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
    auto covered = offset;
    for (const auto& range : written)
        if (range.offset <= covered) covered = (std::max)(covered, range.offset + range.bytes);
    if (covered < end)
    {
        // A new file has nothing below what was written; an older one keeps its saved bytes up to
        // the shortest length it had since.
        std::fill(destination.begin(), destination.end(), std::byte{0});
        const auto kept = committed == committed_inodes_.end() ? 0 : NativeSparseRetainedSize(object);
        if (offset < kept)
        {
            const auto count = static_cast<std::size_t>((std::min<std::uint64_t>)(kept - offset, destination.size()));
            const auto plan = SnapshotCommittedFileReadPlan(CanonicalPathKeyFromPath(inode.full_path), object);
            std::size_t read = 0;
            if (!plan || !ReadCommittedFileRangeFromPlan(*plan, inode.full_path, offset, count, destination.data(), count, read) ||
                read != count) return false;
        }
    }
    for (const auto& range : written)
    {
        const auto begin = (std::max)(offset, range.offset);
        const auto finish = (std::min)(end, range.offset + range.bytes);
        if (!read_written_range(begin, destination.subspan(static_cast<std::size_t>(begin - offset),
                static_cast<std::size_t>(finish - begin)))) return false;
    }
    return true;
}

bool MetadataStore::PendingMutationsAreDeletesOnly() const noexcept
{
    return !pending_mutations_.empty() &&
           std::all_of(
               pending_mutations_.begin(),
               pending_mutations_.end(),
               [](const MutationRequest& mutation)
               {
                   return mutation.operation == MutationOperation::Delete ||
                          mutation.operation == MutationOperation::SetInodeMetadata;
               });
}

bool MetadataStore::PendingMutationsCanContinueDeferredClose() const
{
    if (pending_mutations_.empty())
    {
        return false;
    }

    return pending_close_delay_continue_valid_;
}

bool MetadataStore::PendingMutationsCanDelayClose() const
{
    if (pending_mutations_.empty())
    {
        return false;
    }

    if (PendingMutationsAreContentWritesOnly())
    {
        return true;
    }

    if (pending_close_delay_mixed_valid_ &&
        pending_close_delay_metadata_only_count_ == pending_mutations_.size())
    {
        return true;
    }

    return pending_close_delay_mixed_valid_ &&
           pending_close_delay_payload_write_count_ > 0 &&
           !pending_close_delay_created_file_object_ids_.empty();
}

std::size_t MetadataStore::PendingObjectMapUpdateCount() const noexcept
{
    return pending_object_map_updates_.size();
}

std::size_t MetadataStore::PendingAllocationCount() const noexcept
{
    return pending_spaceman_allocations_.size();
}

std::size_t MetadataStore::PendingSpacemanAllocationIndexCount() const noexcept
{
    return pending_spaceman_allocation_index_.size();
}

std::size_t MetadataStore::PendingDeallocationCount() const noexcept
{
    return pending_spaceman_deallocations_.size();
}

std::uint64_t MetadataStore::PendingBasicInfoCoalescePathFallbackCount() const noexcept
{
    return pending_basic_info_coalesce_path_fallback_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::PendingSetFileSizeCoalescePathFallbackCount() const noexcept
{
    return pending_set_file_size_coalesce_path_fallback_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::PendingPayloadRenamePathScanCount() const noexcept
{
    return pending_payload_rename_path_scan_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::PendingPayloadDeletePathScanCount() const noexcept
{
    return pending_payload_delete_path_scan_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::PendingPayloadSummaryPathScanCount() const noexcept
{
    return pending_payload_summary_path_scan_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::PendingObjectMapUpdateScanCount() const noexcept
{
    return pending_object_map_update_scan_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::PendingCloseDelaySummaryRebuildCount() const noexcept
{
    return pending_close_delay_summary_rebuild_count_.load(std::memory_order_relaxed);
}

std::uint64_t MetadataStore::WorkingFreeExtentSanitizeCount() const noexcept
{
    return working_free_extent_sanitize_count_.load(std::memory_order_relaxed);
}

std::size_t MetadataStore::PendingPayloadObjectSummaryCount() const noexcept
{
    return pending_payload_object_ids_.size();
}

std::uint64_t MetadataStore::PendingPayloadByteEstimate() const
{
    last_raw_mutation_count_.store(
        static_cast<std::uint64_t>(pending_mutations_.size()),
        std::memory_order_relaxed);
    last_compacted_mutation_count_.store(
        static_cast<std::uint64_t>(pending_payload_object_ids_.size()),
        std::memory_order_relaxed);
    return pending_payload_total_bytes_;
}

std::uint64_t MetadataStore::PendingPayloadDirtyByteEstimate() const noexcept
{
    return pending_payload_dirty_bytes_;
}

std::vector<MetadataStore::UnwrittenEnd> MetadataStore::UnwrittenEnds(std::uint64_t at_least) const
{
    std::vector<UnwrittenEnd> found;
    auto candidates = pending_payload_object_ids_;
    for (const auto& mutation : pending_mutations_)
        if (mutation.operation == MutationOperation::SetFileSize) candidates.insert(mutation.object_id);
    for (const auto id : candidates)
    {
        const auto working = working_inodes_.find(id);
        if (working == working_inodes_.end() || working->second.node_type != NodeType::RegularFile ||
            working->second.link_count != 1 || HasUnsupportedContentTransform(id) || IsCommittedNativeSparseFile(id) ||
            working->second.allocation_size.value_or(0) != AlignExtentBytes(working->second.logical_size)) continue;
        const auto prior = committed_inodes_.find(id);
        const auto ranges = pending_written_ranges_.find(id);
        const bool written = ranges != pending_written_ranges_.end() && !ranges->second.empty();
        if (prior != committed_inodes_.end() && NativeSparseRetainedSize(id) < prior->second.logical_size) continue;
        auto end = prior == committed_inodes_.end() ? 0 : prior->second.logical_size;
        if (written) for (const auto& range : ranges->second) end = (std::max)(end, range.offset + range.bytes);
        if (end < working->second.logical_size && working->second.logical_size - end >= at_least)
            found.push_back({working->second.full_path, id, end, working->second.logical_size});
    }
    return found;
}

std::optional<std::uint64_t> MetadataStore::LastCommittedXid() const noexcept
{
    return last_committed_xid_;
}

std::size_t MetadataStore::CommittedObjectCount() const noexcept
{
    return committed_object_map_.size();
}

std::size_t MetadataStore::CommittedAllocationCount() const noexcept
{
    return committed_spaceman_allocations_.size();
}

std::size_t MetadataStore::CommittedFreeExtentCount() const noexcept
{
    return committed_spaceman_free_extents_.size();
}

std::size_t MetadataStore::CommittedInodeCount() const noexcept
{
    return committed_inodes_.size();
}

std::size_t MetadataStore::DebugWorkingDirectoryChildCount(std::uint64_t parent_object_id) const
{
    const auto count = working_child_count_by_parent_.find(parent_object_id);
    return count == working_child_count_by_parent_.end() ? 0 : count->second;
}

std::size_t MetadataStore::DebugWorkingDirectoryDescendantCount(std::uint64_t parent_object_id) const
{
    return SnapshotWorkingDirectoryDescendantObjectIds(parent_object_id).size();
}

std::uint64_t MetadataStore::DebugWorkingDirectoryChildLinearScanCount() const noexcept
{
    return working_directory_child_linear_scan_count_.load(std::memory_order_relaxed);
}

std::size_t MetadataStore::DebugWorkingInodeCount() const noexcept
{
    return working_inodes_.size();
}

std::optional<MetadataStore::InodeRecord> MetadataStore::LookupWorkingInodeByPath(const std::wstring& path) const
{
    if (immutable_snapshot_view_) return LookupCommittedInodeByPath(path);
    return LookupWorkingInode(NormalizePath(path));
}

std::optional<MetadataStore::InodeRecord> MetadataStore::DebugLookupWorkingInodeByPath(const std::wstring& path) const
{
    return LookupWorkingInodeByPath(path);
}

MetadataStore::PendingState MetadataStore::CapturePendingState() const
{
    PendingState state{checkpoint_xid_, pending_object_map_updates_, pending_spaceman_allocations_,
        pending_spaceman_deallocations_, {}, {}};
    std::unordered_set<std::uint64_t> every;
    const auto* touched = working_inodes_.Touched();
    if (!touched)
    {
        for (const auto& [id, _] : working_inodes_) every.insert(id);
        for (const auto& [id, _] : committed_inodes_) every.insert(id);
        touched = &every;
    }
    // An undone change leaves its object marked but equal to the last save.
    auto before = LinksOf(*touched, committed_inodes_, committed_directory_links_, committed_directory_link_index_);
    auto after = LinksOf(*touched, working_inodes_, working_directory_links_, working_directory_link_index_);
    for (const auto id : *touched)
    {
        const auto old_inode = committed_inodes_.find(id);
        const auto inode = working_inodes_.find(id);
        const bool existed = old_inode != committed_inodes_.end(), exists = inode != working_inodes_.end();
        auto& links = after[id];
        if (existed == exists && (!exists || old_inode->second == inode->second) && before[id] == links) continue;
        state.inodes.emplace(id, exists ? std::optional(inode->second) : std::nullopt);
        state.links.emplace(id, std::move(links));
    }
    return state;
}

std::optional<MetadataStore::PayloadIdentity> MetadataStore::LookupWorkingPayloadIdentityByPath(const std::wstring& path) const
{
    return LookupWorkingPayloadIdentityByCanonicalPathKey(CanonicalPathKeyFromPath(path));
}

std::optional<MetadataStore::PayloadIdentity> MetadataStore::LookupWorkingPayloadIdentityByCanonicalPathKey(
    const std::wstring& canonical_path_key) const
{
    if (immutable_snapshot_view_) return std::nullopt;
    const auto* inode = LookupWorkingInodeByCanonicalPathKeyView(canonical_path_key);
    if (inode == nullptr || inode->is_directory)
    {
        return std::nullopt;
    }
    return PayloadIdentity{
        inode->object_id,
        inode->xid == 0 ? inode->object_id : inode->xid,
    };
}

std::size_t MetadataStore::DebugWorkingFreeExtentCount() const noexcept
{
    return working_spaceman_free_extents_.size();
}

std::uint64_t MetadataStore::DebugWorkingFreeExtentTotalBytes() const noexcept
{
    std::uint64_t total = 0;
    for (const auto& extent : working_spaceman_free_extents_)
    {
        if (extent.bytes > (std::numeric_limits<std::uint64_t>::max() - total))
        {
            return std::numeric_limits<std::uint64_t>::max();
        }
        total += extent.bytes;
    }
    return total;
}

const MetadataStore::InodeRecord* MetadataStore::LookupCommittedInodeByPathView(const std::wstring& path) const
{
    return LookupCommittedInodeByCanonicalPathKeyView(CanonicalPathKeyFromPath(path));
}

const MetadataStore::InodeRecord* MetadataStore::LookupCommittedInodeByCanonicalPathKeyView(
    const std::wstring& canonical_path_key) const
{
    auto it = committed_path_index_.find(canonical_path_key);
    if (it == committed_path_index_.end())
    {
        return nullptr;
    }

    auto inode = committed_inodes_.find(it->second);
    if (inode == committed_inodes_.end())
    {
        return nullptr;
    }

    return &inode->second;
}

std::optional<MetadataStore::InodeRecord> MetadataStore::LookupCommittedInodeByPath(const std::wstring& path) const
{
    const auto* inode = LookupCommittedInodeByPathView(path);
    return inode == nullptr
        ? std::nullopt
        : std::optional<InodeRecord>(*inode);
}

std::optional<MetadataStore::InodeRecord> MetadataStore::LookupCommittedInodeByObjectId(std::uint64_t object_id) const
{
    const auto inode = committed_inodes_.find(object_id);
    return inode == committed_inodes_.end()
        ? std::nullopt
        : std::optional<InodeRecord>(inode->second);
}

std::optional<MetadataStore::InodeRecord> MetadataStore::LookupWorkingInodeByObjectId(std::uint64_t object_id) const
{
    const auto inode = working_inodes_.find(object_id);
    return inode == working_inodes_.end() ? std::nullopt : std::optional<InodeRecord>(inode->second);
}

bool MetadataStore::HasUnsupportedContentTransform(std::uint64_t object_id) const
{
    // Only the dedicated, fully validated operation grants this working
    // transaction an ordinary-write capability. Rollback removes the operation.
    for (const auto index : pending_mutations_.WithObject(object_id))
        if (pending_mutations_[index].operation == MutationOperation::RewriteCompressedContent)
            return false;
    // Original evidence survives a same-transaction flag/xattr removal. Any
    // decmpfs value is evidence, regardless of payload validity or storage form.
    const auto original = committed_inodes_.find(object_id);
    const auto working = working_inodes_.find(object_id);
    return (original != committed_inodes_.end() &&
            (original->second.bsd_flags & kAppleBsdCompressedFlag) != 0) ||
        (working != working_inodes_.end() &&
            (working->second.bsd_flags & kAppleBsdCompressedFlag) != 0) ||
        LookupCommittedExtendedAttribute(object_id, "com.apple.decmpfs").has_value() ||
        LookupWorkingExtendedAttribute(object_id, "com.apple.decmpfs").has_value();
}

bool MetadataStore::IsResourceForkOwnerSupported(std::uint64_t object_id, bool allow_deleted) const
{
    const auto original = committed_inodes_.find(object_id);
    const auto working = working_inodes_.find(object_id);
    if (working == working_inodes_.end() && (!allow_deleted || original == committed_inodes_.end())) return false;
    const bool decmpfs = LookupCommittedExtendedAttribute(object_id, "com.apple.decmpfs").has_value() ||
        LookupWorkingExtendedAttribute(object_id, "com.apple.decmpfs").has_value();
    const auto supported = [&](const InodeRecord& inode)
    {
        return inode.object_id == object_id && !inode.is_directory && inode.node_type == NodeType::RegularFile &&
            IsUncompressedAppleResourceForkOwner(inode.object_id, inode.private_id, inode.mode, inode.bsd_flags, decmpfs);
    };
    return (original == committed_inodes_.end() || supported(original->second)) &&
        (working == working_inodes_.end() || supported(working->second));
}

bool MetadataStore::IsContentIndependentAttributeForOwner(
    const AppleXattrRecord& attribute, bool allow_deleted) const
{
    if (IsOrdinaryAppleXattrName(attribute.name_utf8)) return true;
    if (attribute.name_utf8 != "com.apple.ResourceFork" ||
        !IsResourceForkOwnerSupported(attribute.object_id, allow_deleted)) return false;
    if (attribute.flags == kAppleXattrDataEmbedded)
        return attribute.data.size() <= WriteAheadLog::MaxExtendedAttributePayloadBytes;
    return attribute.flags == kAppleXattrDataStream && attribute.data.size() == kAppleXattrDataStreamBytes &&
        catalog::ReadU64LE(attribute.data, 8).value_or(UINT64_MAX) <= WriteAheadLog::MaxExtendedAttributePayloadBytes &&
        catalog::ReadU64LE(attribute.data, 24).value_or(1) == 0 &&
        committed_attribute_stream_extents_.contains(catalog::ReadU64LE(attribute.data, 0).value_or(0));
}

std::optional<AppleXattrRecord> MetadataStore::LookupCommittedExtendedAttribute(
    std::uint64_t object_id, const std::string& name_utf8) const
{
    if (!committed_inodes_.contains(object_id)) return std::nullopt;
    const auto owner = committed_extended_attributes_.find(object_id);
    if (owner == committed_extended_attributes_.end()) return std::nullopt;
    const auto attribute = owner->second.find(name_utf8);
    return attribute == owner->second.end() ? std::nullopt
        : std::optional<AppleXattrRecord>(attribute->second);
}

std::optional<AppleXattrRecord> MetadataStore::LookupWorkingExtendedAttribute(
    std::uint64_t object_id, const std::string& name_utf8) const
{
    if (immutable_snapshot_view_) return LookupCommittedExtendedAttribute(object_id, name_utf8);
    if (!working_inodes_.contains(object_id)) return std::nullopt;
    const auto& changes = pending_mutations_.WithObject(object_id);
    for (auto change = changes.rbegin(); change != changes.rend(); ++change)
    {
        const auto* it = &pending_mutations_[*change];
        if (it->operation == MutationOperation::RewriteCompressedContent)
        {
            CompressionRewrite proof;
            if (DecodeCompressionRewrite(it->inline_payload, proof) &&
                (name_utf8 == "com.apple.decmpfs" || (CompressionRewrite::UsesResourceFork(proof.type) && name_utf8 == "com.apple.ResourceFork")))
                return std::nullopt;
        }
        if (it->operation != MutationOperation::SetExtendedAttribute &&
            it->operation != MutationOperation::RemoveExtendedAttribute) continue;
        std::string name;
        if (!WideToUtf8Strict(it->secondary_path, name) || name != name_utf8) continue;
        if (it->operation == MutationOperation::RemoveExtendedAttribute) return std::nullopt;
        return AppleXattrRecord{object_id, name, kAppleXattrDataEmbedded, it->inline_payload};
    }
    return LookupCommittedExtendedAttribute(object_id, name_utf8);
}

std::vector<AppleXattrRecord> MetadataStore::SnapshotWorkingExtendedAttributes(std::uint64_t object_id) const
{
    if (immutable_snapshot_view_)
    {
        std::vector<AppleXattrRecord> attributes;
        if (const auto owner = committed_extended_attributes_.find(object_id);
            owner != committed_extended_attributes_.end())
            for (const auto& [name, attribute] : owner->second) attributes.push_back(attribute);
        return attributes;
    }
    if (!working_inodes_.contains(object_id)) return {};
    std::set<std::string> names;
    if (const auto owner = committed_extended_attributes_.find(object_id); owner != committed_extended_attributes_.end())
        for (const auto& [name, attribute] : owner->second) names.insert(name);
    for (const auto index : pending_mutations_.WithObject(object_id))
    {
        const auto& mutation = pending_mutations_[index];
        if (mutation.object_id != object_id || mutation.operation != MutationOperation::SetExtendedAttribute) continue;
        std::string name;
        if (WideToUtf8Strict(mutation.secondary_path, name)) names.insert(std::move(name));
    }
    std::vector<AppleXattrRecord> result;
    result.reserve(names.size());
    // Reuse the working lookup's ordered replacement/removal and compression rules.
    for (const auto& name : names)
        if (auto attribute = LookupWorkingExtendedAttribute(object_id, name)) result.push_back(std::move(*attribute));
    return result;
}

struct MetadataStore::RawAttributeReadPlan
{
    std::uint64_t object_id = 0;
    std::uint64_t stream_id = 0;
    std::uint64_t logical_size = 0;
    std::vector<std::byte> embedded;
    std::shared_ptr<const std::vector<FileExtent>> extents;
};

struct MetadataStore::CompressionReadSnapshot
{
    const MetadataStore* store = nullptr;
    std::uint64_t object_id = 0;
    std::uint64_t logical_size = 0;
    std::shared_ptr<const RawAttributeReadPlan> decmpfs;
    std::shared_ptr<const RawAttributeReadPlan> resource;
};

std::shared_ptr<const MetadataStore::RawAttributeReadPlan> MetadataStore::SnapshotRawAttributeReadPlan(
    std::uint64_t object_id, const std::string& name_utf8) const
{
    if (!committed_inodes_.contains(object_id)) return {};
    const auto owner = committed_extended_attributes_.find(object_id);
    if (owner == committed_extended_attributes_.end()) return {};
    const auto found = owner->second.find(name_utf8);
    if (found == owner->second.end()) return {};
    const auto* attribute = &found->second;
    if (attribute->object_id != object_id || attribute->name_utf8 != name_utf8 ||
        (attribute->flags & ~(kAppleXattrDataEmbedded |
            kAppleXattrDataStream | kAppleXattrFileSystemOwned)) != 0) return {};
    const auto storage = attribute->flags & (kAppleXattrDataEmbedded | kAppleXattrDataStream);
    auto plan = std::make_shared<RawAttributeReadPlan>();
    plan->object_id = object_id;
    if (storage == kAppleXattrDataEmbedded)
    {
        plan->embedded = attribute->data;
        plan->logical_size = attribute->data.size();
        return plan;
    }
    if (storage != kAppleXattrDataStream || attribute->data.size() != kAppleXattrDataStreamBytes ||
        catalog::ReadU64LE(attribute->data, 24).value_or(1) != 0) return {};
    const auto stream_id = catalog::ReadU64LE(attribute->data, 0).value_or(0);
    const auto stream = committed_attribute_stream_extents_.find(stream_id);
    if (stream_id == 0 || stream == committed_attribute_stream_extents_.end() || !stream->second) return {};
    const auto allocated = catalog::ReadU64LE(attribute->data, 16).value_or(0);
    plan->logical_size = catalog::ReadU64LE(attribute->data, 8).value_or(0);
    if (plan->logical_size > allocated) return {};
    // This map is populated only by native ownership/refcount validation. Bind
    // its coverage to this exact descriptor too; never fall back to file extents.
    std::uint64_t covered = 0;
    for (const auto& extent : *stream->second)
    {
        if (extent.logical_offset != covered || extent.physical_address == 0 || extent.bytes == 0 ||
            extent.bytes > allocated - covered ||
            extent.physical_address > UINT64_MAX - extent.bytes) return {};
        covered += extent.bytes;
    }
    if (covered != allocated) return {};
    plan->stream_id = stream_id;
    plan->extents = stream->second;
    return plan;
}

bool MetadataStore::ReadRawAttributeRange(const RawAttributeReadPlan& plan,
    std::uint64_t offset, std::span<std::byte> destination, std::size_t& out_bytes_read) const
{
    out_bytes_read = 0;
    if (offset >= plan.logical_size || destination.empty()) return true;
    const auto count = static_cast<std::size_t>((std::min)(
        static_cast<std::uint64_t>(destination.size()), plan.logical_size - offset));
    if (plan.stream_id == 0)
    {
        std::copy_n(plan.embedded.begin() + static_cast<std::size_t>(offset), count, destination.begin());
        out_bytes_read = count;
        return true;
    }
    CommittedFileReadPlan raw;
    raw.object_id = plan.object_id;
    raw.logical_size = plan.logical_size;
    raw.extents_snapshot = plan.extents;
    if (!ReadCommittedFileRangeFromPlan(raw, {}, offset, count,
            destination.data(), destination.size(), out_bytes_read))
    {
        out_bytes_read = 0;
        return false;
    }
    return true;
}

bool MetadataStore::ReadCommittedExtendedAttributeRange(
    std::uint64_t object_id, const std::string& name_utf8, std::uint64_t offset,
    std::span<std::byte> destination, std::size_t& out_bytes_read) const
{
    out_bytes_read = 0;
    const auto plan = SnapshotRawAttributeReadPlan(object_id, name_utf8);
    return plan && ReadRawAttributeRange(*plan, offset, destination, out_bytes_read);
}

bool MetadataStore::DecodeCommittedCompressionRange(const CommittedFileReadPlan& plan,
    std::uint64_t offset, std::size_t bytes_to_read, std::vector<std::byte>& output) const
{
    if (recovery_required_ || !LookupCommittedExtendedAttribute(plan.object_id, "com.apple.decmpfs")) return false;
    const auto& snapshot = plan.compression_snapshot;
    if (!snapshot || snapshot->store != this || snapshot->object_id != plan.object_id ||
        snapshot->logical_size != plan.logical_size || !snapshot->decmpfs ||
        snapshot->decmpfs->object_id != plan.object_id) return false;
    const ApfsCompressionLimits limits; // Codec's bounded ordinary AFSC policy.
    if (snapshot->decmpfs->logical_size > limits.max_decmpfs_bytes) return false;
    try
    {
        std::vector<std::byte> decmpfs(static_cast<std::size_t>(snapshot->decmpfs->logical_size));
        std::size_t read = 0;
        if (!ReadRawAttributeRange(*snapshot->decmpfs, 0, decmpfs, read) || read != decmpfs.size()) return false;
        ApfsCompressionHeader header;
        if (!ApfsCompression::Inspect(decmpfs, limits, header) || header.uncompressed_size != plan.logical_size)
            return false;
        ApfsCompressionResourceReader resource;
        if (header.type == 4 || header.type == 8 || header.type == 10 || header.type == 12 || header.type == 14)
        {
            if (!snapshot->resource || snapshot->resource->object_id != plan.object_id) return false;
            resource.size = snapshot->resource->logical_size;
            // Own the immutable raw plan in the callback. No current namespace,
            // attribute map, provider or default-data extent lookup during I/O.
            resource.read = [this, fork = snapshot->resource](std::uint64_t at, std::span<std::byte> target) {
                std::size_t count = 0;
                return ReadRawAttributeRange(*fork, at, target, count) ? count : std::size_t{0};
            };
        }
        std::vector<std::byte> decoded;
        if (!ApfsCompression::DecodeRange(decmpfs, resource, offset, bytes_to_read, limits, decoded)) return false;
        output = std::move(decoded);
        return true;
    }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
    catch (...) { return false; } // Contain external-reader failures before output publication.
}

bool MetadataStore::HasSupportedCompressionRewriteHeader(std::uint64_t object_id, std::uint64_t logical_size) const
{
    try
    {
        const auto plan = SnapshotRawAttributeReadPlan(object_id, "com.apple.decmpfs");
        std::array<std::byte, 3802> descriptor{};
        if (!plan || plan->logical_size > descriptor.size()) return false;
        const auto bytes = std::span<std::byte>(descriptor).first(static_cast<std::size_t>(plan->logical_size));
        std::size_t read = 0;
        ApfsCompressionHeader header;
        return ReadRawAttributeRange(*plan, 0, bytes, read) && read == bytes.size() &&
            ApfsCompression::Inspect(bytes, {}, header) && header.uncompressed_size == logical_size &&
            CompressionRewrite::SupportsType(header.type);
    }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
}

bool MetadataStore::PrepareCompressionRewrite(const std::wstring& path, MutationRequest& out) const
{
    if (immutable_snapshot_view_) { out = {}; return false; }
    try
    {
    if (!CanUseAppleTransactionWriter() || recovery_required_) return false;
    const auto* inode = LookupCommittedInodeByPathView(path);
    if (!inode || inode->node_type != NodeType::RegularFile ||
        (inode->bsd_flags & kAppleBsdCompressedFlag) == 0 || !inode->private_id ||
        inode->data_physical_address != 0 || inode->allocation_size.value_or(0) != 0 ||
        inode->logical_size > CompressionRewrite::MaxLogicalBytes ||
        !HasSupportedCompressionRewriteHeader(inode->object_id, inode->logical_size)) return false;
    const auto extents = committed_read_extents_.find(inode->object_id);
    if (extents != committed_read_extents_.end() && !extents->second.empty()) return false;
    for (const auto& [id, other] : committed_inodes_)
        if (id != inode->object_id && other.private_id == inode->private_id) return false;
    const auto& checkpoint = *authoritative_apple_checkpoint_view_;
    const auto volume = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(), [&](const auto& entry) {
        return entry.superblock.object_id == context_.volume_object_id;
    });
    if (volume == checkpoint.volumes.end() || !volume->extentref_tree) return false;
    MetadataStoreDeviceSource device_source(*device_, known_chunks_);
    std::vector<catalog::BtreeRecord> records, references;
    std::string error;
    if (!ReadPlainVolumeObjects(device_source, checkpoint, context_.volume_object_id, {inode->object_id, inode->private_id}, {},
            records, references, error)) return false;
    for (const auto& record : records)
    {
        const auto key = catalog::ReadU64LE(record.key, 0).value_or(0);
        const auto id = key & 0x0fffffffffffffffULL;
        const auto type = key >> 60;
        if (id == inode->private_id && type == kAppleFsRecordTypeDstreamId)
        {
            AppleDataStreamIdRecord stream;
            if (!DecodeAppleDataStreamIdRecord(record, stream, error) || stream.reference_count != 1) return false;
        }
        if (id != inode->object_id) continue;
        if (type == kAppleFsRecordTypeCryptoState || type == kAppleFsRecordTypeFileInfo ||
            type == kAppleFsRecordTypeDirectoryStats) return false;
        if (type == kAppleFsRecordTypeXattr)
        {
            AppleXattrRecord attribute;
            if (!ApfsExtendedRecordCodec::DecodeXattr(record, attribute, error) ||
                (!IsOrdinaryAppleXattrName(attribute.name_utf8) && attribute.name_utf8 != "com.apple.decmpfs" &&
                    attribute.name_utf8 != "com.apple.ResourceFork")) return false;
            if ((attribute.flags & kAppleXattrDataStream) && !SnapshotRawAttributeReadPlan(id, attribute.name_utf8)) return false;
        }
    }
    const auto plan = SnapshotCommittedFileReadPlan(CanonicalPathKeyFromPath(path));
    if (!plan || !plan->HasCompressionReadCandidate()) return false;
    CompressionRewrite proof;
    proof.checkpoint = checkpoint_xid_; proof.object = inode->object_id;
    proof.generation = inode->xid ? inode->xid : inode->object_id;
    proof.private_id = inode->private_id; proof.size = inode->logical_size; proof.volume = context_.volume_object_id;
    const auto read_attribute = [&](const char* name, std::uint64_t limit, std::uint16_t& flags,
                                    std::vector<std::byte>& descriptor, std::vector<std::byte>& bytes) {
        const auto raw = LookupCommittedExtendedAttribute(inode->object_id, name);
        const auto snapshot = SnapshotRawAttributeReadPlan(inode->object_id, name);
        if (!raw || !snapshot || (raw->flags != kAppleXattrDataEmbedded && raw->flags != kAppleXattrDataStream) ||
            snapshot->logical_size > limit) return false;
        flags = raw->flags; descriptor = raw->data;
        bytes.resize(static_cast<std::size_t>(snapshot->logical_size));
        std::size_t count = 0;
        return ReadRawAttributeRange(*snapshot, 0, bytes, count) && count == bytes.size();
    };
    if (!read_attribute("com.apple.decmpfs", 3802, proof.decmpfs_flags, proof.decmpfs_descriptor, proof.decmpfs)) return false;
    ApfsCompressionHeader header;
    if (!ApfsCompression::Inspect(proof.decmpfs, {}, header) || header.uncompressed_size != proof.size) return false;
    proof.type = header.type;
    if (LookupCommittedExtendedAttribute(inode->object_id, "com.apple.ResourceFork") &&
        !read_attribute("com.apple.ResourceFork", CompressionRewrite::MaxResourceBytes,
            proof.resource_flags, proof.resource_descriptor, proof.resource)) return false;
    if (CompressionRewrite::UsesResourceFork(proof.type) && !proof.resource_flags) return false;
    std::array<std::uint8_t, 32> preserved_attributes{};
    std::vector<AppleXattrRecord> preserved_records;
    const auto preserved_owner = committed_extended_attributes_.find(inode->object_id);
    if (preserved_owner != committed_extended_attributes_.end())
    {
        if (preserved_owner->second.size() > 256) return false;
        for (const auto& [name, attribute] : preserved_owner->second) preserved_records.push_back(attribute);
    }
    if (!ComputeCompressionAttributeDigest(preserved_records,
        [&](const AppleXattrRecord& attribute, std::uint64_t at, std::span<std::byte> target) {
            const auto raw = SnapshotRawAttributeReadPlan(inode->object_id, attribute.name_utf8);
            std::size_t count = 0;
            return raw && ReadRawAttributeRange(*raw, at, target, count) && count == target.size();
        }, preserved_attributes)) return false;
    proof.preserved_attributes_sha256 = preserved_attributes;
    // Authenticate every compressed block, including the final one, before any
    // working inode, allocator, xattr or payload state is touched.
    std::vector<std::byte> decoded;
    for (std::uint64_t at = 0;;)
    {
        const auto count = static_cast<std::size_t>((std::min)(std::uint64_t{65536}, proof.size-at));
        if (!DecodeCommittedCompressionRange(*plan, at, count, decoded) || decoded.size() != count) return false;
        at += count;
        if (at == proof.size) break;
    }
    MutationRequest result;
    result.operation = MutationOperation::RewriteCompressedContent; result.path = path;
    result.object_id = proof.object; result.generation = proof.generation;
    result.inline_payload = EncodeCompressionRewrite(proof); result.length = result.inline_payload.size();
    CompressionRewrite checked;
    if (!DecodeCompressionRewrite(result.inline_payload, checked)) return false;
    out = std::move(result);
    return true;
    }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
}

bool MetadataStore::CompressionRewriteFromWal(const WriteAheadLog::Record& record, MutationRequest& out)
{
    if (record.operation != WriteAheadLog::OperationKind::RewriteCompressedContent ||
        !WriteAheadLog::CompressionRewriteIsConsistent(record)) return false;
    const auto count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, record.path_utf8.data(),
        static_cast<int>(record.path_utf8.size()), nullptr, 0);
    if (count <= 0) return false;
    MutationRequest result;
    result.operation = MutationOperation::RewriteCompressedContent;
    result.path.resize(count);
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, record.path_utf8.data(),
            static_cast<int>(record.path_utf8.size()), result.path.data(), count) != count) return false;
    result.object_id = record.object_id; result.generation = record.parent_object_id;
    result.inline_payload = record.inline_payload; result.length = result.inline_payload.size();
    out = std::move(result);
    return true;
}

std::optional<MetadataStore::DirectoryLink> MetadataStore::LookupCommittedDirectoryLinkByPath(
    const std::wstring& path) const
{
    const auto normalized = NormalizePath(path);
    if (normalized.empty() || IsRootPath(normalized)) return std::nullopt;
    const auto* parent = LookupCommittedInodeByPathView(ParentPath(normalized));
    if (parent == nullptr || !parent->is_directory) return std::nullopt;
    const auto key = BuildWorkingDirectoryLinkIndexKey(parent->object_id, LeafName(normalized));
    const auto found = committed_directory_link_index_.find(key);
    if (found == committed_directory_link_index_.end() || found->second >= committed_directory_links_.size())
        return std::nullopt;
    const auto& link = committed_directory_links_[found->second];
    if (link.parent_object_id != parent->object_id || CanonicalNameKey(link.entry_name) != key.entry_name)
        return std::nullopt;
    return link;
}

std::optional<std::vector<MetadataStore::InodeRecord>> MetadataStore::SnapshotCommittedDirectoryChildInodes(
    std::uint64_t parent_object_id) const
{
    if (parent_object_id == 0)
    {
        return std::nullopt;
    }

    const auto parent_it = committed_inodes_.find(parent_object_id);
    if (parent_it == committed_inodes_.end() || !parent_it->second.is_directory)
    {
        return std::nullopt;
    }

    const auto links_it = committed_directory_link_indices_by_parent_.find(parent_object_id);
    if (links_it == committed_directory_link_indices_by_parent_.end())
    {
        return std::vector<InodeRecord>{};
    }

    std::vector<std::size_t> link_indices(links_it->second.begin(), links_it->second.end());
    std::sort(link_indices.begin(), link_indices.end());
    std::vector<InodeRecord> result;
    result.reserve(link_indices.size());
    for (const auto link_index : link_indices)
    {
        if (link_index >= committed_directory_links_.size())
        {
            return std::nullopt;
        }
        const auto& link = committed_directory_links_[link_index];
        const auto child_it = committed_inodes_.find(link.child_object_id);
        if (link.parent_object_id != parent_object_id || child_it == committed_inodes_.end())
        {
            return std::nullopt;
        }

        auto child = child_it->second;
        child.parent_object_id = parent_object_id;
        child.name = link.entry_name;
        child.name_utf8 = link.entry_name_utf8;
        child.full_path = parent_it->second.full_path;
        if (!IsRootPath(child.full_path))
        {
            child.full_path.push_back(L'\\');
        }
        child.full_path.append(link.entry_name);
        result.push_back(std::move(child));
    }
    return result;
}

std::vector<MetadataStore::InodeRecord> MetadataStore::SnapshotCommittedInodes() const
{
    ScopedPerfTimer perf_scope(snapshot_committed_inodes_perf_);
    const auto* ordered_entries = OrderedCommittedInodeEntries();
    if (!ordered_entries)
    {
        return {};
    }

    std::vector<InodeRecord> result;
    result.reserve(ordered_entries->size());
    for (const auto& entry : *ordered_entries)
    {
        if (entry.inode == nullptr)
        {
            return {};
        }
        result.push_back(*entry.inode);
    }
    return result;
}

std::vector<MetadataStore::CommittedInodeChange> MetadataStore::SnapshotLastCommittedInodeChanges() const
{
    return last_committed_inode_changes_;
}

std::vector<MetadataStore::CommittedInodeChange> MetadataStore::TakeLastCommittedInodeChanges()
{
    ScopedPerfTimer perf_scope(take_last_committed_inode_changes_perf_);
    return std::exchange(last_committed_inode_changes_, {});
}

bool MetadataStore::SetCommittedReadExtents(std::uint64_t object_id, std::vector<FileExtent> extents)
{
    if (immutable_snapshot_view_) return false;
    if (object_id == 0)
    {
        return false;
    }
    if (extents.empty())
    {
        committed_read_extents_[object_id] = {};
        working_read_extents_[object_id] = {};
        InvalidateCommittedReadExtentSnapshotCacheForObject(object_id);
        return true;
    }

    std::vector<FileExtent> normalized;
    std::vector<FileExtent> sorted_extents_storage;
    const auto* sorted_extents = SortedOrCopiedFileExtents(extents, sorted_extents_storage);
    normalized.reserve(sorted_extents->size());
    std::uint64_t previous_end = 0;
    bool has_previous = false;
    for (const auto& extent : *sorted_extents)
    {
        if (extent.bytes == 0)
        {
            return false;
        }
        if (extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes) ||
            extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }
        if (!normalized.empty())
        {
            const auto& previous = normalized.back();
            if (extent.logical_offset == previous.logical_offset &&
                extent.bytes == previous.bytes &&
                extent.physical_address == previous.physical_address)
            {
                continue;
            }
        }
        if (has_previous && extent.logical_offset < previous_end)
        {
            return false;
        }

        previous_end = extent.logical_offset + extent.bytes;
        has_previous = true;
        normalized.push_back(extent);
    }

    if (normalized.empty())
    {
        committed_read_extents_[object_id] = {};
        working_read_extents_[object_id] = {};
    }
    else
    {
        committed_read_extents_[object_id] = std::move(normalized);
        working_read_extents_[object_id] = committed_read_extents_[object_id];
    }
    InvalidateCommittedReadExtentSnapshotCacheForObject(object_id);
    return true;
}

bool ExtentEndsBeforeOrAt(const MetadataStore::FileExtent& extent, std::uint64_t logical_offset)
{
    return extent.logical_offset + extent.bytes <= logical_offset;
}

bool MetadataStore::ReadCommittedFileRange(
    const std::wstring& path,
    std::uint64_t offset,
    std::size_t bytes_to_read,
    std::vector<std::byte>& out_payload) const
{
    // Preserve the legacy vector semantics for ordinary files. Compressed
    // reads stage inside the decoder, including failures and zero-byte reads.
    const auto* inode = LookupCommittedInodeByPathView(path);
    if (inode != nullptr && !inode->is_directory)
    {
        const auto attributes = committed_extended_attributes_.find(inode->object_id);
        if ((inode->bsd_flags & kAppleBsdCompressedFlag) != 0 ||
            (attributes != committed_extended_attributes_.end() && attributes->second.contains("com.apple.decmpfs")))
        {
            const auto plan = SnapshotCommittedFileReadPlan(CanonicalPathKeyFromPath(path));
            return plan && DecodeCommittedCompressionRange(*plan, offset, bytes_to_read, out_payload);
        }
    }
    out_payload.clear();
    if (bytes_to_read == 0)
    {
        std::size_t bytes_read = 0;
        return ReadCommittedFileRangeInto(path, offset, bytes_to_read, nullptr, 0, bytes_read);
    }

    out_payload.resize(bytes_to_read);
    std::size_t bytes_read = 0;
    if (!ReadCommittedFileRangeInto(
            path,
            offset,
            bytes_to_read,
            out_payload.data(),
            out_payload.size(),
            bytes_read))
    {
        out_payload.clear();
        return false;
    }

    out_payload.resize(bytes_read);
    return true;
}

bool MetadataStore::ReadCommittedFileRangeInto(
    const std::wstring& path,
    std::uint64_t offset,
    std::size_t bytes_to_read,
    std::byte* destination,
    std::size_t destination_size,
    std::size_t& out_bytes_read) const
{
    return ReadCommittedFileRangeIntoCanonicalPathKey(
        CanonicalPathKeyFromPath(path),
        path,
        offset,
        bytes_to_read,
        destination,
        destination_size,
        out_bytes_read);
}

std::optional<MetadataStore::CommittedFileReadPlan>
MetadataStore::SnapshotCommittedFileReadPlan(
    const std::wstring& canonical_path_key, std::uint64_t object_id) const
{
    // A save can give the file its new name before the caller hears of it, so
    // a known object is found by its number.
    const InodeRecord* inode = nullptr;
    if (object_id == 0)
    {
        inode = LookupCommittedInodeByCanonicalPathKeyView(canonical_path_key);
    }
    else if (const auto found = committed_inodes_.find(object_id); found != committed_inodes_.end())
    {
        inode = &found->second;
    }
    if (inode == nullptr || inode->is_directory)
    {
        return std::nullopt;
    }

    CommittedFileReadPlan plan{};
    plan.object_id = inode->object_id;
    plan.logical_size = inode->logical_size;
    plan.data_physical_address = inode->data_physical_address;
    const auto attributes = committed_extended_attributes_.find(inode->object_id);
    plan.unsupported_content_transform = (inode->bsd_flags & kAppleBsdCompressedFlag) != 0 ||
        (attributes != committed_extended_attributes_.end() &&
            attributes->second.contains("com.apple.decmpfs"));
    if (plan.unsupported_content_transform)
    {
        // Snapshot creation performs metadata work only, never device I/O.
        // Capture a fenced candidate for every unsupported transform backed
        // by a bounded decmpfs record, including undecodable and zero-size
        // sources: the candidate admits the native decoder but never certifies
        // bytes (DecodeCommittedCompressionRange revalidates size, identity,
        // and checksums, then fails closed), so reads can never fall through
        // to raw compressed bytes. This resolves the zero-size-owner guard:
        // logical size stays fail-closed while the mutation guard is retained
        // uniformly, instead of depending on successful decoding.
        const auto decmpfs = SnapshotRawAttributeReadPlan(inode->object_id, "com.apple.decmpfs");
        if (inode->node_type == NodeType::RegularFile && decmpfs &&
            decmpfs->logical_size <= ApfsCompressionLimits{}.max_decmpfs_bytes)
        {
            auto snapshot = std::make_shared<CompressionReadSnapshot>();
            snapshot->store = this;
            snapshot->object_id = inode->object_id;
            snapshot->logical_size = inode->logical_size;
            snapshot->decmpfs = decmpfs;
            snapshot->resource = SnapshotRawAttributeReadPlan(inode->object_id, "com.apple.ResourceFork");
            plan.compression_snapshot = std::move(snapshot);
        }
        return plan;
    }
    const auto sparse_extents = committed_read_extents_.find(inode->object_id);
    if (inode->node_type == NodeType::RegularFile && inode->logical_size && inode->allocation_size == 0 &&
        inode->data_physical_address == 0 && (inode->internal_flags & kAppleInodeSparseFlag) &&
        (sparse_extents == committed_read_extents_.end() || sparse_extents->second.empty()))
    {
        plan.single_extent = {0, 0, inode->logical_size};
        plan.has_single_extent = true;
        return plan;
    }
    if (auto extents_it = committed_read_extents_.find(inode->object_id);
        extents_it != committed_read_extents_.end())
    {
        const auto& extents = extents_it->second;
        if (extents.size() == 1 &&
            extents.front().logical_offset == 0 &&
            extents.front().bytes >= inode->logical_size)
        {
            plan.single_extent = extents.front();
            plan.has_single_extent = true;
        }
        else
        {
            auto cache_it = committed_read_extent_snapshot_cache_.find(inode->object_id);
            if (cache_it != committed_read_extent_snapshot_cache_.end() &&
                cache_it->second.extents != nullptr)
            {
                cache_it->second.last_use = ++committed_read_extent_snapshot_cache_use_;
                plan.extents_snapshot = cache_it->second.extents;
                committed_read_extent_snapshot_cache_hit_count_.fetch_add(
                    1,
                    std::memory_order_relaxed);
            }
            else
            {
                auto snapshot = std::make_shared<const std::vector<FileExtent>>(extents);
                plan.extents_snapshot = snapshot;
                committed_read_extent_snapshot_cache_miss_count_.fetch_add(
                    1,
                    std::memory_order_relaxed);

                const auto snapshot_bytes = static_cast<std::uint64_t>(
                    extents.size() * sizeof(FileExtent));
                if (snapshot_bytes <= kCommittedReadExtentSnapshotCacheMaxBytes)
                {
                    while (!committed_read_extent_snapshot_cache_.empty() &&
                           (committed_read_extent_snapshot_cache_.size() >=
                                kCommittedReadExtentSnapshotCacheMaxEntries ||
                            committed_read_extent_snapshot_cache_bytes_ >
                                kCommittedReadExtentSnapshotCacheMaxBytes - snapshot_bytes))
                    {
                        const auto oldest = std::min_element(
                            committed_read_extent_snapshot_cache_.begin(),
                            committed_read_extent_snapshot_cache_.end(),
                            [](const auto& left, const auto& right)
                            {
                                return left.second.last_use < right.second.last_use;
                            });
                        if (oldest == committed_read_extent_snapshot_cache_.end())
                        {
                            break;
                        }
                        committed_read_extent_snapshot_cache_bytes_ -= static_cast<std::uint64_t>(
                            oldest->second.extents != nullptr
                                ? oldest->second.extents->size() * sizeof(FileExtent)
                                : 0);
                        committed_read_extent_snapshot_cache_.erase(oldest);
                    }

                    const auto cache_entry = committed_read_extent_snapshot_cache_.emplace(
                        inode->object_id,
                        CommittedReadExtentSnapshotCacheEntry{
                            snapshot,
                            ++committed_read_extent_snapshot_cache_use_});
                    if (cache_entry.second)
                    {
                        committed_read_extent_snapshot_cache_bytes_ += snapshot_bytes;
                    }
                    else
                    {
                        cache_entry.first->second.extents = snapshot;
                        cache_entry.first->second.last_use =
                            ++committed_read_extent_snapshot_cache_use_;
                    }
                }
            }
        }
    }
    return plan;
}

bool MetadataStore::ReadCommittedFileRangeIntoCanonicalPathKey(
    const std::wstring& canonical_path_key,
    const std::wstring& trace_path,
    std::uint64_t offset,
    std::size_t bytes_to_read,
    std::byte* destination,
    std::size_t destination_size,
    std::size_t& out_bytes_read) const
{
    const auto plan = SnapshotCommittedFileReadPlan(canonical_path_key);
    if (!plan.has_value())
    {
        out_bytes_read = 0;
        TraceReadFailure(trace_path, 0, offset, bytes_to_read, L"InodeMissingOrDirectory");
        return false;
    }
    return ReadCommittedFileRangeFromPlan(
        *plan,
        trace_path,
        offset,
        bytes_to_read,
        destination,
        destination_size,
        out_bytes_read);
}

bool MetadataStore::ReadCommittedFileRangeFromPlan(
    const CommittedFileReadPlan& plan,
    const std::wstring& path,
    std::uint64_t offset,
    std::size_t bytes_to_read,
    std::byte* destination,
    std::size_t destination_size,
    std::size_t& out_bytes_read) const
{
    ScopedPerfTimer perf_scope(read_committed_range_perf_);

    out_bytes_read = 0;
    if (immutable_snapshot_view_ && plan.logical_size != 0 && !plan.compression_snapshot && !plan.has_single_extent &&
        (!plan.extents_snapshot || plan.extents_snapshot->empty())) return false;
    if (bytes_to_read > destination_size || (bytes_to_read > 0 && destination == nullptr))
    {
        return false;
    }

    if (plan.unsupported_content_transform || plan.compression_snapshot)
    {
        std::vector<std::byte> decoded;
        if (!DecodeCommittedCompressionRange(plan, offset, bytes_to_read, decoded))
        {
            TraceReadFailure(path, plan.object_id, offset, bytes_to_read, L"CompressedContentReadFailed");
            return false;
        }
        if (!decoded.empty()) std::copy(decoded.begin(), decoded.end(), destination);
        out_bytes_read = decoded.size();
        return true;
    }
    if (bytes_to_read == 0 || offset >= plan.logical_size)
    {
        return true;
    }

    const auto available_u64 = plan.logical_size - offset;
    const auto available_bytes = available_u64 > static_cast<std::uint64_t>(bytes_to_read)
        ? bytes_to_read
        : static_cast<std::size_t>(available_u64);

    out_bytes_read = available_bytes;

    if (plan.has_single_extent ||
        (plan.extents_snapshot != nullptr && !plan.extents_snapshot->empty()))
    {
        const auto request_begin = offset;
        const auto request_end = offset + static_cast<std::uint64_t>(available_bytes);

        // Most ordinary small files are represented by one extent covering
        // the whole logical file. Avoid entering the fragmented extent state
        // machine for that common read shape.
        if (plan.has_single_extent)
        {
            const auto& extent = plan.single_extent;
            if (extent.physical_address == 0)
            {
                std::fill_n(destination, available_bytes, std::byte{0});
                committed_single_extent_read_fast_path_count_.fetch_add(
                    1,
                    std::memory_order_relaxed);
                return true;
            }
            if (extent.physical_address >
                (std::numeric_limits<std::uint64_t>::max() - offset))
            {
                TraceReadFailure(
                    path,
                    plan.object_id,
                    offset,
                    available_bytes,
                    L"SingleExtentPhysicalOverflow");
                return false;
            }

            const auto physical_offset = extent.physical_address + offset;
            std::size_t bytes_read = 0;
            if (!device_->ReadInto(
                    physical_offset,
                    destination,
                    available_bytes,
                    bytes_read))
            {
                TraceReadFailure(
                    path,
                    plan.object_id,
                    physical_offset,
                    available_bytes,
                    L"SingleExtentDeviceReadFailed");
                return false;
            }
            if (bytes_read < available_bytes)
            {
                TraceReadFailure(
                    path,
                    plan.object_id,
                    physical_offset,
                    available_bytes,
                    L"SingleExtentDeviceShortRead");
                return false;
            }
            committed_single_extent_read_fast_path_count_.fetch_add(
                1,
                std::memory_order_relaxed);
            return true;
        }

        const auto& extents = *plan.extents_snapshot;

        auto extent_it = std::lower_bound(
            extents.begin(),
            extents.end(),
            request_begin,
            ExtentEndsBeforeOrAt);
        auto zero_fill_range = [&](std::uint64_t begin, std::uint64_t end) -> bool
        {
            if (begin >= end)
            {
                return begin == end;
            }
            if (begin < request_begin || end > request_end)
            {
                return false;
            }
            const auto destination_offset = static_cast<std::size_t>(begin - request_begin);
            const auto zero_bytes = static_cast<std::size_t>(end - begin);
            if (destination_offset > available_bytes ||
                zero_bytes > (available_bytes - destination_offset))
            {
                return false;
            }
            std::fill_n(destination + destination_offset, zero_bytes, std::byte{0});
            return true;
        };
        struct ReadRun
        {
            std::uint64_t physical_offset = 0;
            std::uint64_t logical_end = 0;
            std::size_t destination_offset = 0;
            std::size_t bytes = 0;
            bool active = false;
        } read_run;
        const auto flush_read_run = [&]() -> bool
        {
            if (!read_run.active)
            {
                return true;
            }

            std::size_t run_read = 0;
            if (!device_->ReadInto(
                    read_run.physical_offset,
                    destination + read_run.destination_offset,
                    read_run.bytes,
                    run_read) ||
                run_read > read_run.bytes)
            {
                TraceReadFailure(
                    path,
                    plan.object_id,
                    read_run.physical_offset,
                    read_run.bytes,
                    L"ExtentDeviceReadFailed");
                return false;
            }
            if (run_read < read_run.bytes)
            {
                TraceReadFailure(
                    path,
                    plan.object_id,
                    read_run.physical_offset,
                    read_run.bytes,
                    L"ExtentDeviceShortRead");
                return false;
            }

            read_run.active = false;
            return true;
        };
        std::uint64_t covered_until = request_begin;
        for (; extent_it != extents.end(); ++extent_it)
        {
            const auto& extent = *extent_it;
            const auto extent_begin = extent.logical_offset;
            if (extent.bytes > (std::numeric_limits<std::uint64_t>::max() - extent_begin))
            {
                TraceReadFailure(path, plan.object_id, offset, available_bytes, L"ExtentLogicalOverflow");
                return false;
            }
            const auto extent_end = extent.logical_offset + extent.bytes;
            if (extent_begin >= request_end)
            {
                break;
            }

            const auto chunk_begin = std::max(request_begin, extent_begin);
            const auto chunk_end = std::min(request_end, extent_end);
            if (chunk_end <= chunk_begin)
            {
                continue;
            }
            if (chunk_begin > covered_until &&
                (!flush_read_run() || !zero_fill_range(covered_until, chunk_begin)))
            {
                return false;
            }
            const auto chunk_bytes = static_cast<std::size_t>(chunk_end - chunk_begin);
            if (extent.physical_address == 0)
            {
                if (!flush_read_run())
                {
                    return false;
                }
                const auto zero_begin = (std::max)(chunk_begin, covered_until);
                if (!zero_fill_range(zero_begin, chunk_end))
                {
                    return false;
                }
                covered_until = (std::max)(covered_until, chunk_end);
                continue;
            }
            if (extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - (chunk_begin - extent_begin)))
            {
                TraceReadFailure(path, plan.object_id, offset, available_bytes, L"ExtentPhysicalOverflow");
                return false;
            }
            const auto physical_offset = extent.physical_address + (chunk_begin - extent_begin);
            if (physical_offset > (std::numeric_limits<std::uint64_t>::max() - chunk_bytes))
            {
                TraceReadFailure(path, plan.object_id, physical_offset, chunk_bytes, L"ExtentPhysicalOverflow");
                return false;
            }

            const auto destination_offset = static_cast<std::size_t>(chunk_begin - request_begin);
            if (destination_offset > available_bytes ||
                chunk_bytes > (available_bytes - destination_offset))
            {
                return false;
            }

            const auto can_extend_read_run =
                read_run.active &&
                chunk_begin == read_run.logical_end &&
                read_run.physical_offset <= (std::numeric_limits<std::uint64_t>::max() - read_run.bytes) &&
                physical_offset == read_run.physical_offset + read_run.bytes &&
                read_run.destination_offset <= available_bytes &&
                read_run.bytes <= (available_bytes - read_run.destination_offset) &&
                chunk_bytes <= (available_bytes - read_run.destination_offset - read_run.bytes);
            if (can_extend_read_run)
            {
                read_run.bytes += chunk_bytes;
                read_run.logical_end = chunk_end;
            }
            else
            {
                if (!flush_read_run())
                {
                    return false;
                }
                read_run.physical_offset = physical_offset;
                read_run.logical_end = chunk_end;
                read_run.destination_offset = destination_offset;
                read_run.bytes = chunk_bytes;
                read_run.active = true;
            }
            covered_until = (std::max)(covered_until, chunk_end);
        }
        if (!flush_read_run())
        {
            return false;
        }
        if (covered_until < request_end &&
            !zero_fill_range(covered_until, request_end))
        {
            return false;
        }
        return true;
    }

    if (plan.data_physical_address == 0 || plan.logical_size == 0)
    {
        TraceReadFailure(path, plan.object_id, offset, available_bytes, L"NoDataExtent");
        return false;
    }

    if (plan.data_physical_address > (std::numeric_limits<std::uint64_t>::max() - offset))
    {
        TraceReadFailure(path, plan.object_id, offset, available_bytes, L"SingleExtentPhysicalOverflow");
        return false;
    }
    const auto physical_offset = plan.data_physical_address + offset;

    std::size_t bytes_read = 0;
    if (!device_->ReadInto(physical_offset, destination, available_bytes, bytes_read))
    {
        TraceReadFailure(path, plan.object_id, physical_offset, available_bytes, L"SingleExtentDeviceReadFailed");
        return false;
    }

    if (bytes_read < available_bytes)
    {
        TraceReadFailure(path, plan.object_id, physical_offset, available_bytes, L"SingleExtentDeviceShortRead");
        return false;
    }

    return true;
}

bool MetadataStore::WritePreparedFileRange(
    const std::wstring& path,
    std::uint64_t offset,
    std::span<const std::byte> payload)
{
    if (immutable_snapshot_view_) return false;
    if (payload.empty())
    {
        return true;
    }
    if (!IsNativeWriteReady() || !commit_path_ready_ || !write_device_allowed_)
    {
        return false;
    }
    if (payload.size() > static_cast<std::size_t>(std::numeric_limits<std::uint64_t>::max() - offset))
    {
        return false;
    }

    const auto normalized_path = NormalizePath(path);
    const auto path_key = CanonicalPathKeyFromNormalizedPath(normalized_path);
    auto inode = LookupWorkingInodeByCanonicalPathKey(path_key);
    if (!inode.has_value() ||
        inode->is_directory ||
        inode->logical_size == 0 ||
        offset > inode->logical_size ||
        static_cast<std::uint64_t>(payload.size()) > (inode->logical_size - offset))
    {
        return false;
    }

    std::vector<FileExtent> selected_extents;
    const std::vector<FileExtent>* extents = nullptr;
    if (auto pending_extents_it = pending_read_extent_updates_.find(inode->object_id);
        pending_extents_it != pending_read_extent_updates_.end())
    {
        extents = &pending_extents_it->second;
    }
    else if (auto working_extents_it = working_read_extents_.find(inode->object_id);
             working_extents_it != working_read_extents_.end())
    {
        extents = &working_extents_it->second;
    }
    else if (auto committed_extents_it = committed_read_extents_.find(inode->object_id);
             committed_extents_it != committed_read_extents_.end())
    {
        extents = &committed_extents_it->second;
    }
    else if (inode->data_physical_address != 0)
    {
        selected_extents.push_back(FileExtent{ 0, inode->data_physical_address, inode->logical_size });
        extents = &selected_extents;
    }

    if (extents == nullptr)
    {
        return false;
    }

    return WritePreparedFileRangeFromExtents(inode->object_id, *extents, offset, payload);
}

bool MetadataStore::WritePreparedFileRangeFromExtents(
    std::uint64_t object_id,
    const std::vector<FileExtent>& extents,
    std::uint64_t offset,
    std::span<const std::byte> payload)
{
    if (payload.empty())
    {
        return true;
    }

    const auto request_begin = offset;
    if (payload.size() > static_cast<std::size_t>(
            (std::numeric_limits<std::uint64_t>::max)() - request_begin))
    {
        return false;
    }
    const auto request_end = offset + static_cast<std::uint64_t>(payload.size());
    auto extent_it = std::lower_bound(
        extents.begin(),
        extents.end(),
        request_begin,
        ExtentEndsBeforeOrAt);

    // Most Explorer writes stay within the file's single physical extent.
    // Avoid building the general fragmented-write vectors for that case.
    if (extent_it != extents.end())
    {
        const auto& extent = *extent_it;
        if (extent.bytes != 0 &&
            extent.logical_offset <= request_begin &&
            extent.logical_offset <= (std::numeric_limits<std::uint64_t>::max() - extent.bytes) &&
            request_end <= (extent.logical_offset + extent.bytes) &&
            extent.physical_address != 0 &&
            extent.physical_address <= (std::numeric_limits<std::uint64_t>::max() -
                                        (request_begin - extent.logical_offset)))
        {
            const auto physical_offset = extent.physical_address + (request_begin - extent.logical_offset);
            if (device_->Write(physical_offset, payload))
            {
                prepared_payload_single_extent_direct_write_count_.fetch_add(1, std::memory_order_relaxed);
                RememberPreparedPayloadRange(object_id, offset, static_cast<std::uint64_t>(payload.size()));
                return true;
            }
            return false;
        }
    }

    auto cursor = request_begin;
    constexpr std::size_t kInlineWriteSpanCount = 8;
    std::array<BlockDevice::WriteSpan, kInlineWriteSpanCount> inline_block_writes{};
    std::vector<BlockDevice::WriteSpan> block_writes;
    std::size_t block_write_count = 0;
    bool block_writes_use_heap = false;
    const auto remaining_extent_count = static_cast<std::size_t>(extents.end() - extent_it);
    const auto append_block_write = [&](BlockDevice::WriteSpan write)
    {
        if (!block_writes_use_heap && block_write_count < inline_block_writes.size())
        {
            inline_block_writes[block_write_count++] = write;
            return;
        }

        if (!block_writes_use_heap)
        {
            block_writes.reserve(std::min<std::size_t>(remaining_extent_count, 16));
            block_writes.insert(
                block_writes.end(),
                inline_block_writes.begin(),
                inline_block_writes.begin() + static_cast<std::ptrdiff_t>(block_write_count));
            block_writes_use_heap = true;
        }
        block_writes.push_back(write);
        ++block_write_count;
    };
    for (; extent_it != extents.end() && cursor < request_end; ++extent_it)
    {
        const auto& extent = *extent_it;
        if (extent.bytes == 0)
        {
            continue;
        }
        if (extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }

        const auto extent_begin = extent.logical_offset;
        const auto extent_end = extent.logical_offset + extent.bytes;
        if (extent_begin > cursor)
        {
            return false;
        }
        if (extent_end <= cursor)
        {
            continue;
        }
        if (extent.physical_address == 0)
        {
            return false;
        }

        const auto chunk_begin = std::max(cursor, extent_begin);
        const auto chunk_end = std::min(request_end, extent_end);
        if (chunk_end <= chunk_begin)
        {
            continue;
        }
        if (extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - (chunk_begin - extent_begin)))
        {
            return false;
        }

        const auto source_offset = static_cast<std::size_t>(chunk_begin - request_begin);
        const auto chunk_bytes = static_cast<std::size_t>(chunk_end - chunk_begin);
        if (source_offset > payload.size() ||
            chunk_bytes > (payload.size() - source_offset))
        {
            return false;
        }

        const auto physical_offset = extent.physical_address + (chunk_begin - extent_begin);
        if (physical_offset > (std::numeric_limits<std::uint64_t>::max() - chunk_bytes))
        {
            return false;
        }

        append_block_write(BlockDevice::WriteSpan{
            physical_offset,
            payload.subspan(source_offset, chunk_bytes),
            payload.data(),
        });

        cursor = chunk_end;
    }

    if (cursor != request_end)
    {
        return false;
    }

    if (block_write_count == 1)
    {
        const auto& write = block_writes_use_heap
            ? block_writes.front()
            : inline_block_writes.front();
        if (!device_->Write(write.offset_bytes, write.buffer))
        {
            return false;
        }
    }
    else if (block_write_count != 0)
    {
        // BlockDevice::WriteBatch owns the same ordering and overlap decision:
        // it reorders only disjoint spans and retains logical order for aliases.
        // Avoid rebuilding a second physical-range vector here.
        const auto write_span = block_writes_use_heap
            ? std::span<const BlockDevice::WriteSpan>(block_writes.data(), block_writes.size())
            : std::span<const BlockDevice::WriteSpan>(inline_block_writes.data(), block_write_count);
        if (!device_->WriteBatch(write_span))
        {
            return false;
        }
    }

    RememberPreparedPayloadRange(object_id, offset, static_cast<std::uint64_t>(payload.size()));
    return true;
}

MetadataStore::PayloadRangeByteDelta MetadataStore::RememberPayloadRange(
    std::unordered_map<std::uint64_t, std::vector<PreparedPayloadRange>>& ranges_by_object,
    std::uint64_t object_id,
    std::uint64_t offset,
    std::uint64_t bytes)
{
    if (object_id == 0 || bytes == 0)
    {
        return {};
    }
    if (offset > (std::numeric_limits<std::uint64_t>::max() - bytes))
    {
        return {};
    }

    auto& ranges = ranges_by_object[object_id];
    const auto range_end = offset + bytes;
    const auto full_merge = [&]() -> PayloadRangeByteDelta
    {
        const auto previous_bytes = SumPayloadRangeBytes(ranges);
        pending_payload_range_full_merge_count_.fetch_add(1, std::memory_order_relaxed);
        ranges.push_back(PreparedPayloadRange{ offset, bytes });
        std::sort(
            ranges.begin(),
            ranges.end(),
            [](const PreparedPayloadRange& lhs, const PreparedPayloadRange& rhs)
            {
                if (lhs.offset == rhs.offset)
                {
                    return lhs.bytes < rhs.bytes;
                }
                return lhs.offset < rhs.offset;
            });

        std::size_t merged_count = 0;
        for (std::size_t read_index = 0; read_index < ranges.size(); ++read_index)
        {
            const auto range = ranges[read_index];
            if (range.bytes == 0 ||
                range.offset > (std::numeric_limits<std::uint64_t>::max() - range.bytes))
            {
                continue;
            }
            if (merged_count == 0)
            {
                ranges[merged_count++] = range;
                continue;
            }

            auto& previous = ranges[merged_count - 1];
            const auto previous_end = previous.offset + previous.bytes;
            const auto candidate_end = range.offset + range.bytes;
            if (range.offset <= previous_end)
            {
                if (candidate_end > previous_end)
                {
                    previous.bytes = candidate_end - previous.offset;
                }
                continue;
            }

            ranges[merged_count++] = range;
        }

        ranges.resize(merged_count);
        const auto updated_bytes = SumPayloadRangeBytes(ranges);
        if (updated_bytes >= previous_bytes)
        {
            return PayloadRangeByteDelta{ updated_bytes - previous_bytes, 0 };
        }
        return PayloadRangeByteDelta{ 0, previous_bytes - updated_bytes };
    };
    if (ranges.empty())
    {
        ranges.push_back(PreparedPayloadRange{ offset, bytes });
        pending_payload_range_local_merge_count_.fetch_add(1, std::memory_order_relaxed);
        return PayloadRangeByteDelta{ bytes, 0 };
    }

    auto& last = ranges.back();
    if (last.bytes != 0 &&
        last.offset <= offset &&
        last.offset <= (std::numeric_limits<std::uint64_t>::max() - last.bytes))
    {
        const auto last_end = last.offset + last.bytes;
        if (offset > last_end)
        {
            ranges.push_back(PreparedPayloadRange{ offset, bytes });
            pending_payload_range_local_merge_count_.fetch_add(1, std::memory_order_relaxed);
            return PayloadRangeByteDelta{ bytes, 0 };
        }
        const auto added_bytes = range_end > last_end ? range_end - last_end : 0;
        if (range_end > last_end)
        {
            last.bytes = range_end - last.offset;
        }
        pending_payload_range_local_merge_count_.fetch_add(1, std::memory_order_relaxed);
        return PayloadRangeByteDelta{ added_bytes, 0 };
    }

    bool sorted_and_valid = true;
    std::uint64_t previous_offset = 0;
    std::uint64_t previous_end = 0;
    bool have_previous = false;
    for (const auto& range : ranges)
    {
        if (range.bytes == 0 ||
            range.offset > (std::numeric_limits<std::uint64_t>::max() - range.bytes) ||
            (have_previous && (range.offset < previous_offset || range.offset <= previous_end)))
        {
            sorted_and_valid = false;
            break;
        }

        previous_offset = range.offset;
        previous_end = range.offset + range.bytes;
        have_previous = true;
    }
    if (!sorted_and_valid)
    {
        return full_merge();
    }

    auto insert_it = std::lower_bound(
        ranges.begin(),
        ranges.end(),
        offset,
        [](const PreparedPayloadRange& candidate, std::uint64_t candidate_offset)
        {
            return candidate.offset < candidate_offset;
        });
    auto merge_offset = offset;
    auto merge_end = range_end;
    if (insert_it != ranges.begin())
    {
        auto previous = insert_it;
        --previous;
        if (previous->bytes != 0 &&
            previous->offset <= (std::numeric_limits<std::uint64_t>::max() - previous->bytes))
        {
            const auto previous_range_end = previous->offset + previous->bytes;
            if (previous_range_end >= offset)
            {
                merge_offset = previous->offset;
                merge_end = std::max(merge_end, previous_range_end);
                insert_it = previous;
            }
        }
    }

    auto erase_end = insert_it;
    while (erase_end != ranges.end())
    {
        if (erase_end->bytes == 0 ||
            erase_end->offset > (std::numeric_limits<std::uint64_t>::max() - erase_end->bytes))
        {
            break;
        }

        const auto candidate_end = erase_end->offset + erase_end->bytes;
        if (erase_end->offset > merge_end)
        {
            break;
        }

        merge_end = std::max(merge_end, candidate_end);
        ++erase_end;
    }

    std::uint64_t removed_bytes = 0;
    for (auto current = insert_it; current != erase_end; ++current)
    {
        if (current->bytes > (std::numeric_limits<std::uint64_t>::max() - removed_bytes))
        {
            removed_bytes = std::numeric_limits<std::uint64_t>::max();
            break;
        }
        removed_bytes += current->bytes;
    }

    const auto replacement = PreparedPayloadRange{ merge_offset, merge_end - merge_offset };
    if (insert_it == erase_end)
    {
        ranges.insert(insert_it, replacement);
    }
    else
    {
        *insert_it = replacement;
        ranges.erase(std::next(insert_it), erase_end);
    }
    pending_payload_range_local_merge_count_.fetch_add(1, std::memory_order_relaxed);
    if (replacement.bytes >= removed_bytes)
    {
        return PayloadRangeByteDelta{ replacement.bytes - removed_bytes, 0 };
    }
    return PayloadRangeByteDelta{ 0, removed_bytes - replacement.bytes };
}

void MetadataStore::RememberPreparedPayloadRange(
    std::uint64_t object_id,
    std::uint64_t offset,
    std::uint64_t bytes)
{
    (void)RememberPayloadRange(prepared_payload_ranges_, object_id, offset, bytes);
}

void MetadataStore::RememberPendingWrittenRange(
    std::uint64_t object_id,
    std::uint64_t offset,
    std::uint64_t bytes)
{
    const auto delta = RememberPayloadRange(pending_written_ranges_, object_id, offset, bytes);
    if (delta.added_bytes > (std::numeric_limits<std::uint64_t>::max() - pending_payload_dirty_bytes_))
    {
        pending_payload_dirty_bytes_ = std::numeric_limits<std::uint64_t>::max();
    }
    else
    {
        pending_payload_dirty_bytes_ += delta.added_bytes;
    }
    pending_payload_dirty_bytes_ = pending_payload_dirty_bytes_ >= delta.removed_bytes
        ? pending_payload_dirty_bytes_ - delta.removed_bytes
        : 0;
}

std::uint64_t MetadataStore::SumPayloadRangeBytes(
    const std::vector<PreparedPayloadRange>& ranges) noexcept
{
    std::uint64_t total = 0;
    for (const auto& range : ranges)
    {
        if (range.bytes > (std::numeric_limits<std::uint64_t>::max() - total))
        {
            return std::numeric_limits<std::uint64_t>::max();
        }
        total += range.bytes;
    }
    return total;
}

void MetadataStore::ReplacePendingWrittenRanges(
    std::uint64_t object_id,
    std::optional<std::vector<PreparedPayloadRange>> ranges)
{
    const auto existing = pending_written_ranges_.find(object_id);
    const auto previous_bytes = existing == pending_written_ranges_.end()
        ? 0
        : SumPayloadRangeBytes(existing->second);
    if (ranges.has_value() && !ranges->empty())
    {
        pending_written_ranges_[object_id] = std::move(ranges.value());
    }
    else
    {
        pending_written_ranges_.erase(object_id);
    }

    const auto updated = pending_written_ranges_.find(object_id);
    const auto updated_bytes = updated == pending_written_ranges_.end()
        ? 0
        : SumPayloadRangeBytes(updated->second);
    if (updated_bytes >= previous_bytes)
    {
        const auto delta = updated_bytes - previous_bytes;
        if (delta > (std::numeric_limits<std::uint64_t>::max() - pending_payload_dirty_bytes_))
        {
            pending_payload_dirty_bytes_ = std::numeric_limits<std::uint64_t>::max();
        }
        else
        {
            pending_payload_dirty_bytes_ += delta;
        }
    }
    else
    {
        const auto delta = previous_bytes - updated_bytes;
        pending_payload_dirty_bytes_ = pending_payload_dirty_bytes_ >= delta
            ? pending_payload_dirty_bytes_ - delta
            : 0;
    }
}

void MetadataStore::ClearPendingWrittenRanges(std::uint64_t object_id)
{
    ReplacePendingWrittenRanges(object_id, std::nullopt);
}

void MetadataStore::SetCommitStageHook(
    std::function<bool(std::string_view stage)> hook,
    bool require_strict_verification)
{
    if (immutable_snapshot_view_) return;
    commit_stage_hook_ = std::move(hook);
    commit_stage_hook_requires_strict_verification_ =
        commit_stage_hook_ && require_strict_verification;
}

void MetadataStore::SetFilePayloadProvider(
    std::function<std::optional<std::vector<std::byte>>(const std::wstring& path, std::uint64_t logical_size)> provider)
{
    if (immutable_snapshot_view_) return;
    file_payload_provider_ = std::move(provider);
}

void MetadataStore::SetFilePayloadRangeProvider(
    std::function<bool(
        const std::wstring& path,
        PayloadIdentity identity,
        std::uint64_t offset,
        std::span<std::byte> destination)> provider)
{
    if (immutable_snapshot_view_) return;
    file_payload_range_provider_ = std::move(provider);
}

std::optional<std::uint64_t> MetadataStore::AllocateExtent(std::uint64_t bytes)
{
    if (immutable_snapshot_view_ || !SanitizeWorkingFreeExtents()) return std::nullopt;
    return AllocateExtentFromSanitizedWorkingFreeExtents(bytes);
}

std::optional<std::uint64_t> MetadataStore::AllocateExtentFromSanitizedWorkingFreeExtents(std::uint64_t bytes)
{
    return AllocateExtentFromSanitizedWorkingFreeExtents(bytes, nullptr);
}

std::optional<std::uint64_t> MetadataStore::AllocateExtentFromSanitizedWorkingFreeExtents(
    std::uint64_t bytes,
    ExtentAllocator::ContiguousAllocationUndo* undo)
{
    ScopedPerfTimer perf_scope(allocation_lookup_perf_);

    if (!container_loaded_ || !spaceman_loaded_)
    {
        return std::nullopt;
    }

    std::optional<std::uint64_t> container_bytes;
    if (total_blocks_ != 0)
    {
        if (block_size_ == 0 ||
            total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
        {
            return std::nullopt;
        }
        container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
    }

    const auto aligned_bytes = AlignExtentBytes(bytes);
    if (aligned_bytes == 0)
    {
        return std::nullopt;
    }

    ExtentAllocator::AllocationPolicy policy
    {
        container_bytes,
        this,
        [](const void* context, std::uint64_t physical_address, std::uint64_t required_bytes)
        {
            const auto* store = static_cast<const MetadataStore*>(context);
            return store->ExtentOverlapsReservedMetadata(physical_address, required_bytes) ||
                   store->ExtentOverlapsLiveAllocation(physical_address, required_bytes);
        },
        [](const void* context, std::uint64_t physical_address, std::uint64_t required_bytes)
            -> std::optional<std::uint64_t>
        {
            return static_cast<const MetadataStore*>(context)->AdvancePastUnavailableExtent(
                physical_address,
                required_bytes);
        },
    };

    ScopedPerfTimer free_list_perf_scope(free_list_lookup_perf_);
    return ExtentAllocator::AllocateContiguous(
        working_spaceman_free_extents_,
        working_next_ephemeral_extent_,
        aligned_bytes,
        policy,
        undo);
}

std::optional<std::vector<MetadataStore::FileExtent>> MetadataStore::AllocateFileExtents(std::uint64_t logical_size)
{
    ScopedPerfTimer perf_scope(allocation_lookup_perf_);

    if (!container_loaded_ || !spaceman_loaded_)
    {
        return std::nullopt;
    }
    if (logical_size == 0)
    {
        return std::vector<FileExtent>{};
    }

    const auto aligned_total = AlignExtentBytes(logical_size);
    if (aligned_total == 0)
    {
        return std::nullopt;
    }
    if (!SanitizeWorkingFreeExtents())
    {
        return std::nullopt;
    }

    std::optional<std::uint64_t> container_bytes;
    if (total_blocks_ != 0)
    {
        if (block_size_ == 0 ||
            total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
        {
            return std::nullopt;
        }
        container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
    }

    ExtentAllocator::AllocationPolicy policy
    {
        container_bytes,
        this,
        [](const void* context, std::uint64_t physical_address, std::uint64_t bytes)
        {
            const auto* store = static_cast<const MetadataStore*>(context);
            return store->ExtentOverlapsReservedMetadata(physical_address, bytes) ||
                   store->ExtentOverlapsLiveAllocation(physical_address, bytes);
        },
        [](const void* context, std::uint64_t physical_address, std::uint64_t bytes)
            -> std::optional<std::uint64_t>
        {
            return static_cast<const MetadataStore*>(context)->AdvancePastUnavailableExtent(
                physical_address,
                bytes);
        },
    };

    ScopedPerfTimer free_list_perf_scope(free_list_lookup_perf_);
    auto allocator_extents = ExtentAllocator::AllocateFileExtents(
        working_spaceman_free_extents_,
        working_next_ephemeral_extent_,
        logical_size,
        aligned_total,
        static_cast<std::uint64_t>(std::max<std::uint32_t>(1u, block_size_)),
        policy);
    if (!allocator_extents.has_value())
    {
        return std::nullopt;
    }

    std::vector<FileExtent> file_extents;
    file_extents.reserve(allocator_extents->size());
    for (const auto& extent : allocator_extents.value())
    {
        file_extents.push_back(FileExtent
        {
            extent.logical_offset,
            extent.physical_address,
            extent.bytes,
        });
    }

    if (!HasLogicalExtentCoverage(file_extents, logical_size))
    {
        return std::nullopt;
    }
    return file_extents;
}

std::uint64_t MetadataStore::StreamingGrowthReservationBytes(
    std::uint64_t current_aligned_bytes,
    std::uint64_t required_aligned_bytes) const noexcept
{
    constexpr std::uint64_t kMinimumStreamingReservation = 64ull * 1024ull;
    constexpr std::uint64_t kMaximumStreamingReservation = 8ull * 1024ull * 1024ull;

    if (required_aligned_bytes == 0)
    {
        return 0;
    }

    const auto block = static_cast<std::uint64_t>(std::max<std::uint32_t>(1u, block_size_));
    auto reservation = std::max(required_aligned_bytes, block);
    if (current_aligned_bytes >= block &&
        current_aligned_bytes <= (std::numeric_limits<std::uint64_t>::max() / 2ull))
    {
        reservation = std::max(reservation, current_aligned_bytes * 2ull);
    }

    reservation = std::max<std::uint64_t>(
        reservation,
        AlignExtentBytes(kMinimumStreamingReservation));
    reservation = std::min<std::uint64_t>(
        reservation,
        AlignExtentBytes(kMaximumStreamingReservation));
    if (reservation < required_aligned_bytes)
    {
        reservation = required_aligned_bytes;
    }

    return AlignExtentBytes(reservation);
}

bool MetadataStore::FreeExtent(std::uint64_t physical_address, std::uint64_t bytes)
{
    return FreeExtent(physical_address, bytes, nullptr);
}

bool MetadataStore::FreeExtent(
    std::uint64_t physical_address,
    std::uint64_t bytes,
    ExtentAllocator::AddFreeExtentUndo* undo)
{
    if (immutable_snapshot_view_) return false;
    if (!container_loaded_ || !spaceman_loaded_ || physical_address == 0 || bytes == 0)
    {
        return false;
    }

    const auto aligned_bytes = AlignExtentBytes(bytes);
    if (aligned_bytes == 0)
    {
        return false;
    }
    if (physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
    {
        return false;
    }

    if (total_blocks_ != 0)
    {
        if (block_size_ == 0 ||
            total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
        {
            return false;
        }

        const auto container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
        if ((physical_address + aligned_bytes) > container_bytes)
        {
            return false;
        }
    }
    if (ExtentOverlapsReservedMetadata(physical_address, aligned_bytes))
    {
        return false;
    }

    if (!ExtentAllocator::AddFreeExtent(
            working_spaceman_free_extents_,
            SpacemanAllocation{ physical_address, aligned_bytes },
            undo))
    {
        return false;
    }
    if (!tracking_spaceman_free_extent_delta_)
    {
        pending_spaceman_untracked_free_extent_delta_ = true;
    }

    if (!ExtentOverlapsEffectiveLiveAllocation(physical_address, aligned_bytes))
    {
        free_extent_sanitize_skip_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    working_free_extents_sanitized_ = false;
    free_extent_sanitize_count_.fetch_add(1, std::memory_order_relaxed);
    return SanitizeWorkingFreeExtents();
}

std::uint64_t MetadataStore::StableObjectIdFromPath(const std::wstring& path)
{
    constexpr std::uint64_t kFnvOffset = 1469598103934665603ull;
    constexpr std::uint64_t kFnvPrime = 1099511628211ull;

    std::uint64_t hash = kFnvOffset;
    for (const auto ch : path)
    {
        const auto lower = static_cast<std::uint16_t>(std::towlower(ch));
        const auto lo = static_cast<std::uint8_t>(lower & 0xffu);
        const auto hi = static_cast<std::uint8_t>((lower >> 8) & 0xffu);
        hash ^= lo;
        hash *= kFnvPrime;
        hash ^= hi;
        hash *= kFnvPrime;
    }

    return hash == 0 ? 1 : hash;
}

std::wstring MetadataStore::NormalizePath(const std::wstring& path)
{
    if (path.empty())
    {
        return {};
    }

    std::wstring normalized;
    normalized.reserve(path.size() + 1);

    if (path.front() != L'\\' && path.front() != L'/')
    {
        normalized.push_back(L'\\');
    }

    bool previous_separator = false;
    for (const auto ch : path)
    {
        const auto mapped = (ch == L'/') ? L'\\' : ch;
        if (mapped == L'\\')
        {
            if (previous_separator)
            {
                continue;
            }
            previous_separator = true;
            normalized.push_back(mapped);
            continue;
        }

        previous_separator = false;
        normalized.push_back(mapped);
    }

    while (normalized.size() > 1 && normalized.back() == L'\\')
    {
        normalized.pop_back();
    }

    if (normalized.empty())
    {
        return {};
    }

    if (normalized.front() != L'\\')
    {
        normalized.insert(normalized.begin(), L'\\');
    }

    return normalized;
}

std::wstring MetadataStore::CanonicalPathKey(const std::wstring& normalized_path) const
{
    return CanonicalPathKeyFromNormalizedPath(NormalizePath(normalized_path));
}

std::wstring MetadataStore::CanonicalPathKeyFromPath(const std::wstring& path) const
{
    return CanonicalPathKeyFromNormalizedPath(NormalizePath(path));
}

std::wstring MetadataStore::CanonicalPathKeyFromNormalizedPath(
    const std::wstring& normalized_path) const
{
    if (normalized_path.empty())
    {
        return {};
    }
    const auto result = ApfsNameCodec::CanonicalWindowsPathKey(
        normalized_path,
        ApfsNamePolicy::FromIncompatibleFeatures(context_.incompatible_features));
    return result.ok() ? std::move(*result.value) : std::wstring{};
}

std::wstring MetadataStore::CanonicalNameKey(const std::wstring& name) const
{
    const auto result = ApfsNameCodec::CanonicalWindowsComponentKey(
        name,
        ApfsNamePolicy::FromIncompatibleFeatures(context_.incompatible_features));
    return result.ok() ? std::move(*result.value) : std::wstring{};
}

bool MetadataStore::IsRootPath(const std::wstring& normalized_path)
{
    return normalized_path == L"\\";
}

bool MetadataStore::IsDescendantPath(
    const std::wstring& candidate_path,
    const std::wstring& parent_path) const
{
    const auto candidate_key = CanonicalPathKey(candidate_path);
    const auto parent_key = CanonicalPathKey(parent_path);
    if (candidate_key.empty() || parent_key.empty())
    {
        return false;
    }
    if (candidate_key == parent_key)
    {
        return false;
    }

    auto parent_prefix = parent_key;
    if (!parent_prefix.empty() && parent_prefix.back() != L'\\')
    {
        parent_prefix.push_back(L'\\');
    }

    return candidate_key.rfind(parent_prefix, 0) == 0;
}

bool MetadataStore::IsDescendantPathKey(const std::wstring& candidate_key, const std::wstring& parent_key)
{
    if (candidate_key.empty() || parent_key.empty())
    {
        return false;
    }
    if (candidate_key == parent_key)
    {
        return false;
    }

    auto parent_prefix = parent_key;
    if (!parent_prefix.empty() && parent_prefix.back() != L'\\')
    {
        parent_prefix.push_back(L'\\');
    }

    return candidate_key.rfind(parent_prefix, 0) == 0;
}

std::wstring MetadataStore::ParentPath(const std::wstring& normalized_path)
{
    if (normalized_path.empty() || IsRootPath(normalized_path))
    {
        return L"\\";
    }

    const auto last_separator = normalized_path.find_last_of(L'\\');
    if (last_separator == std::wstring::npos || last_separator == 0)
    {
        return L"\\";
    }

    return normalized_path.substr(0, last_separator);
}

std::wstring MetadataStore::LeafName(const std::wstring& normalized_path)
{
    if (normalized_path.empty() || IsRootPath(normalized_path))
    {
        return {};
    }

    const auto last_separator = normalized_path.find_last_of(L'\\');
    if (last_separator == std::wstring::npos)
    {
        return normalized_path;
    }

    return normalized_path.substr(last_separator + 1);
}

bool MetadataStore::EnsureRootState()
{
    ScopedPerfTimer perf_scope(ensure_root_state_perf_);
    const auto root_path = std::wstring(L"\\");
    const auto root_object_id = RootDirectoryObjectId();

    if (committed_path_index_.empty() && !committed_inodes_.empty())
    {
        for (const auto& [object_id, inode] : committed_inodes_)
        {
            if (!inode.full_path.empty())
            {
                committed_path_index_[CanonicalPathKeyFromNormalizedPath(inode.full_path)] = object_id;
            }
        }
    }

    auto root_path_it = committed_path_index_.find(CanonicalPathKeyFromNormalizedPath(root_path));
    if (root_path_it == committed_path_index_.end())
    {
        InodeRecord root_inode{};
        root_inode.object_id = root_object_id;
        root_inode.parent_object_id = root_object_id;
        root_inode.name = L"";
        root_inode.full_path = root_path;
        root_inode.is_directory = true;
        root_inode.node_type = NodeType::Directory;
        root_inode.logical_size = 0;
        root_inode.data_physical_address = 0;
        root_inode.xid = checkpoint_xid_;
        committed_inodes_[root_inode.object_id] = root_inode;
        InvalidateCommittedInodeOrderCache();
        committed_path_index_[CanonicalPathKeyFromNormalizedPath(root_inode.full_path)] = root_inode.object_id;
    }
    else if (auto inode_it = committed_inodes_.find(root_path_it->second); inode_it == committed_inodes_.end())
    {
        InodeRecord root_inode{};
        root_inode.object_id = root_path_it->second;
        root_inode.parent_object_id = root_path_it->second;
        root_inode.name = L"";
        root_inode.full_path = root_path;
        root_inode.is_directory = true;
        root_inode.node_type = NodeType::Directory;
        root_inode.logical_size = 0;
        root_inode.data_physical_address = 0;
        root_inode.xid = checkpoint_xid_;
        committed_inodes_[root_inode.object_id] = root_inode;
        InvalidateCommittedInodeOrderCache();
    }

    if (committed_directory_links_.empty())
    {
        committed_directory_links_.reserve(committed_inodes_.size());
        for (const auto& [object_id, inode] : committed_inodes_)
        {
            if (IsRootPath(inode.full_path))
            {
                continue;
            }

            committed_directory_links_.push_back(DirectoryLink
            {
                inode.parent_object_id,
                inode.name,
                object_id,
                inode.xid,
                inode.name_utf8
            });
        }
    }
    for (const auto& link : committed_directory_links_)
    {
        const auto parent_it = committed_inodes_.find(link.parent_object_id);
        if (parent_it == committed_inodes_.end() || !parent_it->second.is_directory)
        {
            return false;
        }

        auto path = parent_it->second.full_path;
        if (!IsRootPath(path))
        {
            path.push_back(L'\\');
        }
        path.append(link.entry_name);
        const auto path_key = CanonicalPathKeyFromNormalizedPath(path);
        if (path_key.empty())
        {
            return false;
        }
        auto [path_it, inserted] = committed_path_index_.emplace(path_key, link.child_object_id);
        if (!inserted && path_it->second != link.child_object_id)
        {
            return false;
        }
    }
    RebuildCommittedDirectoryLinkIndex();

    const auto graph_state_valid = ValidateInodeGraphState(
        committed_inodes_,
        committed_path_index_,
        committed_directory_links_,
        /*require_root_object=*/true);
    if (graph_state_valid)
    {
        SyncWorkingStateFromCommitted();
        RefreshObjectIdAllocator();
    }
    return graph_state_valid;
}

bool MetadataStore::CheckInodeShape(std::uint64_t object_id, const InodeRecord& inode, bool working) const
{
    const auto allow_unresolved_raw_read_extent =
        context_.allow_raw_physical_write &&
        IsLikelyRawDevicePath(context_.device_path);
    if (inode.is_directory != (inode.node_type == NodeType::Directory))
    {
        TraceGraphFailure(L"NodeTypeDirectoryMismatch", object_id);
        return false;
    }

    if (inode.node_type == NodeType::SymbolicLink)
    {
        if (inode.symlink_target_utf8.empty() ||
            inode.logical_size != inode.symlink_target_utf8.size() ||
            inode.data_physical_address != 0)
        {
            TraceGraphFailure(L"SymbolicLinkTargetInvalid", object_id);
            return false;
        }
    }
    else if (!inode.symlink_target_utf8.empty())
    {
        TraceGraphFailure(L"UnexpectedSymbolicLinkTarget", object_id);
        return false;
    }

    if (inode.is_directory)
    {
        if (inode.data_physical_address != 0 || inode.logical_size != 0)
        {
            TraceGraphFailure(L"DirectoryHasData", object_id);
            return false;
        }
    }
    else if (inode.node_type == NodeType::RegularFile)
    {
        if ((inode.logical_size == 0 && inode.allocation_size.value_or(0) == 0 && inode.data_physical_address != 0) ||
            ((inode.logical_size > 0 || inode.allocation_size.value_or(0) > 0) &&
             inode.data_physical_address == 0 &&
             !committed_read_extents_.contains(object_id) &&
             !(working && IsCommittedNativeSparseFile(object_id) &&
               committed_inodes_.at(object_id).allocation_size == 0 &&
               inode.private_id == object_id && !pending_read_extent_updates_.contains(object_id)) &&
             !allow_unresolved_raw_read_extent))
        {
            TraceGraphFailure(L"FileExtentMissing", object_id);
            return false;
        }
    }
    else if (inode.node_type != NodeType::SymbolicLink &&
        (inode.logical_size != 0 || inode.data_physical_address != 0 ||
         committed_read_extents_.contains(object_id) || working_read_extents_.contains(object_id)))
    {
        TraceGraphFailure(L"SpecialNodeHasData", object_id);
        return false;
    }
    return true;
}

bool MetadataStore::ValidateInodeGraphState(
    const std::unordered_map<std::uint64_t, InodeRecord>& inode_table,
    const std::unordered_map<std::wstring, std::uint64_t>& path_index,
    const std::vector<DirectoryLink>& directory_links,
    bool require_root_object
) const
{
    ScopedPerfTimer perf_scope(validate_inode_graph_perf_);

    if (inode_table.empty())
    {
        return !require_root_object;
    }

    // Canonical keys are pure functions of the string and the (constant)
    // volume name policy, but each costs a UTF/Unicode normalization pass.
    // The same paths recur for every file (its own path, its parent's path,
    // its directory link), so memoize within this validation pass only.
    // unordered_map keeps element references stable across inserts.
    std::unordered_map<std::wstring, std::wstring> path_key_cache;
    path_key_cache.reserve(inode_table.size() * 2 + 1);
    const auto path_key_of = [&](const std::wstring& normalized_path) -> const std::wstring&
    {
        auto found = path_key_cache.find(normalized_path);
        if (found == path_key_cache.end())
        {
            found = path_key_cache.emplace(
                normalized_path, CanonicalPathKeyFromNormalizedPath(normalized_path)).first;
        }
        return found->second;
    };
    std::unordered_map<std::wstring, std::wstring> name_key_cache;
    name_key_cache.reserve(directory_links.size() + 1);
    const auto canonical_name_key = [&](const std::wstring& name) -> const std::wstring&
    {
        auto found = name_key_cache.find(name);
        if (found == name_key_cache.end())
        {
            found = name_key_cache.emplace(name, CanonicalNameKey(name)).first;
        }
        return found->second;
    };
    const auto make_link_key = [&](std::uint64_t parent_object_id, const std::wstring& entry_name)
    {
        auto key = std::to_wstring(parent_object_id);
        key.push_back(L'|');
        key.append(canonical_name_key(entry_name));
        return key;
    };

    std::size_t root_count = 0;
    for (const auto& [object_id, inode] : inode_table)
    {
        if (object_id == 0 || inode.full_path.empty())
        {
            TraceGraphFailure(L"InodeEmpty", object_id);
            return false;
        }

        const auto normalized_path = NormalizePath(inode.full_path);
        if (normalized_path != inode.full_path)
        {
            TraceGraphFailure(L"PathNotNormalized", object_id);
            return false;
        }

        const auto& path_key = path_key_of(inode.full_path);
        if (path_key.empty())
        {
            TraceGraphFailure(L"PathKeyEmpty", object_id);
            return false;
        }

        auto indexed_it = path_index.find(path_key);
        if (indexed_it == path_index.end() || indexed_it->second != object_id)
        {
            TraceGraphFailure(L"PathIndexMismatch", object_id);
            return false;
        }

        const auto is_root = IsRootPath(inode.full_path);
        if (is_root)
        {
            ++root_count;
            if (!inode.is_directory ||
                inode.parent_object_id != object_id ||
                !inode.name.empty() ||
                inode.data_physical_address != 0 ||
                inode.logical_size != 0)
            {
                TraceGraphFailure(L"RootInodeInvalid", object_id);
                return false;
            }
        }
        else
        {
            if (inode.name.empty() ||
                LeafName(inode.full_path) != inode.name ||
                inode.parent_object_id == object_id)
            {
                TraceGraphFailure(L"NonRootNameParentInvalid", object_id);
                return false;
            }

            auto parent_it = inode_table.find(inode.parent_object_id);
            if (parent_it == inode_table.end() || !parent_it->second.is_directory)
            {
                TraceGraphFailure(L"MissingParentDirectory", object_id);
                return false;
            }

            const auto& parent_path_key = path_key_of(ParentPath(inode.full_path));
            const auto& parent_full_path_key = path_key_of(parent_it->second.full_path);
            if (parent_path_key != parent_full_path_key)
            {
                TraceGraphFailure(L"ParentPathMismatch", object_id);
                return false;
            }
        }

        if (!CheckInodeShape(object_id, inode, &inode_table == &static_cast<const WorkingInodes::Map&>(working_inodes_)))
        {
            return false;
        }
    }

    enum class AncestryState : std::uint8_t
    {
        Visiting = 1,
        Valid = 2
    };

    std::unordered_map<std::uint64_t, AncestryState> ancestry_state;
    ancestry_state.reserve(inode_table.size());
    const auto validate_ancestry = [&](std::uint64_t object_id) -> bool
    {
        if (auto cached_it = ancestry_state.find(object_id); cached_it != ancestry_state.end())
        {
            return cached_it->second == AncestryState::Valid;
        }

        std::vector<std::uint64_t> visited;
        visited.reserve(8);
        auto cursor = object_id;
        while (true)
        {
            auto [state_it, inserted] = ancestry_state.emplace(cursor, AncestryState::Visiting);
            if (!inserted)
            {
                if (state_it->second == AncestryState::Valid)
                {
                    break;
                }

                TraceGraphFailure(L"AncestryCycle", object_id);
                return false;
            }

            visited.push_back(cursor);

            auto current_it = inode_table.find(cursor);
            if (current_it == inode_table.end())
            {
                TraceGraphFailure(L"AncestryMissingInode", object_id);
                return false;
            }

            if (IsRootPath(current_it->second.full_path))
            {
                break;
            }

            cursor = current_it->second.parent_object_id;
        }

        for (const auto visited_object_id : visited)
        {
            ancestry_state[visited_object_id] = AncestryState::Valid;
        }
        if (auto cursor_it = ancestry_state.find(cursor); cursor_it != ancestry_state.end())
        {
            cursor_it->second = AncestryState::Valid;
        }
        return true;
    };

    if (require_root_object && root_count != 1)
    {
        TraceGraphFailure(L"RootCount");
        return false;
    }

    std::unordered_map<std::wstring, std::uint64_t> expected_paths;
    expected_paths.reserve(directory_links.size() + root_count);
    for (const auto& [object_id, inode] : inode_table)
    {
        if (!IsRootPath(inode.full_path))
        {
            continue;
        }

        const auto& path_key = path_key_of(inode.full_path);
        if (!expected_paths.emplace(path_key, object_id).second)
        {
            TraceGraphFailure(L"RootPathCollision", object_id);
            return false;
        }
    }

    std::unordered_set<std::wstring> seen_links;
    seen_links.reserve(directory_links.size());
    std::unordered_map<std::uint64_t, std::size_t> incoming_link_counts;
    std::unordered_map<std::uint64_t, std::size_t> primary_link_counts;
    incoming_link_counts.reserve(inode_table.size());
    primary_link_counts.reserve(inode_table.size());
    for (const auto& link : directory_links)
    {
        if (link.parent_object_id == 0 || link.child_object_id == 0 || link.entry_name.empty())
        {
            TraceGraphFailure(L"DirectoryLinkInvalid", link.child_object_id);
            return false;
        }

        auto parent_it = inode_table.find(link.parent_object_id);
        auto child_it = inode_table.find(link.child_object_id);
        if (parent_it == inode_table.end() ||
            child_it == inode_table.end() ||
            !parent_it->second.is_directory)
        {
            TraceGraphFailure(L"DirectoryLinkParentChildMissing", link.child_object_id);
            return false;
        }

        const auto link_key = make_link_key(link.parent_object_id, link.entry_name);
        if (!seen_links.emplace(link_key).second)
        {
            TraceGraphFailure(L"DirectoryLinkDuplicate", link.child_object_id);
            return false;
        }

        auto link_path = parent_it->second.full_path;
        if (!IsRootPath(link_path))
        {
            link_path.push_back(L'\\');
        }
        link_path.append(link.entry_name);
        const auto& path_key = path_key_of(link_path);
        if (path_key.empty())
        {
            TraceGraphFailure(L"DirectoryLinkPathKeyEmpty", link.child_object_id);
            return false;
        }

        auto [expected_path_it, inserted] = expected_paths.emplace(path_key, link.child_object_id);
        if (!inserted && expected_path_it->second != link.child_object_id)
        {
            TraceGraphFailure(L"DirectoryLinkPathCollision", link.child_object_id);
            return false;
        }
        const auto indexed_path_it = path_index.find(path_key);
        if (indexed_path_it == path_index.end() || indexed_path_it->second != link.child_object_id)
        {
            TraceGraphFailure(L"DirectoryLinkPathIndexMismatch", link.child_object_id);
            return false;
        }

        ++incoming_link_counts[link.child_object_id];
        if (child_it->second.parent_object_id == link.parent_object_id &&
            canonical_name_key(child_it->second.name) == canonical_name_key(link.entry_name) &&
            path_key_of(child_it->second.full_path) == path_key)
        {
            ++primary_link_counts[link.child_object_id];
        }
    }

    if (path_index.size() != expected_paths.size())
    {
        TraceGraphFailure(L"PathIndexSize");
        return false;
    }
    for (const auto& [path_key, object_id] : path_index)
    {
        const auto expected_it = expected_paths.find(path_key);
        if (expected_it == expected_paths.end() || expected_it->second != object_id)
        {
            TraceGraphFailure(L"UnexpectedPathIndex", object_id);
            return false;
        }
    }
    for (const auto& [object_id, inode] : inode_table)
    {
        if (IsRootPath(inode.full_path))
        {
            continue;
        }

        const auto incoming = incoming_link_counts.find(object_id);
        const auto primary = primary_link_counts.find(object_id);
        if (incoming == incoming_link_counts.end() || incoming->second == 0 ||
            primary == primary_link_counts.end() || primary->second != 1)
        {
            TraceGraphFailure(L"InodeDirectoryLinkMissing", object_id);
            return false;
        }
        if (inode.is_directory)
        {
            if (incoming->second != 1)
            {
                TraceGraphFailure(L"DirectoryHardLinkUnsupported", object_id);
                return false;
            }
        }
        else if (inode.link_count != incoming->second)
        {
            TraceGraphFailure(L"InodeLinkCountMismatch", object_id);
            return false;
        }
    }

    for (const auto& [object_id, inode] : inode_table)
    {
        if (!validate_ancestry(object_id))
        {
            return false;
        }
    }

    return true;
}

// The next number is already past every known object. After a save that changed
// only a few, those are all there is to look at.
void MetadataStore::RefreshObjectIdAllocator(const std::unordered_set<std::uint64_t>* changed)
{
    std::uint64_t highest_object_id = 0;
    const auto consider_object_id = [&](std::uint64_t object_id)
    {
        if (object_id > highest_object_id)
        {
            highest_object_id = object_id;
        }
    };

    consider_object_id(RootDirectoryObjectId());
    if (changed && next_generated_object_id_ > 1)
    {
        consider_object_id(next_generated_object_id_ - 1);
        for (const auto object_id : *changed) consider_object_id(object_id);
    }
    else
    {
        for (const auto& [object_id, _] : committed_object_map_) consider_object_id(object_id);
        for (const auto& [object_id, _] : committed_inodes_) consider_object_id(object_id);
        for (const auto& [object_id, _] : working_inodes_) consider_object_id(object_id);
    }
    for (const auto& update : pending_object_map_updates_)
    {
        consider_object_id(update.object_id);
    }

    if (authoritative_apple_checkpoint_view_)
    {
        const auto& volumes = authoritative_apple_checkpoint_view_->volumes;
        const auto selected = std::find_if(volumes.begin(), volumes.end(), [this](const auto& volume) {
            return volume.superblock.object_id == context_.volume_object_id;
        });
        constexpr auto maximum_fs_id = 0x0fffffffffffffffull;
        if (selected == volumes.end() || selected->superblock.next_object_id < kAppleMinimumUserObjectId ||
            selected->superblock.next_object_id <= highest_committed_apple_file_system_object_id_ ||
            selected->superblock.next_object_id > maximum_fs_id || highest_object_id >= maximum_fs_id)
        {
            next_generated_object_id_ = 0;
            return;
        }
        // The volume floor reserves private streams, sibling IDs and historical
        // objects that are deliberately absent from the projected inode table.
        next_generated_object_id_ = (std::max)({next_generated_object_id_,
            selected->superblock.next_object_id, highest_object_id + 1});
        return;
    }

    if (highest_object_id == std::numeric_limits<std::uint64_t>::max())
    {
        next_generated_object_id_ = 1;
        return;
    }

    const auto candidate = highest_object_id + 1;
    if (candidate == 0)
    {
        next_generated_object_id_ = 1;
        return;
    }

    if (next_generated_object_id_ < candidate)
    {
        next_generated_object_id_ = candidate;
    }
}

std::uint64_t MetadataStore::ResolveUniqueObjectId(const std::wstring& normalized_path)
{
    const auto object_id_is_in_use = [&](std::uint64_t object_id)
    {
        if (object_id == 0 ||
            committed_object_map_.contains(object_id) ||
            committed_inodes_.contains(object_id) ||
            working_inodes_.contains(object_id))
        {
            return true;
        }

        for (const auto& update : pending_object_map_updates_)
        {
            if (update.object_id == object_id)
            {
                return true;
            }
        }
        return false;
    };

    if (authoritative_apple_checkpoint_view_)
    {
        constexpr auto maximum_fs_id = 0x0fffffffffffffffull;
        auto candidate = next_generated_object_id_;
        for (std::uint32_t probe = 0; probe < 65536 && candidate > RootDirectoryObjectId() &&
                candidate <= maximum_fs_id; ++probe, ++candidate)
        {
            if (object_id_is_in_use(candidate)) continue;
            next_generated_object_id_ = candidate == maximum_fs_id ? 0 : candidate + 1;
            return candidate;
        }
        return 0;
    }

    auto candidate = next_generated_object_id_;
    if (candidate == 0)
    {
        candidate = 1;
    }
    if (candidate <= RootDirectoryObjectId())
    {
        candidate = RootDirectoryObjectId() + 1;
        if (candidate == 0)
        {
            candidate = 1;
        }
    }

    constexpr std::uint32_t kMonotonicProbeLimit = 65536;
    for (std::uint32_t probe = 0; probe < kMonotonicProbeLimit; ++probe)
    {
        if (!object_id_is_in_use(candidate))
        {
            next_generated_object_id_ = candidate + 1;
            if (next_generated_object_id_ == 0)
            {
                next_generated_object_id_ = 1;
            }
            return candidate;
        }

        ++candidate;
        if (candidate == 0)
        {
            candidate = 1;
        }
    }

    candidate = StableObjectIdFromPath(normalized_path);
    if (candidate == 0)
    {
        candidate = 1;
    }

    constexpr std::uint32_t kFallbackProbeLimit = 4096;
    const auto normalized_key = CanonicalPathKeyFromNormalizedPath(normalized_path);
    for (std::uint32_t probe = 0; probe < kFallbackProbeLimit; ++probe)
    {
        auto existing = working_inodes_.find(candidate);
        if ((existing == working_inodes_.end() ||
             CanonicalPathKeyFromNormalizedPath(existing->second.full_path) == normalized_key) &&
            !object_id_is_in_use(candidate))
        {
            next_generated_object_id_ = candidate + 1;
            if (next_generated_object_id_ == 0)
            {
                next_generated_object_id_ = 1;
            }
            return candidate;
        }

        ++candidate;
        if (candidate == 0)
        {
            candidate = 1;
        }
    }

    const auto stable_candidate = StableObjectIdFromPath(normalized_path);
    next_generated_object_id_ = stable_candidate + 1;
    if (next_generated_object_id_ == 0)
    {
        next_generated_object_id_ = 1;
    }
    return stable_candidate == 0 ? 1 : stable_candidate;
}

std::optional<MetadataStore::InodeRecord> MetadataStore::LookupWorkingInode(const std::wstring& normalized_path) const
{
    auto inode = LookupWorkingInodeByCanonicalPathKeyView(CanonicalPathKeyFromNormalizedPath(normalized_path));
    if (inode == nullptr)
    {
        return std::nullopt;
    }

    return *inode;
}

std::optional<MetadataStore::InodeRecord> MetadataStore::LookupWorkingInodeByCanonicalPathKey(const std::wstring& canonical_path_key) const
{
    auto inode = LookupWorkingInodeByCanonicalPathKeyView(canonical_path_key);
    if (inode == nullptr)
    {
        return std::nullopt;
    }

    return *inode;
}

const MetadataStore::InodeRecord* MetadataStore::LookupWorkingInodeByCanonicalPathKeyView(const std::wstring& canonical_path_key) const
{
    auto index = working_path_index_.find(canonical_path_key);
    if (index == working_path_index_.end())
    {
        return nullptr;
    }

    auto inode = working_inodes_.find(index->second);
    if (inode == working_inodes_.end())
    {
        return nullptr;
    }

    return &inode->second;
}

bool MetadataStore::HasWorkingChildren(std::uint64_t parent_object_id) const
{
    const auto count = working_child_count_by_parent_.find(parent_object_id);
    return count != working_child_count_by_parent_.end() && count->second != 0;
}

MetadataStore::DirectoryLinkIndexKey MetadataStore::BuildWorkingDirectoryLinkIndexKey(
    std::uint64_t parent_object_id,
    const std::wstring& entry_name) const
{
    return DirectoryLinkIndexKey{parent_object_id, CanonicalNameKey(entry_name)};
}

void MetadataStore::RebuildWorkingDirectoryIndexes()
{
    working_child_count_by_parent_.clear();
    working_child_object_ids_by_parent_.clear();
    working_child_index_by_parent_child_.clear();
    working_link_count_by_parent_child_.clear();
    working_directory_link_index_.clear();
    working_child_count_by_parent_.reserve(working_directory_links_.size());
    working_child_object_ids_by_parent_.reserve(working_directory_links_.size());
    working_child_index_by_parent_child_.reserve(working_directory_links_.size());
    working_link_count_by_parent_child_.reserve(working_directory_links_.size());
    working_directory_link_index_.reserve(working_directory_links_.size());
    for (std::size_t index = 0; index < working_directory_links_.size(); ++index)
    {
        const auto& link = working_directory_links_[index];
        AddWorkingDirectoryChild(link.parent_object_id, link.child_object_id);
        working_directory_link_index_[BuildWorkingDirectoryLinkIndexKey(link.parent_object_id, link.entry_name)] = index;
    }
}

void MetadataStore::ClearCommittedDirectoryLinkIndexes()
{
    committed_directory_link_index_.clear();
    committed_directory_link_indices_by_parent_.clear();
    committed_child_object_ids_by_parent_.clear();
    committed_child_index_by_parent_child_.clear();
    committed_link_count_by_parent_child_.clear();
}

void MetadataStore::RebuildCommittedDirectoryLinkIndex()
{
    ScopedPerfTimer perf_scope(committed_directory_link_index_rebuild_perf_);
    committed_directory_link_index_rebuild_count_.fetch_add(1, std::memory_order_relaxed);
    ClearCommittedDirectoryLinkIndexes();
    committed_directory_link_index_.reserve(committed_directory_links_.size());
    committed_directory_link_indices_by_parent_.reserve(committed_directory_links_.size());
    committed_child_object_ids_by_parent_.reserve(committed_directory_links_.size());
    committed_child_index_by_parent_child_.reserve(committed_directory_links_.size());
    committed_link_count_by_parent_child_.reserve(committed_directory_links_.size());
    for (std::size_t index = 0; index < committed_directory_links_.size(); ++index)
    {
        const auto& link = committed_directory_links_[index];
        AddCommittedDirectoryChild(link.parent_object_id, link.child_object_id);
        committed_directory_link_indices_by_parent_[link.parent_object_id].insert(index);
        committed_directory_link_index_[BuildWorkingDirectoryLinkIndexKey(link.parent_object_id, link.entry_name)] = index;
    }
}

void MetadataStore::AddCommittedDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id)
{
    if (parent_object_id == 0 || child_object_id == 0)
    {
        return;
    }

    auto& children = committed_child_object_ids_by_parent_[parent_object_id];
    const WorkingDirectoryChildKey key{ parent_object_id, child_object_id };
    auto& link_count = committed_link_count_by_parent_child_[key];
    ++link_count;
    if (link_count == 1)
    {
        committed_child_index_by_parent_child_[key] = children.size();
        children.push_back(child_object_id);
    }
}

void MetadataStore::RemoveCommittedDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id)
{
    const WorkingDirectoryChildKey key{ parent_object_id, child_object_id };
    auto link_count_it = committed_link_count_by_parent_child_.find(key);
    if (link_count_it != committed_link_count_by_parent_child_.end() && link_count_it->second > 1)
    {
        --link_count_it->second;
        return;
    }
    committed_link_count_by_parent_child_.erase(key);

    auto children_it = committed_child_object_ids_by_parent_.find(parent_object_id);
    if (children_it == committed_child_object_ids_by_parent_.end())
    {
        committed_child_index_by_parent_child_.erase(key);
        return;
    }

    auto& children = children_it->second;
    auto index_it = committed_child_index_by_parent_child_.find(key);
    if (index_it == committed_child_index_by_parent_child_.end() ||
        index_it->second >= children.size() ||
        children[index_it->second] != child_object_id)
    {
        const auto found = std::find(children.begin(), children.end(), child_object_id);
        if (found == children.end())
        {
            committed_child_index_by_parent_child_.erase(key);
            return;
        }
        index_it = committed_child_index_by_parent_child_.insert_or_assign(
            key,
            static_cast<std::size_t>(std::distance(children.begin(), found))).first;
    }

    const auto removed_index = index_it->second;
    const auto last_index = children.size() - 1;
    if (removed_index != last_index)
    {
        const auto moved_child_object_id = children[last_index];
        children[removed_index] = moved_child_object_id;
        committed_child_index_by_parent_child_[WorkingDirectoryChildKey{ parent_object_id, moved_child_object_id }] = removed_index;
    }
    children.pop_back();
    committed_child_index_by_parent_child_.erase(key);
    if (children.empty())
    {
        committed_child_object_ids_by_parent_.erase(children_it);
    }
}

void MetadataStore::AddWorkingDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id)
{
    if (parent_object_id == 0 || child_object_id == 0)
    {
        return;
    }

    auto& children = working_child_object_ids_by_parent_[parent_object_id];
    const WorkingDirectoryChildKey key{ parent_object_id, child_object_id };
    auto& link_count = working_link_count_by_parent_child_[key];
    ++link_count;
    if (link_count == 1)
    {
        working_child_index_by_parent_child_[key] = children.size();
        children.push_back(child_object_id);
    }
    ++working_child_count_by_parent_[parent_object_id];
}

void MetadataStore::RemoveWorkingDirectoryChild(std::uint64_t parent_object_id, std::uint64_t child_object_id)
{
    if (auto total_it = working_child_count_by_parent_.find(parent_object_id);
        total_it != working_child_count_by_parent_.end())
    {
        if (total_it->second > 1)
        {
            --total_it->second;
        }
        else
        {
            working_child_count_by_parent_.erase(total_it);
        }
    }

    const WorkingDirectoryChildKey key{ parent_object_id, child_object_id };
    auto link_count_it = working_link_count_by_parent_child_.find(key);
    if (link_count_it != working_link_count_by_parent_child_.end() && link_count_it->second > 1)
    {
        --link_count_it->second;
        return;
    }
    working_link_count_by_parent_child_.erase(key);

    auto children_it = working_child_object_ids_by_parent_.find(parent_object_id);
    if (children_it == working_child_object_ids_by_parent_.end())
    {
        working_child_index_by_parent_child_.erase(key);
        return;
    }

    auto& children = children_it->second;
    auto index_it = working_child_index_by_parent_child_.find(key);
    if (index_it == working_child_index_by_parent_child_.end() ||
        index_it->second >= children.size() ||
        children[index_it->second] != child_object_id)
    {
        working_directory_child_linear_scan_count_.fetch_add(1, std::memory_order_relaxed);
        const auto found = std::find(children.begin(), children.end(), child_object_id);
        if (found == children.end())
        {
            working_child_index_by_parent_child_.erase(key);
            working_child_count_by_parent_[parent_object_id] = children.size();
            return;
        }
        index_it = working_child_index_by_parent_child_.insert_or_assign(
            key,
            static_cast<std::size_t>(std::distance(children.begin(), found))).first;
    }

    const auto removed_index = index_it->second;
    const auto last_index = children.size() - 1;
    if (removed_index != last_index)
    {
        const auto moved_child_object_id = children[last_index];
        children[removed_index] = moved_child_object_id;
        working_child_index_by_parent_child_[WorkingDirectoryChildKey{ parent_object_id, moved_child_object_id }] = removed_index;
    }
    children.pop_back();
    working_child_index_by_parent_child_.erase(key);
    if (children.empty())
    {
        working_child_object_ids_by_parent_.erase(children_it);
    }
}

std::vector<std::uint64_t> MetadataStore::SnapshotWorkingDirectoryDescendantObjectIds(std::uint64_t parent_object_id) const
{
    std::vector<std::uint64_t> descendants;
    std::unordered_set<std::uint64_t> seen;
    std::vector<std::uint64_t> pending;
    if (auto children_it = working_child_object_ids_by_parent_.find(parent_object_id);
        children_it != working_child_object_ids_by_parent_.end())
    {
        pending.reserve(children_it->second.size());
        pending.insert(pending.end(), children_it->second.begin(), children_it->second.end());
        seen.reserve(children_it->second.size());
        descendants.reserve(children_it->second.size());
    }
    for (std::size_t index = 0; index < pending.size(); ++index)
    {
        const auto child_object_id = pending[index];
        if (!seen.emplace(child_object_id).second)
        {
            continue;
        }
        descendants.push_back(child_object_id);

        auto inode_it = working_inodes_.find(child_object_id);
        if (inode_it == working_inodes_.end() || !inode_it->second.is_directory)
        {
            continue;
        }

        if (auto grandchildren_it = working_child_object_ids_by_parent_.find(child_object_id);
            grandchildren_it != working_child_object_ids_by_parent_.end())
        {
            pending.insert(pending.end(), grandchildren_it->second.begin(), grandchildren_it->second.end());
        }
    }

    return descendants;
}

void MetadataStore::UpsertWorkingDirectoryLink(
    std::uint64_t parent_object_id,
    const std::wstring& entry_name,
    std::uint64_t child_object_id,
    std::uint64_t xid,
    std::string entry_name_utf8,
    std::uint64_t sibling_id,
    std::uint64_t date_added,
    std::uint16_t flags
)
{
    const auto key = BuildWorkingDirectoryLinkIndexKey(parent_object_id, entry_name);
    auto index_it = working_directory_link_index_.find(key);
    if (index_it != working_directory_link_index_.end() &&
        index_it->second < working_directory_links_.size())
    {
        auto& link = working_directory_links_[index_it->second];
        working_inodes_.Touch(child_object_id);
        if (link.child_object_id != child_object_id)
        {
            working_inodes_.Touch(link.child_object_id);
            RemoveWorkingDirectoryChild(parent_object_id, link.child_object_id);
            AddWorkingDirectoryChild(parent_object_id, child_object_id);
        }
        link.entry_name = entry_name;
        link.entry_name_utf8 = std::move(entry_name_utf8);
        link.child_object_id = child_object_id;
        link.xid = xid;
        link.sibling_id = sibling_id;
        link.date_added = date_added;
        link.flags = flags;
        return;
    }

    working_inodes_.Touch(child_object_id);
    const auto new_index = working_directory_links_.size();
    working_directory_links_.push_back(DirectoryLink
    {
        parent_object_id,
        entry_name,
        child_object_id,
        xid,
        std::move(entry_name_utf8),
        sibling_id,
        date_added,
        flags
    });
    AddWorkingDirectoryChild(parent_object_id, child_object_id);
    working_directory_link_index_[key] = new_index;
}

void MetadataStore::RemoveWorkingDirectoryLink(std::uint64_t parent_object_id, const std::wstring& entry_name)
{
    const auto key = BuildWorkingDirectoryLinkIndexKey(parent_object_id, entry_name);
    auto index_it = working_directory_link_index_.find(key);
    if (index_it == working_directory_link_index_.end() ||
        index_it->second >= working_directory_links_.size())
    {
        RebuildWorkingDirectoryIndexes();
        index_it = working_directory_link_index_.find(key);
        if (index_it == working_directory_link_index_.end())
        {
            return;
        }
    }

    const auto removed_index = index_it->second;
    const auto removed_child_object_id = working_directory_links_[removed_index].child_object_id;
    working_inodes_.Touch(removed_child_object_id);
    const auto last_index = working_directory_links_.size() - 1;
    if (removed_index != last_index)
    {
        working_directory_links_[removed_index] = std::move(working_directory_links_[last_index]);
        working_directory_link_index_[
            BuildWorkingDirectoryLinkIndexKey(
                working_directory_links_[removed_index].parent_object_id,
                working_directory_links_[removed_index].entry_name)] = removed_index;
    }
    working_directory_links_.pop_back();
    working_directory_link_index_.erase(key);
    RemoveWorkingDirectoryChild(parent_object_id, removed_child_object_id);
}

bool MetadataStore::IsLikelyRawDevicePath(const std::wstring& path)
{
    if (path.empty())
    {
        return false;
    }

    std::wstring normalized = path;
    std::transform(normalized.begin(), normalized.end(), normalized.begin(), [](wchar_t c)
    {
        return static_cast<wchar_t>(std::towlower(c));
    });

    return normalized.rfind(LR"(\\.\physicaldrive)", 0) == 0 ||
           normalized.rfind(LR"(\\?\physicaldrive)", 0) == 0;
}

std::uint64_t MetadataStore::RootDirectoryObjectId() const
{
    if (IsLikelyRawDevicePath(context_.device_path))
    {
        return kApfsRootDirectoryObjectId;
    }

    const auto root_path = std::wstring(L"\\");
    if (root_directory_object_id_ != 0)
    {
        return root_directory_object_id_;
    }
    return container_omap_object_id_ != 0
        ? container_omap_object_id_
        : StableObjectIdFromPath(root_path);
}

bool MetadataStore::StageObjectMapUpdate(
    std::uint64_t object_id,
    std::uint64_t physical_address,
    std::uint64_t logical_size
)
{
    if (!IsNativeWriteReady() || object_id == 0)
    {
        return false;
    }

    ObjectMapUpdate next_update
    {
        object_id,
        physical_address,
        logical_size,
        checkpoint_xid_ + 1
    };

    auto existing = pending_object_map_update_index_.find(object_id);
    if (existing != pending_object_map_update_index_.end() &&
        existing->second < pending_object_map_updates_.size())
    {
        pending_object_map_updates_[existing->second] = next_update;
        return true;
    }

    if (existing != pending_object_map_update_index_.end())
    {
        pending_object_map_update_index_.erase(existing);
        pending_object_map_update_scan_count_.fetch_add(1, std::memory_order_relaxed);
        RebuildPendingObjectMapUpdateIndex();
        if (auto rebuilt = pending_object_map_update_index_.find(object_id);
            rebuilt != pending_object_map_update_index_.end() &&
            rebuilt->second < pending_object_map_updates_.size())
        {
            pending_object_map_updates_[rebuilt->second] = next_update;
            return true;
        }
    }

    pending_object_map_update_index_[object_id] = pending_object_map_updates_.size();
    pending_object_map_updates_.push_back(next_update);
    return true;
}

void MetadataStore::RebuildPendingObjectMapUpdateIndex()
{
    pending_object_map_update_index_.clear();
    pending_object_map_update_index_.reserve(pending_object_map_updates_.size());
    for (std::size_t index = 0; index < pending_object_map_updates_.size(); ++index)
    {
        pending_object_map_update_index_[pending_object_map_updates_[index].object_id] = index;
    }
}

void MetadataStore::RebuildPendingSpacemanAllocationIndex()
{
    pending_spaceman_allocation_index_rebuild_count_.fetch_add(1, std::memory_order_relaxed);
    pending_spaceman_allocation_index_.clear();
    for (std::size_t index = 0; index < pending_spaceman_allocations_.size(); ++index)
    {
        pending_spaceman_allocation_index_.emplace(
            pending_spaceman_allocations_[index].physical_address,
            index);
    }
}

void MetadataStore::ErasePendingSpacemanAllocationAt(std::size_t index)
{
    if (index >= pending_spaceman_allocations_.size())
    {
        return;
    }

    const auto erased_physical_address = pending_spaceman_allocations_[index].physical_address;
    if (index + 1 == pending_spaceman_allocations_.size())
    {
        pending_spaceman_allocations_.pop_back();
        pending_spaceman_allocation_index_.erase(erased_physical_address);
        pending_spaceman_allocation_index_local_erase_count_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    pending_spaceman_allocations_.erase(
        pending_spaceman_allocations_.begin() + static_cast<std::ptrdiff_t>(index));
    pending_spaceman_allocation_index_.erase(erased_physical_address);
    for (auto& [_, tracked_index] : pending_spaceman_allocation_index_)
    {
        if (tracked_index > index)
        {
            --tracked_index;
        }
    }
    pending_spaceman_allocation_index_local_erase_count_.fetch_add(1, std::memory_order_relaxed);
}

void MetadataStore::ResizePendingSpacemanAllocationAt(std::size_t index, std::uint64_t bytes)
{
    if (index >= pending_spaceman_allocations_.size())
    {
        return;
    }

    pending_spaceman_allocations_[index].bytes = bytes;
    pending_spaceman_allocation_index_local_resize_count_.fetch_add(1, std::memory_order_relaxed);
}

std::optional<std::size_t> MetadataStore::FindPendingSpacemanAllocationIndex(
    std::uint64_t physical_address) const
{
    if (pending_spaceman_allocation_index_.size() != pending_spaceman_allocations_.size())
    {
        return std::nullopt;
    }

    const auto index_it = pending_spaceman_allocation_index_.find(physical_address);
    if (index_it == pending_spaceman_allocation_index_.end() ||
        index_it->second >= pending_spaceman_allocations_.size())
    {
        return std::nullopt;
    }

    if (pending_spaceman_allocations_[index_it->second].physical_address != physical_address)
    {
        return std::nullopt;
    }
    return index_it->second;
}

bool MetadataStore::PendingSpacemanAllocationsOverlap(
    std::uint64_t physical_address,
    std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0 ||
        physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes))
    {
        return true;
    }
    if (pending_spaceman_allocation_index_.size() != pending_spaceman_allocations_.size())
    {
        return true;
    }
    if (pending_spaceman_allocations_.empty())
    {
        return false;
    }

    const auto range_end = physical_address + bytes;
    const auto overlaps_indexed_allocation =
        [&](std::map<std::uint64_t, std::size_t>::const_iterator index_it)
    {
        if (index_it == pending_spaceman_allocation_index_.end())
        {
            return false;
        }
        if (index_it->second >= pending_spaceman_allocations_.size())
        {
            return true;
        }

        const auto& allocation = pending_spaceman_allocations_[index_it->second];
        if (allocation.physical_address != index_it->first ||
            allocation.physical_address == 0 ||
            allocation.bytes == 0 ||
            allocation.physical_address > (std::numeric_limits<std::uint64_t>::max() - allocation.bytes))
        {
            return true;
        }

        const auto allocation_end = allocation.physical_address + allocation.bytes;
        return physical_address < allocation_end && allocation.physical_address < range_end;
    };

    const auto next_it = pending_spaceman_allocation_index_.lower_bound(physical_address);
    if (overlaps_indexed_allocation(next_it))
    {
        return true;
    }
    if (next_it != pending_spaceman_allocation_index_.begin())
    {
        auto previous_it = next_it;
        --previous_it;
        if (overlaps_indexed_allocation(previous_it))
        {
            return true;
        }
    }

    return false;
}

bool MetadataStore::StageSpacemanAllocation(std::uint64_t physical_address, std::uint64_t bytes)
{
    if (!IsNativeWriteReady() || physical_address == 0 || bytes == 0)
    {
        return false;
    }

    const auto aligned_bytes = AlignExtentBytes(bytes);
    if (aligned_bytes == 0)
    {
        return false;
    }
    if (physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
    {
        return false;
    }
    if (total_blocks_ != 0)
    {
        if (block_size_ == 0 ||
            total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
        {
            return false;
        }
        const auto container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
        if ((physical_address + aligned_bytes) > container_bytes)
        {
            return false;
        }
    }
    if (ExtentOverlapsReservedMetadata(physical_address, aligned_bytes))
    {
        return false;
    }
    if (ExtentOverlapsLiveAllocation(physical_address, aligned_bytes))
    {
        return false;
    }

    const auto allocation_index = pending_spaceman_allocations_.size();
    pending_spaceman_allocations_.push_back(SpacemanAllocation
    {
        physical_address,
        aligned_bytes
    });
    const auto insert_result = pending_spaceman_allocation_index_.emplace(physical_address, allocation_index);
    if (!insert_result.second)
    {
        pending_spaceman_allocations_.pop_back();
        RebuildPendingSpacemanAllocationIndex();
        return false;
    }
    return true;
}

bool MetadataStore::StageSpacemanDeallocation(std::uint64_t physical_address, std::uint64_t bytes)
{
    if (!IsNativeWriteReady() || physical_address == 0 || bytes == 0)
    {
        return false;
    }

    const auto aligned_bytes = AlignExtentBytes(bytes);
    if (aligned_bytes == 0)
    {
        return false;
    }
    if (physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
    {
        return false;
    }
    if (total_blocks_ != 0)
    {
        if (block_size_ == 0 ||
            total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / static_cast<std::uint64_t>(block_size_)))
        {
            return false;
        }
        const auto container_bytes = total_blocks_ * static_cast<std::uint64_t>(block_size_);
        if ((physical_address + aligned_bytes) > container_bytes)
        {
            return false;
        }
    }
    if (ExtentOverlapsReservedMetadata(physical_address, aligned_bytes))
    {
        return false;
    }

    pending_spaceman_deallocations_.push_back(SpacemanAllocation
    {
        physical_address,
        aligned_bytes
    });
    return true;
}

bool MetadataStore::IsCommittedNativeSparseFile(std::uint64_t object_id) const
{
    const auto inode = committed_inodes_.find(object_id);
    if (!CanUseAppleTransactionWriter() || inode == committed_inodes_.end() ||
        inode->second.node_type != NodeType::RegularFile || !inode->second.allocation_size ||
        (inode->second.bsd_flags & kAppleBsdCompressedFlag) != 0)
        return false;
    const auto attributes = committed_extended_attributes_.find(object_id);
    if (attributes != committed_extended_attributes_.end() &&
        std::any_of(attributes->second.begin(), attributes->second.end(),
            [](const auto& item) { return item.first == "com.apple.decmpfs"; })) return false;
    if (inode->second.internal_flags & kAppleInodeSparseFlag) return true;
    if (*inode->second.allocation_size < inode->second.logical_size ||
        *inode->second.allocation_size < AlignExtentBytes(inode->second.logical_size)) return true;
    const auto extents = committed_read_extents_.find(object_id);
    return extents != committed_read_extents_.end() && std::any_of(extents->second.begin(), extents->second.end(),
        [](const auto& extent) { return extent.physical_address == 0; });
}

std::uint64_t MetadataStore::NativeSparseRetainedSize(std::uint64_t object_id) const
{
    auto size = committed_inodes_.at(object_id).logical_size;
    for (const auto index : pending_mutations_.WithObject(object_id))
        if (pending_mutations_[index].operation == MutationOperation::SetFileSize ||
            pending_mutations_[index].operation == MutationOperation::SetAllocationSize)
            size = (std::min)(size, pending_mutations_[index].length);
    return size;
}

bool MetadataStore::NativeSparseOwnershipEligible(std::uint64_t object_id) const
{
    if (!authoritative_apple_checkpoint_view_ || !device_) return false;
    const auto& checkpoint = *authoritative_apple_checkpoint_view_;
    const auto volume = std::find_if(checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [&](const auto& v) { return v.superblock.object_id == context_.volume_object_id; });
    if (volume == checkpoint.volumes.end() || !volume->extentref_tree) return false;
    MetadataStoreDeviceSource source(*device_, known_chunks_);
    std::string error;
    std::vector<catalog::BtreeRecord> records, refs;
    if (!ReadPlainVolumeObjects(source, checkpoint, context_.volume_object_id, {object_id}, {}, records, refs, error)) return false;
    unsigned owners = 0, streams = 0;
    std::vector<AppleFileExtentRecord> extents;
    for (const auto& record : records)
    {
        std::uint64_t id = 0, type = 0;
        if (!ParseAppleFsKey(record, id, type)) return false;
        if (type == kAppleFsRecordTypeInode)
        {
            AppleInodeRecord inode;
            if (!ApfsExtendedRecordCodec::DecodeInode(record, inode, error)) return false;
            if (inode.private_id != object_id) continue;
            ++owners;
            const auto* stream = FindAppleExtendedField(inode.extended_fields, kAppleInodeDataStreamField);
            const auto& prior = committed_inodes_.at(object_id);
            const auto* sparse_bytes = FindAppleExtendedField(inode.extended_fields, kAppleInodeSparseBytesField);
            if (((inode.internal_flags & kAppleInodeSparseFlag) != 0) != (sparse_bytes != nullptr) ||
                (sparse_bytes && sparse_bytes->data.size() != 8)) return false;
            if (inode.object_id != object_id || !stream || stream->data.size() != 40 ||
                catalog::ReadU64LE(stream->data, 0) != prior.logical_size ||
                catalog::ReadU64LE(stream->data, 8) != prior.allocation_size ||
                catalog::ReadU64LE(stream->data, 16).value_or(1) != 0) return false;
        }
        if (id != object_id) continue;
        if (type == kAppleFsRecordTypeDstreamId)
        {
            AppleDataStreamIdRecord stream;
            if (!DecodeAppleDataStreamIdRecord(record, stream, error) || stream.reference_count != 1) return false;
            ++streams;
        }
        if (type == kAppleFsRecordTypeFileExtent)
        {
            AppleFileExtentRecord extent;
            if (!DecodeAppleFileExtentRecord(record, extent, block_size_) || extent.crypto_id) return false;
            extents.push_back(extent);
        }
    }
    if (owners != 1 || (streams != 1 && !(streams == 0 && committed_inodes_.at(object_id).allocation_size == 0))) return false;
    std::map<std::uint64_t, ApplePhysicalExtentRecord> references;
    for (const auto& record : refs)
    {
        ApplePhysicalExtentRecord ref;
        if (!DecodeApplePhysicalExtentRecord(record, ref, error) ||
            !references.emplace(ref.physical_block, ref).second) return false;
    }
    std::uint64_t end = 0;
    const auto capacity = checkpoint.container.superblock.block_count;
    for (const auto& [physical, ref] : references)
    {
        if (!physical || physical < end || physical >= capacity || !ref.block_count || ref.block_count > capacity - physical) return false;
        end = physical + ref.block_count;
    }
    for (const auto& extent : extents)
    {
        if (!extent.physical_block) continue;
        auto cursor = extent.physical_block;
        if (cursor >= capacity || extent.length_bytes / block_size_ > capacity - cursor) return false;
        const auto finish = cursor + extent.length_bytes / block_size_;
        auto ref = references.upper_bound(cursor);
        if (ref != references.begin()) --ref;
        while (cursor < finish)
        {
            if (ref == references.end() || ref->first > cursor || ref->first + ref->second.block_count <= cursor ||
                ref->second.reference_count < 1) return false;
            cursor = (std::min)(finish, ref->first + ref->second.block_count);
            ++ref;
        }
    }
    return true;
}

MetadataStore::MutationStatus MetadataStore::PreflightNativeSparseMutation(
    const MutationRequest& request, std::uint64_t* out_allocation) const
try
{
    if (immutable_snapshot_view_)
    {
        if (out_allocation) *out_allocation = 0;
        return MutationStatus::UnsupportedOperation;
    }
    const auto inode = LookupWorkingInodeByPath(request.path);
    if (!inode || !IsCommittedNativeSparseFile(inode->object_id)) return MutationStatus::Applied;
    if (request.operation != MutationOperation::Write && request.operation != MutationOperation::SetFileSize &&
        request.operation != MutationOperation::SetAllocationSize) return MutationStatus::Applied;
    if (sparse_preflight_hook_for_tests_) sparse_preflight_hook_for_tests_();
    if (request.operation == MutationOperation::SetAllocationSize || pending_read_extent_updates_.contains(inode->object_id) ||
        !NativeSparseOwnershipEligible(inode->object_id)) return MutationStatus::UnsupportedOperation;
    const auto allocation = request.operation == MutationOperation::SetFileSize
        ? NativeSparseWriteAllocation(inode->object_id, 0, 0, request.length)
        : NativeSparseWriteAllocation(inode->object_id, request.offset, request.length);
    if (!allocation) return MutationStatus::UnsupportedOperation;
    if (out_allocation) *out_allocation = *allocation;
    return MutationStatus::Applied;
}
catch (const std::bad_alloc&) { return MutationStatus::AllocationFailed; }
catch (const std::length_error&) { return MutationStatus::AllocationFailed; }

std::optional<std::uint64_t> MetadataStore::NativeSparseWriteAllocation(
    std::uint64_t object_id, std::uint64_t offset, std::uint64_t length,
    std::optional<std::uint64_t> resized) const
{
    const auto prior = committed_inodes_.find(object_id);
    const auto next = working_inodes_.find(object_id);
    if (prior == committed_inodes_.end() || next == working_inodes_.end() || block_size_ == 0 ||
        offset > UINT64_MAX - length) return std::nullopt;
    const auto size = resized.value_or((std::max)(next->second.logical_size, offset + length));
    if (size > INT64_MAX || size > UINT64_MAX - (block_size_ - 1)) return std::nullopt;
    const auto source = CommittedFileExtentsForMutation(prior->second);
    if (!source) return std::nullopt;
    std::vector<PreparedPayloadRange> ranges;
    std::uint64_t allocated = 0;
    const auto retained = AlignExtentBytes((std::min)(NativeSparseRetainedSize(object_id), size));
    for (const auto& extent : source->file_extents)
    {
        if (extent.logical_offset % block_size_ || extent.bytes % block_size_ || extent.physical_address % block_size_ ||
            extent.logical_offset > AlignExtentBytes(prior->second.logical_size) ||
            extent.bytes > AlignExtentBytes(prior->second.logical_size) - extent.logical_offset) return std::nullopt;
        if (!extent.physical_address) continue;
        if (extent.bytes > UINT64_MAX - allocated) return std::nullopt;
        allocated += extent.bytes;
        if (extent.logical_offset < retained)
            ranges.push_back({extent.logical_offset, (std::min)(extent.bytes, retained - extent.logical_offset)});
    }
    if (allocated != prior->second.allocation_size) return std::nullopt;
    const auto add = [&](std::uint64_t begin, std::uint64_t count) {
        if (begin >= size || !count) return;
        count = (std::min)(count, size - begin);
        const auto aligned_begin = begin / block_size_ * block_size_;
        ranges.push_back({aligned_begin, AlignExtentBytes(begin + count) - aligned_begin});
    };
    if (const auto dirty = pending_written_ranges_.find(object_id); dirty != pending_written_ranges_.end())
        for (const auto& range : dirty->second) add(range.offset, range.bytes);
    add(offset, length);
    std::sort(ranges.begin(), ranges.end(), [](const auto& a, const auto& b) { return a.offset < b.offset; });
    std::uint64_t end = 0, total = 0;
    for (const auto& range : ranges)
    {
        const auto finish = range.offset + range.bytes;
        if (finish > end) total += finish - (std::max)(end, range.offset);
        end = (std::max)(end, finish);
    }
    return total;
}

std::optional<MetadataStore::FileMutationExtents> MetadataStore::CommittedFileExtentsForMutation(const InodeRecord& inode) const
{
    FileMutationExtents result{};
    const auto storage_size = (std::max)(inode.logical_size, inode.allocation_size.value_or(0));
    if (inode.is_directory || storage_size == 0)
    {
        return result;
    }

    // Pending and committed extent maps are normalized at ingress and every
    // mutation builder preserves logical order. Keep validation below, but do
    // not sort a fresh projection for each delete/overwrite decision.
    const auto build_from_read_extents =
        [&](const std::vector<FileExtent>& read_extents) -> std::optional<FileMutationExtents>
    {
        FileMutationExtents projected{};
        projected.file_extents.reserve(read_extents.size());
        projected.allocations.reserve(read_extents.size() + (inode.data_physical_address == 0 ? 0 : 1));
        for (const auto& extent : read_extents)
        {
            if (extent.bytes == 0 ||
                extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes) ||
                extent.logical_offset >= storage_size)
            {
                return std::nullopt;
            }

            const auto logical_tail = storage_size - extent.logical_offset;
            const auto logical_bytes = std::min(extent.bytes, logical_tail);
            if (logical_bytes == 0)
            {
                return std::nullopt;
            }

            projected.file_extents.push_back(
                {
                    extent.logical_offset,
                    extent.physical_address,
                    extent.bytes,
                });

            if (extent.physical_address == 0)
            {
                continue;
            }

            const auto aligned_bytes = AlignExtentBytes(extent.bytes);
            if (aligned_bytes == 0 ||
                extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
            {
                return std::nullopt;
            }
            projected.allocations.push_back({ extent.physical_address, aligned_bytes });
        }

        std::uint64_t previous_end = 0;
        bool has_contiguous_logical_coverage = true;
        bool has_previous = false;
        for (const auto& extent : projected.file_extents)
        {
            const auto extent_end = extent.logical_offset + extent.bytes;
            if (has_previous && extent.logical_offset < previous_end)
            {
                return std::nullopt;
            }
            if (extent.logical_offset != previous_end)
            {
                has_contiguous_logical_coverage = false;
            }
            previous_end = extent_end;
            has_previous = true;
        }

        if (projected.file_extents.empty() && inode.data_physical_address == 0)
        {
            return projected;
        }

        if (!projected.file_extents.empty())
        {
            if (!CanUseAppleTransactionWriter() && (projected.file_extents.front().logical_offset != 0 ||
                !has_contiguous_logical_coverage ||
                previous_end < storage_size))
            {
                // A partial projection cannot be safely replaced by a
                // synthetic physical span: fragmented allocations may have
                // arbitrary gaps between their extents.
                return std::nullopt;
            }
        }
        else if (inode.data_physical_address != 0)
        {
            const auto aligned_bytes = AlignExtentBytes(storage_size);
            if (aligned_bytes == 0 ||
                inode.data_physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
            {
                return std::nullopt;
            }
            projected.file_extents.push_back(
                {
                    0,
                    inode.data_physical_address,
                    storage_size,
                });
            projected.allocations.push_back({ inode.data_physical_address, aligned_bytes });
        }

        if (CanUseAppleTransactionWriter())
        {
            auto physical = projected.allocations;
            std::sort(physical.begin(), physical.end(), [](const auto& a, const auto& b) {
                return a.physical_address < b.physical_address;
            });
            std::uint64_t end = 0;
            for (const auto& allocation : physical)
            {
                if (!block_size_ || allocation.physical_address % block_size_ ||
                    allocation.physical_address < end ||
                    allocation.physical_address / block_size_ >= total_blocks_ ||
                    allocation.bytes / block_size_ > total_blocks_ - allocation.physical_address / block_size_ ||
                    ExtentOverlapsReservedMetadata(allocation.physical_address, allocation.bytes)) return std::nullopt;
                end = allocation.physical_address + allocation.bytes;
            }
        }
        if (!NormalizeSpacemanExtents(projected.allocations))
        {
            return std::nullopt;
        }
        return projected;
    };

    if (auto pending_extents_it = pending_read_extent_updates_.find(inode.object_id);
        pending_extents_it != pending_read_extent_updates_.end())
    {
        return build_from_read_extents(pending_extents_it->second);
    }

    if (auto extents_it = committed_read_extents_.find(inode.object_id);
        extents_it != committed_read_extents_.end())
    {
        return build_from_read_extents(extents_it->second);
    }

    if (inode.data_physical_address == 0)
    {
        return result;
    }

    const auto aligned_bytes = AlignExtentBytes(storage_size);
    if (aligned_bytes == 0 ||
        inode.data_physical_address > (std::numeric_limits<std::uint64_t>::max() - aligned_bytes))
    {
        return std::nullopt;
    }

    result.file_extents.push_back(
        {
            0,
            inode.data_physical_address,
            storage_size,
        });
    result.allocations.push_back({ inode.data_physical_address, aligned_bytes });
    return result;
}

bool MetadataStore::StageCommittedFileExtentDeallocations(const FileMutationExtents& extents)
{
    for (const auto& allocation : extents.allocations)
    {
        if (!StageSpacemanDeallocation(allocation.physical_address, allocation.bytes))
        {
            return false;
        }
    }

    return true;
}

bool MetadataStore::HasPendingSpacemanAllocation(std::uint64_t physical_address, std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0)
    {
        return false;
    }

    const auto aligned_bytes = AlignExtentBytes(bytes);
    if (aligned_bytes == 0)
    {
        return false;
    }

    const auto allocation_index = FindPendingSpacemanAllocationIndex(physical_address);
    return allocation_index.has_value() &&
           pending_spaceman_allocations_[allocation_index.value()].bytes == aligned_bytes;
}

bool MetadataStore::PendingReadExtentsCoverLogicalRange(
    std::uint64_t object_id,
    std::uint64_t offset,
    std::uint64_t length) const
{
    if (length == 0)
    {
        return true;
    }

    if (offset > (std::numeric_limits<std::uint64_t>::max() - length))
    {
        return false;
    }

    auto extents_it = pending_read_extent_updates_.find(object_id);
    if (extents_it == pending_read_extent_updates_.end())
    {
        return false;
    }

    const auto pending_allocation_contains_range =
        [&](std::uint64_t physical_address, std::uint64_t bytes) -> bool
    {
        if (physical_address == 0 ||
            bytes == 0 ||
            physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes) ||
            pending_spaceman_allocation_index_.size() != pending_spaceman_allocations_.size())
        {
            return false;
        }

        auto allocation_it = pending_spaceman_allocation_index_.upper_bound(physical_address);
        if (allocation_it == pending_spaceman_allocation_index_.begin())
        {
            return false;
        }
        --allocation_it;
        if (allocation_it->second >= pending_spaceman_allocations_.size())
        {
            return false;
        }

        const auto& allocation = pending_spaceman_allocations_[allocation_it->second];
        return allocation.physical_address == allocation_it->first &&
               PhysicalRangeContains(allocation.physical_address, allocation.bytes, physical_address, bytes);
    };

    const auto* extents = &extents_it->second;
    const auto range_end = offset + length;
    auto covered_until = offset;
    for (const auto& extent : *extents)
    {
        if (extent.bytes == 0 ||
            extent.logical_offset > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
        {
            return false;
        }

        const auto extent_end = extent.logical_offset + extent.bytes;
        if (extent_end <= covered_until)
        {
            continue;
        }
        if (extent.logical_offset > covered_until)
        {
            return false;
        }

        const auto next_covered = std::min(extent_end, range_end);
        const auto physical_offset = covered_until - extent.logical_offset;
        if (extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - physical_offset) ||
            !pending_allocation_contains_range(
                extent.physical_address + physical_offset,
                next_covered - covered_until))
        {
            return false;
        }

        covered_until = next_covered;
        if (covered_until >= range_end)
        {
            return true;
        }
    }

    return false;
}

bool MetadataStore::CoalescePendingWriteMutation(std::uint64_t object_id, const MutationRequest& request)
{
    return CoalescePendingWriteMutation(object_id, request, nullptr);
}

bool MetadataStore::CoalescePendingWriteMutation(
    std::uint64_t object_id,
    const MutationRequest& request,
    const std::wstring* canonical_path_key,
    const std::wstring* normalized_path)
{
    if (!pending_write_object_ids_.contains(object_id))
    {
        pending_write_object_ids_.insert(object_id);
        pending_write_mutation_index_by_object_id_[object_id] = pending_mutations_.size();
        AddPendingMutation(request);
        return false;
    }

    auto index_it = pending_write_mutation_index_by_object_id_.find(object_id);
    if (index_it == pending_write_mutation_index_by_object_id_.end() ||
        index_it->second >= pending_mutations_.size())
    {
        RebuildPendingWriteObjectIds();
        index_it = pending_write_mutation_index_by_object_id_.find(object_id);
    }

    if (index_it == pending_write_mutation_index_by_object_id_.end() ||
        index_it->second >= pending_mutations_.size())
    {
        pending_write_object_ids_.insert(object_id);
        pending_write_mutation_index_by_object_id_[object_id] = pending_mutations_.size();
        AddPendingMutation(request);
        return false;
    }

    const auto remove_index = index_it->second;
    const auto indexed_inode = pending_mutations_[remove_index].operation == MutationOperation::Write
        ? [&]() -> const InodeRecord*
        {
            if (canonical_path_key != nullptr)
            {
                return LookupWorkingInodeByCanonicalPathKeyView(*canonical_path_key);
            }
            return LookupWorkingInodeByCanonicalPathKeyView(
                CanonicalPathKeyFromNormalizedPath(NormalizePath(pending_mutations_[remove_index].path)));
        }()
        : nullptr;
    if (indexed_inode == nullptr || indexed_inode->object_id != object_id)
    {
        RebuildPendingWriteObjectIds();
        index_it = pending_write_mutation_index_by_object_id_.find(object_id);
        if (index_it == pending_write_mutation_index_by_object_id_.end() ||
            index_it->second >= pending_mutations_.size())
        {
            pending_write_object_ids_.insert(object_id);
            pending_write_mutation_index_by_object_id_[object_id] = pending_mutations_.size();
            AddPendingMutation(request);
            return false;
        }
    }

    const auto indexed_remove = pending_write_mutation_index_by_object_id_.at(object_id);
    UntrackPendingCloseDelaySummaryWriteMutation(pending_mutations_[indexed_remove]);
    if (indexed_remove + 1 == pending_mutations_.size())
    {
        ReplacePendingMutation(indexed_remove, request);
        TrackPendingCloseDelaySummaryMutation(
            request,
            normalized_path != nullptr ? *normalized_path : NormalizePath(request.path),
            object_id,
            canonical_path_key);
        return true;
    }

    pending_mutations_.Remove(indexed_remove);
    pending_write_mutation_index_by_object_id_.erase(object_id);
    for (auto& entry : pending_write_mutation_index_by_object_id_)
    {
        auto& index = entry.second;
        if (index > indexed_remove)
        {
            --index;
        }
    }
    for (auto& entry : pending_basic_info_mutation_index_by_object_id_)
    {
        auto& index = entry.second;
        if (index > indexed_remove)
        {
            --index;
        }
    }

    pending_write_mutation_index_by_object_id_[object_id] = pending_mutations_.size();
    AddPendingMutation(request);
    TrackPendingCloseDelaySummaryMutation(
        request,
        normalized_path != nullptr ? *normalized_path : NormalizePath(request.path),
        object_id,
        canonical_path_key);
    return true;
}

void MetadataStore::RebuildPendingBasicInfoMutationIndex()
{
    pending_basic_info_mutation_index_by_object_id_.clear();
    pending_basic_info_mutation_index_by_object_id_.reserve(pending_mutations_.size());
    for (std::size_t index = 0; index < pending_mutations_.size(); ++index)
    {
        const auto& mutation = pending_mutations_[index];
        if (mutation.operation != MutationOperation::SetBasicInfo)
        {
            continue;
        }

        if (const auto owner = PendingMutationOwner(index)) pending_basic_info_mutation_index_by_object_id_[owner] = index;
    }
}

bool MetadataStore::CoalescePendingSetFileSizeMutation(
    std::uint64_t object_id,
    const MutationRequest& request,
    const std::wstring* canonical_path_key)
{
    if (object_id == 0 ||
        pending_mutations_.empty() ||
        !pending_close_delay_created_file_object_ids_.contains(object_id))
    {
        return false;
    }

    const auto last_index = pending_mutations_.size() - 1;
    const auto& last_mutation = pending_mutations_.back();
    if (last_mutation.operation != MutationOperation::SetFileSize)
    {
        return false;
    }

    const auto request_key = canonical_path_key != nullptr
        ? *canonical_path_key
        : CanonicalPathKeyFromNormalizedPath(NormalizePath(request.path));
    if (canonical_path_key == nullptr)
    {
        pending_set_file_size_coalesce_path_fallback_count_.fetch_add(1, std::memory_order_relaxed);
    }
    const auto last_key = canonical_path_key != nullptr && last_mutation.path == request.path
        ? *canonical_path_key
        : CanonicalPathKeyFromNormalizedPath(NormalizePath(last_mutation.path));
    if (canonical_path_key == nullptr || last_mutation.path != request.path)
    {
        pending_set_file_size_coalesce_path_fallback_count_.fetch_add(1, std::memory_order_relaxed);
    }
    if (request_key.empty() || last_key != request_key)
    {
        return false;
    }

    const auto* indexed_inode = LookupWorkingInodeByCanonicalPathKeyView(last_key);
    if (indexed_inode == nullptr || indexed_inode->object_id != object_id)
    {
        return false;
    }

    ReplacePendingMutation(last_index, request);
    return true;
}

bool MetadataStore::CoalescePendingBasicInfoMutation(
    std::uint64_t object_id,
    const MutationRequest& request,
    const std::wstring* canonical_path_key)
{
    auto index_it = pending_basic_info_mutation_index_by_object_id_.find(object_id);
    if (index_it == pending_basic_info_mutation_index_by_object_id_.end() ||
        index_it->second >= pending_mutations_.size())
    {
        RebuildPendingBasicInfoMutationIndex();
        index_it = pending_basic_info_mutation_index_by_object_id_.find(object_id);
    }

    if (index_it == pending_basic_info_mutation_index_by_object_id_.end() ||
        index_it->second >= pending_mutations_.size())
    {
        return false;
    }

    const auto& indexed_mutation = pending_mutations_[index_it->second];
    std::optional<std::wstring> request_key_storage;
    const auto& request_key = canonical_path_key != nullptr
        ? *canonical_path_key
        : request_key_storage.emplace(CanonicalPathKeyFromNormalizedPath(NormalizePath(request.path)));
    if (canonical_path_key == nullptr)
    {
        pending_basic_info_coalesce_path_fallback_count_.fetch_add(1, std::memory_order_relaxed);
    }
    const auto indexed_key = canonical_path_key != nullptr && indexed_mutation.path == request.path
        ? *canonical_path_key
        : CanonicalPathKeyFromNormalizedPath(NormalizePath(indexed_mutation.path));
    if (canonical_path_key == nullptr || indexed_mutation.path != request.path)
    {
        pending_basic_info_coalesce_path_fallback_count_.fetch_add(1, std::memory_order_relaxed);
    }
    const auto* indexed_inode = indexed_mutation.operation == MutationOperation::SetBasicInfo
        ? LookupWorkingInodeByCanonicalPathKeyView(indexed_key)
        : nullptr;
    if (indexed_inode == nullptr ||
        indexed_inode->object_id != object_id ||
        indexed_key != request_key)
    {
        RebuildPendingBasicInfoMutationIndex();
        index_it = pending_basic_info_mutation_index_by_object_id_.find(object_id);
        if (index_it == pending_basic_info_mutation_index_by_object_id_.end() ||
            index_it->second >= pending_mutations_.size())
        {
            return false;
        }

        const auto& rebuilt_mutation = pending_mutations_[index_it->second];
        pending_basic_info_coalesce_path_fallback_count_.fetch_add(1, std::memory_order_relaxed);
        const auto rebuilt_key = CanonicalPathKeyFromNormalizedPath(NormalizePath(rebuilt_mutation.path));
        const auto* rebuilt_inode = rebuilt_mutation.operation == MutationOperation::SetBasicInfo
            ? LookupWorkingInodeByCanonicalPathKeyView(rebuilt_key)
            : nullptr;
        if (rebuilt_inode == nullptr ||
            rebuilt_inode->object_id != object_id ||
            rebuilt_key != request_key)
        {
            return false;
        }

        ReplacePendingMutation(index_it->second, request);
        return true;
    }

    ReplacePendingMutation(index_it->second, request);
    return true;
}

bool MetadataStore::CoalescePendingRenameMutation(
    std::uint64_t object_id,
    const MutationRequest& request,
    const std::wstring& source_path_key,
    const std::wstring& destination_path_key)
{
    if (object_id == 0 ||
        request.replace_if_exists ||
        source_path_key.empty() ||
        destination_path_key.empty() ||
        source_path_key == destination_path_key)
    {
        return false;
    }

    for (auto reverse_it = pending_mutations_.rbegin(); reverse_it != pending_mutations_.rend(); ++reverse_it)
    {
        const auto pending_index = static_cast<std::size_t>(
            std::distance(reverse_it, pending_mutations_.rend()) - 1);
        const auto& pending = *reverse_it;
        if (pending.operation == MutationOperation::Rename)
        {
            const auto& pending_source_key = pending_mutations_.KeysOf(pending_index).path;
            const auto& pending_destination_key = pending_mutations_.KeysOf(pending_index).secondary;
            if (pending_source_key.empty() || pending_destination_key.empty())
            {
                return false;
            }

            if (pending_destination_key == source_path_key &&
                !pending.replace_if_exists)
            {
                const auto* current_inode = LookupWorkingInodeByCanonicalPathKeyView(destination_path_key);
                if (current_inode == nullptr ||
                    current_inode->object_id != object_id ||
                    current_inode->is_directory ||
                    pending_source_key == destination_path_key)
                {
                    return false;
                }

                auto compacted = request;
                compacted.path = pending.path;
                compacted.secondary_path = request.secondary_path;
                ReplacePendingMutation(pending_index, compacted);
                return true;
            }

            if (pending_source_key == source_path_key ||
                pending_destination_key == source_path_key ||
                pending_source_key == destination_path_key ||
                pending_destination_key == destination_path_key)
            {
                return false;
            }

            continue;
        }

        if (pending.operation == MutationOperation::CreateFile ||
            pending.operation == MutationOperation::CreateDirectory ||
            pending.operation == MutationOperation::Write ||
            pending.operation == MutationOperation::SetFileSize ||
            pending.operation == MutationOperation::Delete ||
            pending.operation == MutationOperation::SetBasicInfo ||
            pending.operation == MutationOperation::SetInodeMetadata ||
            pending.operation == MutationOperation::SetSymbolicLinkTarget ||
            pending.operation == MutationOperation::RemoveSymbolicLinkTarget ||
            pending.operation == MutationOperation::RestoreDirectoryFromSymbolicLink ||
            pending.operation == MutationOperation::SetAllocationSize)
        {
            const auto& pending_path_key = pending_mutations_.KeysOf(pending_index).path;
            if (pending_path_key == source_path_key ||
                pending_path_key == destination_path_key)
            {
                return false;
            }

            if (pending.operation == MutationOperation::CreateFile ||
                pending.operation == MutationOperation::CreateDirectory ||
                pending.operation == MutationOperation::Delete)
            {
                if (IsDescendantPathKey(source_path_key, pending_path_key) ||
                    IsDescendantPathKey(destination_path_key, pending_path_key) ||
                    IsDescendantPathKey(pending_path_key, source_path_key) ||
                    IsDescendantPathKey(pending_path_key, destination_path_key))
                {
                    return false;
                }
            }
        }
    }

    return false;
}

void MetadataStore::RebuildPendingWriteObjectIds()
{
    pending_write_object_ids_.clear();
    pending_write_mutation_index_by_object_id_.clear();
    pending_write_object_ids_.reserve(pending_mutations_.size());
    pending_write_mutation_index_by_object_id_.reserve(pending_mutations_.size());
    for (std::size_t index = 0; index < pending_mutations_.size(); ++index)
    {
        const auto& mutation = pending_mutations_[index];
        if (mutation.operation == MutationOperation::SetAllocationSize ||
            mutation.operation == MutationOperation::RestoreDirectoryFromSymbolicLink)
        {
            pending_write_object_ids_.erase(mutation.object_id);
            pending_write_mutation_index_by_object_id_.erase(mutation.object_id);
            continue;
        }
        if (mutation.operation != MutationOperation::Write)
        {
            continue;
        }

        if (const auto owner = PendingMutationOwner(index); owner && working_inodes_.contains(owner))
        {
            pending_write_object_ids_.insert(owner);
            pending_write_mutation_index_by_object_id_[owner] = index;
        }
    }
}

const std::vector<MetadataStore::FileExtent>* MetadataStore::LookupSortedReadExtents(std::uint64_t object_id) const
{
    // These internal maps only receive vectors from SetCommittedReadExtents,
    // RebuildReadExtentsFromBtreeRecords, or mutation builders that preserve
    // logical order. Do not rescan every extent on the commit hot path just to
    // re-prove that invariant; external vectors are normalized at ingress.
    const auto pending_extents_it = pending_read_extent_updates_.find(object_id);
    if (pending_extents_it != pending_read_extent_updates_.end())
    {
        return &pending_extents_it->second;
    }

    const auto working_extents_it = working_read_extents_.find(object_id);
    if (working_extents_it != working_read_extents_.end())
    {
        return &working_extents_it->second;
    }

    const auto committed_extents_it = committed_read_extents_.find(object_id);
    if (committed_extents_it != committed_read_extents_.end())
    {
        return &committed_extents_it->second;
    }

    return nullptr;
}

void MetadataStore::ClearPendingPayloadSummary()
{
    ClearPendingPayloadPathKeys();
    ClearPendingPayloadObjectSummary();
}

void MetadataStore::ClearPendingPayloadPathKeys()
{
    pending_payload_path_keys_.clear();
    pending_payload_path_key_order_.clear();
    pending_payload_path_key_order_valid_ = true;
}

void MetadataStore::InsertPendingPayloadPathKey(
    const std::wstring& path_key,
    std::uint64_t object_id)
{
    if (path_key.empty())
    {
        return;
    }

    auto [it, inserted] = pending_payload_path_keys_.try_emplace(path_key, object_id);
    if (!inserted)
    {
        if (it->second == object_id)
        {
            return;
        }
        it->second = object_id;
        InvalidatePendingPayloadPathKeyOrder();
        return;
    }

    InvalidatePendingPayloadPathKeyOrder();
}

void MetadataStore::InsertPendingPayloadPathKey(
    std::wstring&& path_key,
    std::uint64_t object_id)
{
    if (path_key.empty())
    {
        return;
    }

    auto [it, inserted] = pending_payload_path_keys_.try_emplace(std::move(path_key), object_id);
    if (!inserted)
    {
        if (it->second == object_id)
        {
            return;
        }
        it->second = object_id;
    }
    InvalidatePendingPayloadPathKeyOrder();
}

void MetadataStore::ErasePendingPayloadPathKey(const std::wstring& path_key)
{
    if (pending_payload_path_keys_.erase(path_key) == 0)
    {
        return;
    }

    if (pending_payload_path_key_order_valid_)
    {
        pending_payload_path_key_order_.erase(path_key);
    }
    else
    {
        InvalidatePendingPayloadPathKeyOrder();
    }
}

std::optional<std::uint64_t> MetadataStore::LookupPendingPayloadPathObjectId(const std::wstring& path_key) const
{
    const auto it = pending_payload_path_keys_.find(path_key);
    if (it == pending_payload_path_keys_.end())
    {
        return std::nullopt;
    }

    return it->second;
}

void MetadataStore::InvalidatePendingPayloadPathKeyOrder()
{
    if (pending_payload_path_key_order_valid_)
    {
        pending_payload_path_key_order_valid_ = false;
        pending_payload_path_key_order_.clear();
    }
}

void MetadataStore::EnsurePendingPayloadPathKeyOrder()
{
    if (pending_payload_path_key_order_valid_ &&
        pending_payload_path_key_order_.size() == pending_payload_path_keys_.size())
    {
        return;
    }

    pending_payload_path_key_order_.clear();
    for (const auto& [payload_path, payload_object_id] : pending_payload_path_keys_)
    {
        pending_payload_path_key_order_.emplace(payload_path, payload_object_id);
    }
    pending_payload_path_key_order_valid_ = true;
    pending_payload_path_order_build_count_.fetch_add(1, std::memory_order_relaxed);
}

void MetadataStore::ClearPendingPayloadObjectSummary()
{
    pending_payload_object_ids_.clear();
    pending_payload_object_order_.clear();
    pending_payload_object_order_index_.clear();
    pending_payload_object_bytes_by_id_.clear();
    pending_payload_total_bytes_ = 0;
}

void MetadataStore::RefreshPendingPayloadSummaryForObject(std::uint64_t object_id)
{
    const auto inode_it = working_inodes_.find(object_id);
    if (inode_it == working_inodes_.end() ||
        inode_it->second.is_directory ||
        inode_it->second.data_physical_address == 0 ||
        inode_it->second.logical_size == 0)
    {
        RemovePendingPayloadSummaryForObject(object_id);
        return;
    }

    const auto bytes = inode_it->second.logical_size;
    if (auto bytes_it = pending_payload_object_bytes_by_id_.find(object_id);
        bytes_it != pending_payload_object_bytes_by_id_.end())
    {
        if (bytes_it->second == bytes)
        {
            TrackPendingPayloadSummaryObject(object_id);
            return;
        }

        pending_payload_total_bytes_ -= bytes_it->second;
        bytes_it->second = bytes;
    }
    else
    {
        pending_payload_object_bytes_by_id_[object_id] = bytes;
    }

    TrackPendingPayloadSummaryObject(object_id);
    pending_payload_total_bytes_ += bytes;
}

void MetadataStore::RemovePendingPayloadSummaryForObject(std::uint64_t object_id)
{
    pending_payload_object_ids_.erase(object_id);
    if (auto bytes_it = pending_payload_object_bytes_by_id_.find(object_id);
        bytes_it != pending_payload_object_bytes_by_id_.end())
    {
        pending_payload_total_bytes_ -= bytes_it->second;
        pending_payload_object_bytes_by_id_.erase(bytes_it);
    }
}

void MetadataStore::TrackPendingPayloadSummaryObject(std::uint64_t object_id)
{
    if (object_id == 0)
    {
        return;
    }

    pending_payload_object_ids_.insert(object_id);
    if (pending_payload_object_order_index_.contains(object_id))
    {
        return;
    }

    pending_payload_object_order_index_[object_id] = pending_payload_object_order_.size();
    pending_payload_object_order_.push_back(object_id);
}

void MetadataStore::CompactPendingPayloadSummaryObjectOrder()
{
    if (pending_payload_object_order_.size() == pending_payload_object_ids_.size() &&
        pending_payload_object_order_index_.size() == pending_payload_object_ids_.size())
    {
        return;
    }

    pending_payload_object_order_index_.clear();
    std::size_t compacted_size = 0;
    for (std::size_t read_index = 0;
         read_index < pending_payload_object_order_.size();
         ++read_index)
    {
        const auto object_id = pending_payload_object_order_[read_index];
        if (!pending_payload_object_ids_.contains(object_id) ||
            pending_payload_object_order_index_.contains(object_id))
        {
            continue;
        }

        pending_payload_object_order_index_[object_id] = compacted_size;
        pending_payload_object_order_[compacted_size++] = object_id;
    }

    for (const auto object_id : pending_payload_object_ids_)
    {
        if (pending_payload_object_order_index_.contains(object_id))
        {
            continue;
        }

        pending_payload_object_order_index_[object_id] = compacted_size;
        if (compacted_size == pending_payload_object_order_.size())
        {
            pending_payload_object_order_.push_back(object_id);
        }
        else
        {
            pending_payload_object_order_[compacted_size] = object_id;
        }
        ++compacted_size;
    }

    pending_payload_object_order_.resize(compacted_size);
    pending_payload_object_order_compaction_count_.fetch_add(1, std::memory_order_relaxed);
}

void MetadataStore::RebuildPendingPayloadSummary()
{
    ClearPendingPayloadSummary();
    // A retained mutation's old pathname may now belong to another inode.
    // Rollback already restored these inode-keyed ranges; rebuild from them.
    const auto track_owner = [&](std::uint64_t object_id) {
        const auto inode = working_inodes_.find(object_id);
        if (inode == working_inodes_.end() || inode->second.node_type != NodeType::RegularFile ||
            inode->second.logical_size == 0 || inode->second.data_physical_address == 0) return;
        InsertPendingPayloadPathKey(CanonicalPathKeyFromNormalizedPath(inode->second.full_path), object_id);
        RefreshPendingPayloadSummaryForObject(object_id);
    };
    for (const auto& [object_id, ranges] : pending_written_ranges_)
        if (!ranges.empty()) track_owner(object_id);
    for (const auto& [object_id, extents] : pending_read_extent_updates_)
        if (!extents.empty()) track_owner(object_id);
    for (const auto& [object_id, ranges] : prepared_payload_ranges_)
        if (!ranges.empty()) track_owner(object_id);
    CompactPendingPayloadSummaryObjectOrder();
}

void MetadataStore::TrackPendingPayloadSummaryMutation(
    const MutationRequest& request,
    const std::wstring& normalized_path,
    const std::wstring& normalized_secondary_path,
    std::optional<std::uint64_t> known_object_id,
    const std::wstring* canonical_path_key,
    const std::wstring* canonical_secondary_path_key)
{
    const auto path_key = canonical_path_key != nullptr
        ? *canonical_path_key
        : CanonicalPathKeyFromNormalizedPath(normalized_path);
    const auto resolve_working_object_id = [&]() -> std::optional<std::uint64_t>
    {
        if (known_object_id.has_value() && *known_object_id != 0)
        {
            return known_object_id;
        }

        const auto inode = LookupWorkingInodeByCanonicalPathKey(path_key);
        if (inode.has_value() && !inode->is_directory)
        {
            return inode->object_id;
        }

        return std::nullopt;
    };
    const auto retain_dirty_survivor = [&](std::uint64_t object_id) {
        if (!pending_payload_object_ids_.contains(object_id)) return false;
        const auto survivor = working_inodes_.find(object_id);
        if (survivor == working_inodes_.end() || survivor->second.node_type != NodeType::RegularFile ||
            survivor->second.logical_size == 0) return false;
        InsertPendingPayloadPathKey(CanonicalPathKeyFromNormalizedPath(survivor->second.full_path), object_id);
        RefreshPendingPayloadSummaryForObject(object_id);
        return true;
    };
    const auto sync_payload_object_ids = [&]()
    {
        ClearPendingPayloadObjectSummary();
        for (const auto& [payload_path, payload_object_id] : pending_payload_path_keys_)
        {
            pending_payload_summary_path_scan_count_.fetch_add(1, std::memory_order_relaxed);
            if (payload_object_id != 0)
            {
                RefreshPendingPayloadSummaryForObject(payload_object_id);
                continue;
            }

            auto inode = LookupWorkingInodeByCanonicalPathKey(payload_path);
            if (inode.has_value() && !inode->is_directory)
            {
                RefreshPendingPayloadSummaryForObject(inode->object_id);
            }
        }
    };
    const auto descendant_prefix_for_path_key = [](const std::wstring& parent_key) -> std::wstring
    {
        auto prefix = parent_key;
        if (!prefix.empty() && prefix.back() != L'\\')
        {
            prefix.push_back(L'\\');
        }
        return prefix;
    };
    const auto for_each_pending_payload_subtree_entry =
        [&](const std::wstring& subtree_key,
            std::atomic<std::uint64_t>& scan_counter,
            auto&& visitor)
    {
        if (subtree_key.empty())
        {
            return;
        }

        EnsurePendingPayloadPathKeyOrder();

        if (const auto exact = pending_payload_path_key_order_.find(subtree_key);
            exact != pending_payload_path_key_order_.end())
        {
            scan_counter.fetch_add(1, std::memory_order_relaxed);
            visitor(exact->first, exact->second);
        }

        const auto prefix = descendant_prefix_for_path_key(subtree_key);
        for (auto it = pending_payload_path_key_order_.lower_bound(prefix);
             it != pending_payload_path_key_order_.end() && it->first.rfind(prefix, 0) == 0;
             ++it)
        {
            if (it->first == subtree_key)
            {
                continue;
            }
            scan_counter.fetch_add(1, std::memory_order_relaxed);
            visitor(it->first, it->second);
        }
    };

    switch (request.operation)
    {
    case MutationOperation::CreateFile:
    case MutationOperation::CreateDirectory:
        if (request.replace_if_exists && !path_key.empty())
        {
            std::optional<std::uint64_t> replaced_object_id = known_object_id;
            if (!replaced_object_id.has_value() || *replaced_object_id == 0)
            {
                if (auto tracked_object_id = LookupPendingPayloadPathObjectId(path_key);
                    tracked_object_id.has_value())
                {
                    replaced_object_id = *tracked_object_id;
                }
            }
            ErasePendingPayloadPathKey(path_key);
            if (replaced_object_id.has_value() && *replaced_object_id != 0)
            {
                RemovePendingPayloadSummaryForObject(*replaced_object_id);
            }
            else
            {
                sync_payload_object_ids();
            }
        }
        break;
    case MutationOperation::Write:
    case MutationOperation::RewriteCompressedContent:
        if (request.length > 0)
        {
            const auto object_id = resolve_working_object_id();
            InsertPendingPayloadPathKey(path_key, object_id.value_or(0));
            if (object_id.has_value() && *object_id != 0)
            {
                RefreshPendingPayloadSummaryForObject(*object_id);
            }
        }
        break;
    case MutationOperation::SetAllocationSize:
    case MutationOperation::SetFileSize:
        if (request.length > 0)
        {
            const auto object_id = resolve_working_object_id();
            const bool has_pending_payload_state =
                object_id.has_value() &&
                *object_id != 0 &&
                (pending_read_extent_updates_.contains(*object_id) ||
                 pending_written_ranges_.contains(*object_id) ||
                 prepared_payload_ranges_.contains(*object_id));
            if (has_pending_payload_state)
            {
                InsertPendingPayloadPathKey(path_key, *object_id);
                RefreshPendingPayloadSummaryForObject(*object_id);
            }
        }
        else
        {
            std::optional<std::uint64_t> object_id = known_object_id;
            if (!object_id.has_value() || *object_id == 0)
            {
                if (auto tracked_object_id = LookupPendingPayloadPathObjectId(path_key);
                    tracked_object_id.has_value())
                {
                    object_id = *tracked_object_id;
                }
            }
            ErasePendingPayloadPathKey(path_key);
            if (object_id.has_value() && *object_id != 0)
            {
                RemovePendingPayloadSummaryForObject(*object_id);
            }
            else if (auto inode = LookupWorkingInodeByCanonicalPathKey(path_key); inode.has_value())
            {
                RemovePendingPayloadSummaryForObject(inode->object_id);
            }
            else
            {
                sync_payload_object_ids();
            }
        }
        break;
    case MutationOperation::Rename:
    {
        const auto destination_key = canonical_secondary_path_key != nullptr
            ? *canonical_secondary_path_key
            : CanonicalPathKeyFromNormalizedPath(normalized_secondary_path);
        if (path_key.empty() || destination_key.empty())
        {
            break;
        }

        if (request.replace_if_exists &&
            known_object_id.has_value() &&
            *known_object_id != 0)
        {
            const auto source_inode_it = working_inodes_.find(*known_object_id);
            if (source_inode_it != working_inodes_.end() && !source_inode_it->second.is_directory)
            {
                auto source_payload_object_id = LookupPendingPayloadPathObjectId(path_key);
                if (path_key == destination_key)
                {
                    if (source_payload_object_id.has_value())
                    {
                        const auto resolved_source_payload_object_id =
                            *source_payload_object_id == 0 ? *known_object_id : *source_payload_object_id;
                        InsertPendingPayloadPathKey(path_key, resolved_source_payload_object_id);
                        RefreshPendingPayloadSummaryForObject(resolved_source_payload_object_id);
                    }
                    break;
                }

                auto destination_payload_object_id = LookupPendingPayloadPathObjectId(destination_key);
                if (!destination_payload_object_id.has_value() || *destination_payload_object_id != 0)
                {
                    std::optional<std::uint64_t> replaced_payload_object_id;
                    if (destination_payload_object_id.has_value())
                    {
                        replaced_payload_object_id = *destination_payload_object_id;
                        ErasePendingPayloadPathKey(destination_key);
                    }

                    source_payload_object_id = LookupPendingPayloadPathObjectId(path_key);
                    if (source_payload_object_id.has_value())
                    {
                        const auto resolved_source_payload_object_id =
                            *source_payload_object_id == 0 ? *known_object_id : *source_payload_object_id;
                        ErasePendingPayloadPathKey(path_key);
                        InsertPendingPayloadPathKey(destination_key, resolved_source_payload_object_id);
                        source_payload_object_id = resolved_source_payload_object_id;
                        RefreshPendingPayloadSummaryForObject(resolved_source_payload_object_id);
                    }

                    if (replaced_payload_object_id.has_value() &&
                        (!source_payload_object_id.has_value() ||
                         *replaced_payload_object_id != *source_payload_object_id) &&
                        !retain_dirty_survivor(*replaced_payload_object_id))
                    {
                        RemovePendingPayloadSummaryForObject(*replaced_payload_object_id);
                    }
                    break;
                }
            }
        }

        if (!request.replace_if_exists &&
            known_object_id.has_value() &&
            *known_object_id != 0)
        {
            const auto source_inode_it = working_inodes_.find(*known_object_id);
            if (source_inode_it != working_inodes_.end() && !source_inode_it->second.is_directory)
            {
                std::uint64_t payload_object_id = *known_object_id;
                if (auto tracked_object_id = LookupPendingPayloadPathObjectId(path_key);
                    tracked_object_id.has_value())
                {
                    if (*tracked_object_id != 0)
                    {
                        payload_object_id = *tracked_object_id;
                    }
                    ErasePendingPayloadPathKey(path_key);
                    InsertPendingPayloadPathKey(destination_key, payload_object_id);
                }
                break;
            }
        }

        std::vector<std::wstring> pending_removals;
        std::vector<std::pair<std::wstring, std::uint64_t>> pending_additions;
        bool needs_summary_resync = false;
        if (request.replace_if_exists && destination_key != path_key)
        {
            for_each_pending_payload_subtree_entry(
                destination_key,
                pending_payload_rename_path_scan_count_,
                [&](const std::wstring& payload_path, std::uint64_t payload_object_id)
            {
                pending_removals.push_back(payload_path);
                if (payload_object_id != 0)
                {
                    RemovePendingPayloadSummaryForObject(payload_object_id);
                }
                else
                {
                    needs_summary_resync = true;
                }
            });
        }

        for_each_pending_payload_subtree_entry(
            path_key,
            pending_payload_rename_path_scan_count_,
            [&](const std::wstring& payload_path, std::uint64_t payload_object_id)
        {
            if (payload_path == path_key)
            {
                pending_removals.push_back(payload_path);
                pending_additions.emplace_back(destination_key, payload_object_id);
                if (payload_object_id == 0)
                {
                    needs_summary_resync = true;
                }
                return;
            }
            auto remapped_path = destination_key;
            remapped_path.append(payload_path.substr(path_key.size()));
            pending_removals.push_back(payload_path);
            pending_additions.emplace_back(std::move(remapped_path), payload_object_id);
            if (payload_object_id == 0)
            {
                needs_summary_resync = true;
            }
        });

        for (const auto& payload_path : pending_removals)
        {
            ErasePendingPayloadPathKey(payload_path);
        }
        for (auto& [payload_path, payload_object_id] : pending_additions)
        {
            if (!payload_path.empty())
            {
                InsertPendingPayloadPathKey(std::move(payload_path), payload_object_id);
                if (payload_object_id != 0)
                {
                    RefreshPendingPayloadSummaryForObject(payload_object_id);
                }
            }
        }
        if (needs_summary_resync)
        {
            sync_payload_object_ids();
        }
        break;
    }
    case MutationOperation::Delete:
    {
        if (path_key.empty())
        {
            break;
        }

        if (known_object_id.has_value() && *known_object_id != 0)
        {
            ErasePendingPayloadPathKey(path_key);
            if (!retain_dirty_survivor(*known_object_id))
                RemovePendingPayloadSummaryForObject(*known_object_id);
            break;
        }

        std::vector<std::wstring> pending_removals;
        bool needs_summary_resync = false;
        for_each_pending_payload_subtree_entry(
            path_key,
            pending_payload_delete_path_scan_count_,
            [&](const std::wstring& payload_path, std::uint64_t payload_object_id)
        {
            pending_removals.push_back(payload_path);
            if (payload_object_id != 0)
            {
                RemovePendingPayloadSummaryForObject(payload_object_id);
            }
            else
            {
                needs_summary_resync = true;
            }
        });

        for (const auto& payload_path : pending_removals)
        {
            ErasePendingPayloadPathKey(payload_path);
        }
        if (needs_summary_resync)
        {
            sync_payload_object_ids();
        }
        break;
    }
    case MutationOperation::SetBasicInfo:
    case MutationOperation::SetInodeMetadata:
        break;
    }
}

void MetadataStore::ClearPendingCloseDelaySummary()
{
    pending_close_delay_created_file_object_ids_.clear();
    pending_close_delay_write_count_ = 0;
    pending_close_delay_payload_write_count_ = 0;
    pending_close_delay_metadata_only_count_ = 0;
    pending_close_delay_mixed_valid_ = true;
    pending_close_delay_continue_valid_ = true;
}

void MetadataStore::UntrackPendingCloseDelaySummaryWriteMutation(const MutationRequest& request)
{
    if (request.operation != MutationOperation::Write)
    {
        return;
    }

    if (pending_close_delay_write_count_ > 0)
    {
        --pending_close_delay_write_count_;
    }
    if (request.length > 0 && pending_close_delay_payload_write_count_ > 0)
    {
        --pending_close_delay_payload_write_count_;
    }
}

void MetadataStore::TrackPendingCloseDelaySummaryMutation(const MutationRequest& request)
{
    const auto normalized_path = NormalizePath(request.path);
    TrackPendingCloseDelaySummaryMutation(request, normalized_path);
}

void MetadataStore::TrackPendingCloseDelaySummaryMutation(
    const MutationRequest& request,
    const std::wstring& normalized_path,
    std::optional<std::uint64_t> known_object_id,
    const std::wstring* canonical_path_key)
{
    // Both independent decisions must be settled before skipping later kinds.
    if (!pending_close_delay_mixed_valid_ && !pending_close_delay_continue_valid_)
    {
        if (request.operation == MutationOperation::Write)
        {
            ++pending_close_delay_write_count_;
            if (request.length > 0)
            {
                ++pending_close_delay_payload_write_count_;
            }
        }
        return;
    }

    const auto path_key = canonical_path_key != nullptr
        ? *canonical_path_key
        : CanonicalPathKeyFromNormalizedPath(normalized_path);
    const auto resolve_object_id = [&]() -> std::optional<std::uint64_t>
    {
        if (known_object_id.has_value())
        {
            return known_object_id;
        }

        const auto inode = LookupWorkingInodeByCanonicalPathKey(path_key);
        if (inode.has_value())
        {
            return inode->object_id;
        }

        return std::nullopt;
    };
    switch (request.operation)
    {
    case MutationOperation::CreateFile:
    {
        const auto object_id = resolve_object_id();
        if (!object_id.has_value())
        {
            pending_close_delay_mixed_valid_ = false;
            return;
        }
        pending_close_delay_created_file_object_ids_.insert(*object_id);
        break;
    }
    case MutationOperation::Write:
    {
        ++pending_close_delay_write_count_;
        const auto object_id = resolve_object_id();
        if (!object_id.has_value() ||
            !pending_close_delay_created_file_object_ids_.contains(*object_id))
        {
            pending_close_delay_mixed_valid_ = false;
            return;
        }
        if (request.length > 0)
        {
            ++pending_close_delay_payload_write_count_;
        }
        break;
    }
    case MutationOperation::SetBasicInfo:
    case MutationOperation::SetInodeMetadata:
    {
        ++pending_close_delay_metadata_only_count_;
        const auto object_id = resolve_object_id();
        if (!object_id.has_value() ||
            !pending_close_delay_created_file_object_ids_.contains(*object_id))
        {
            break;
        }
        break;
    }
    case MutationOperation::SetFileSize:
    case MutationOperation::SetAllocationSize:
    case MutationOperation::SetExtendedAttribute:
    {
        const auto object_id = resolve_object_id();
        if (!object_id.has_value() ||
            !pending_close_delay_created_file_object_ids_.contains(*object_id))
        {
            pending_close_delay_mixed_valid_ = false;
            pending_close_delay_continue_valid_ = false;
        }
        break;
    }
    case MutationOperation::CreateDirectory:
        if (path_key.empty())
        {
            pending_close_delay_mixed_valid_ = false;
            return;
        }
        ++pending_close_delay_metadata_only_count_;
        break;
    case MutationOperation::Rename:
    case MutationOperation::Delete:
    case MutationOperation::SetSymbolicLinkTarget:
    case MutationOperation::RemoveSymbolicLinkTarget:
        pending_close_delay_mixed_valid_ = false;
        break;
    case MutationOperation::RemoveExtendedAttribute:
    case MutationOperation::RestoreDirectoryFromSymbolicLink:
    case MutationOperation::RewriteCompressedContent:
        pending_close_delay_mixed_valid_ = false;
        pending_close_delay_continue_valid_ = false;
        break;
    }
}

void MetadataStore::RebuildPendingCloseDelaySummary()
{
    pending_close_delay_summary_rebuild_count_.fetch_add(1, std::memory_order_relaxed);
    ClearPendingCloseDelaySummary();
    pending_close_delay_created_file_object_ids_.reserve(pending_mutations_.size());
    for (const auto& mutation : pending_mutations_)
    {
        TrackPendingCloseDelaySummaryMutation(mutation);
    }
}

std::uint64_t MetadataStore::AlignExtentBytes(std::uint64_t bytes) const noexcept
{
    if (bytes == 0)
    {
        return 0;
    }

    const auto block = static_cast<std::uint64_t>(std::max<std::uint32_t>(1u, block_size_));
    auto aligned_bytes = std::max<std::uint64_t>(bytes, block);
    const auto remainder = aligned_bytes % block;
    if (remainder != 0)
    {
        if (aligned_bytes > (std::numeric_limits<std::uint64_t>::max() - (block - remainder)))
        {
            return 0;
        }
        aligned_bytes += block - remainder;
    }
    return aligned_bytes;
}

bool MetadataStore::ExtentOverlapsReservedMetadata(
    std::uint64_t physical_address,
    std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0)
    {
        return true;
    }

    const auto block_bytes = static_cast<std::uint64_t>(std::max<std::uint32_t>(1u, block_size_));
    if ((physical_address % block_bytes) != 0 || (bytes % block_bytes) != 0)
    {
        return true;
    }
    if (physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes))
    {
        return true;
    }

    const auto first_block = physical_address / block_bytes;
    const auto block_count = bytes / block_bytes;
    if (block_count == 0)
    {
        return true;
    }
    if (first_block > (std::numeric_limits<std::uint64_t>::max() - (block_count - 1)))
    {
        return true;
    }

    return RunTouchesReservedMetadata(first_block, block_count);
}

bool MetadataStore::ExtentOverlapsLiveAllocation(
    std::uint64_t physical_address,
    std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0 ||
        physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes))
    {
        return true;
    }

    const auto range_end = physical_address + bytes;
    const auto overlaps_allocation = [&](const SpacemanAllocation& allocation)
    {
        if (allocation.physical_address == 0 || allocation.bytes == 0 ||
            allocation.physical_address > (std::numeric_limits<std::uint64_t>::max() - allocation.bytes))
        {
            return false;
        }

        const auto allocation_end = allocation.physical_address + allocation.bytes;
        return physical_address < allocation_end && allocation.physical_address < range_end;
    };

    return std::any_of(
               committed_spaceman_allocations_.begin(),
               committed_spaceman_allocations_.end(),
               overlaps_allocation) ||
           PendingSpacemanAllocationsOverlap(physical_address, bytes);
}

bool MetadataStore::ExtentOverlapsEffectiveLiveAllocation(
    std::uint64_t physical_address,
    std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0 ||
        physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes))
    {
        return true;
    }

    const auto range_end = physical_address + bytes;
    const auto overlaps_range = [&](const SpacemanAllocation& allocation)
    {
        if (allocation.physical_address == 0 || allocation.bytes == 0 ||
            allocation.physical_address > (std::numeric_limits<std::uint64_t>::max() - allocation.bytes))
        {
            return false;
        }

        const auto allocation_end = allocation.physical_address + allocation.bytes;
        return physical_address < allocation_end && allocation.physical_address < range_end;
    };
    const auto removed_by_pending_deallocation = [&](const SpacemanAllocation& allocation)
    {
        return std::any_of(
            pending_spaceman_deallocations_.begin(),
            pending_spaceman_deallocations_.end(),
            [&](const SpacemanAllocation& deallocation)
            {
                return PhysicalRangeContains(
                    deallocation.physical_address,
                    deallocation.bytes,
                    allocation.physical_address,
                    allocation.bytes);
            });
    };

    const auto overlaps_effective_allocation = [&](const SpacemanAllocation& allocation)
    {
        return overlaps_range(allocation) && !removed_by_pending_deallocation(allocation);
    };

    return std::any_of(
               committed_spaceman_allocations_.begin(),
               committed_spaceman_allocations_.end(),
               overlaps_effective_allocation) ||
           std::any_of(
               pending_spaceman_allocations_.begin(),
               pending_spaceman_allocations_.end(),
               overlaps_effective_allocation);
}

std::optional<std::uint64_t> MetadataStore::AdvancePastReservedMetadata(
    std::uint64_t physical_address,
    std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0 || block_size_ == 0)
    {
        return std::nullopt;
    }

    const auto block_bytes = static_cast<std::uint64_t>(block_size_);
    if ((physical_address % block_bytes) != 0 || (bytes % block_bytes) != 0)
    {
        return std::nullopt;
    }
    if (physical_address > (std::numeric_limits<std::uint64_t>::max() - bytes))
    {
        return std::nullopt;
    }

    const auto required_blocks = bytes / block_bytes;
    if (required_blocks == 0)
    {
        return std::nullopt;
    }

    auto candidate_block = physical_address / block_bytes;
    while (true)
    {
        if (candidate_block > (std::numeric_limits<std::uint64_t>::max() - (required_blocks - 1)))
        {
            return std::nullopt;
        }
        if (total_blocks_ != 0 &&
            (required_blocks > total_blocks_ || candidate_block > (total_blocks_ - required_blocks)))
        {
            return std::nullopt;
        }
        if (candidate_block > (std::numeric_limits<std::uint64_t>::max() / block_bytes))
        {
            return std::nullopt;
        }

        const auto candidate_address = candidate_block * block_bytes;
        if (!ExtentOverlapsReservedMetadata(candidate_address, bytes))
        {
            return candidate_address;
        }

        std::optional<std::uint64_t> next_candidate_block;
        for (std::uint64_t index = 0; index < required_blocks; ++index)
        {
            const auto block = candidate_block + index;
            if (IsReservedMetadataBlock(block))
            {
                if (block == std::numeric_limits<std::uint64_t>::max())
                {
                    return std::nullopt;
                }
                next_candidate_block = block + 1;
                break;
            }
        }

        if (!next_candidate_block.has_value() || next_candidate_block.value() <= candidate_block)
        {
            return std::nullopt;
        }
        candidate_block = next_candidate_block.value();
    }
}

std::optional<std::uint64_t> MetadataStore::AdvancePastUnavailableExtent(
    std::uint64_t physical_address,
    std::uint64_t bytes) const
{
    if (physical_address == 0 || bytes == 0 || block_size_ == 0)
    {
        return std::nullopt;
    }

    const auto block_bytes = static_cast<std::uint64_t>(block_size_);
    if ((physical_address % block_bytes) != 0 || (bytes % block_bytes) != 0)
    {
        return std::nullopt;
    }

    auto candidate = physical_address;
    while (true)
    {
        if (candidate > (std::numeric_limits<std::uint64_t>::max() - bytes))
        {
            return std::nullopt;
        }
        if (total_blocks_ != 0)
        {
            if (total_blocks_ > (std::numeric_limits<std::uint64_t>::max() / block_bytes))
            {
                return std::nullopt;
            }
            const auto container_bytes = total_blocks_ * block_bytes;
            if ((candidate + bytes) > container_bytes)
            {
                return std::nullopt;
            }
        }

        if (ExtentOverlapsReservedMetadata(candidate, bytes))
        {
            const auto advanced = AdvancePastReservedMetadata(candidate, bytes);
            if (!advanced.has_value() || advanced.value() <= candidate)
            {
                return std::nullopt;
            }
            candidate = advanced.value();
            continue;
        }

        std::optional<std::uint64_t> next_candidate;
        const auto range_end = candidate + bytes;
        const auto consider_allocation = [&](const SpacemanAllocation& allocation)
        {
            if (allocation.physical_address == 0 || allocation.bytes == 0 ||
                allocation.physical_address > (std::numeric_limits<std::uint64_t>::max() - allocation.bytes))
            {
                return;
            }

            const auto allocation_end = allocation.physical_address + allocation.bytes;
            if (candidate < allocation_end && allocation.physical_address < range_end)
            {
                if (!next_candidate.has_value() || allocation_end < next_candidate.value())
                {
                    next_candidate = allocation_end;
                }
            }
        };

        for (const auto& allocation : committed_spaceman_allocations_)
        {
            consider_allocation(allocation);
        }
        for (const auto& allocation : pending_spaceman_allocations_)
        {
            consider_allocation(allocation);
        }

        if (!next_candidate.has_value())
        {
            return candidate;
        }
        if (next_candidate.value() <= candidate)
        {
            return std::nullopt;
        }
        candidate = next_candidate.value();
    }
}

bool MetadataStore::SanitizeWorkingFreeExtents()
{
    if (IsWorkingFreeExtentSanitizeCacheEnabled() && working_free_extents_sanitized_)
    {
        working_free_extent_sanitize_skip_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    working_free_extent_sanitize_count_.fetch_add(1, std::memory_order_relaxed);
    if (working_spaceman_free_extents_.empty())
    {
        working_free_extents_sanitized_ = true;
        return true;
    }

    std::vector<SpacemanAllocation> live_allocations;
    live_allocations.reserve(committed_spaceman_allocations_.size() + pending_spaceman_allocations_.size());
    live_allocations.insert(
        live_allocations.end(),
        committed_spaceman_allocations_.begin(),
        committed_spaceman_allocations_.end());
    live_allocations.insert(
        live_allocations.end(),
        pending_spaceman_allocations_.begin(),
        pending_spaceman_allocations_.end());

    if (!NormalizeSpacemanExtents(live_allocations))
    {
        return false;
    }
    if (!SubtractExtents(live_allocations, pending_spaceman_deallocations_))
    {
        return false;
    }

    if (!SubtractExtents(working_spaceman_free_extents_, live_allocations))
    {
        return false;
    }

    working_free_extents_sanitized_ = true;
    return true;
}

bool MetadataStore::CanUseAppleTransactionWriter(
    std::wstring* out_reason) const
{
    if (immutable_snapshot_view_)
    {
        if (out_reason) *out_reason = L"ImmutableSnapshotView";
        return false;
    }
    const auto fail = [&](std::wstring reason)
    {
        if (out_reason != nullptr)
        {
            *out_reason = std::move(reason);
        }
        return false;
    };
    if (out_reason != nullptr)
    {
        out_reason->clear();
    }
    if (!authoritative_apple_checkpoint_view_.has_value() ||
        context_.volume_object_id == 0)
    {
        return fail(L"NativeAppleTransactionWriterUnavailable");
    }
    if (!device_->IsRegularFile() && !device_->IsRawWriterAccepted())
    {
        // Raw-device admission follows only after the image and crash gates.
        return fail(L"NativeAppleTransactionSourceNotRegularFile");
    }

    const auto& checkpoint = authoritative_apple_checkpoint_view_.value();
    const auto volume = std::find_if(
        checkpoint.volumes.begin(), checkpoint.volumes.end(),
        [this](const auto& candidate)
        {
            return candidate.superblock.object_id == context_.volume_object_id;
        });
    if (volume == checkpoint.volumes.end())
    {
        return fail(L"NativeAppleTransactionVolumeMissing");
    }
    std::string feature_error;
    if (!CheckAppleVolumeWriteFeatures(checkpoint.container.superblock,
            volume->superblock, feature_error))
    {
        return fail(std::wstring(feature_error.begin(), feature_error.end()));
    }
    return true;
}

bool MetadataStore::AllowCommitStage(std::string_view stage)
{
    if (stage.rfind("before-recovery-", 0) == 0 || stage.rfind("replay-", 0) == 0)
    {
        last_replay_stage_ = std::string(stage);
    }
    else
    {
        last_commit_stage_ = std::string(stage);
    }

    if (!commit_stage_hook_)
    {
        return true;
    }

    return commit_stage_hook_(stage);
}

void MetadataStore::AppendLe32(std::vector<std::byte>& blob, std::uint32_t value)
{
    blob.push_back(static_cast<std::byte>(value & 0xffu));
    blob.push_back(static_cast<std::byte>((value >> 8) & 0xffu));
    blob.push_back(static_cast<std::byte>((value >> 16) & 0xffu));
    blob.push_back(static_cast<std::byte>((value >> 24) & 0xffu));
}

void MetadataStore::AppendLe64(std::vector<std::byte>& blob, std::uint64_t value)
{
    for (int i = 0; i < 8; ++i)
    {
        blob.push_back(static_cast<std::byte>((value >> (8 * i)) & 0xffu));
    }
}

void MetadataStore::WriteLe32(std::vector<std::byte>& buffer, std::size_t offset, std::uint32_t value)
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

void MetadataStore::WriteLe64(std::vector<std::byte>& buffer, std::size_t offset, std::uint64_t value)
{
    if (offset + sizeof(std::uint64_t) > buffer.size())
    {
        return;
    }

    for (int i = 0; i < 8; ++i)
    {
        buffer[offset + static_cast<std::size_t>(i)] = static_cast<std::byte>((value >> (8 * i)) & 0xffu);
    }
}

std::uint32_t MetadataStore::ReadLe32(const std::vector<std::byte>& buffer, std::size_t offset)
{
    if (offset + sizeof(std::uint32_t) > buffer.size())
    {
        return 0;
    }

    const auto* p = reinterpret_cast<const unsigned char*>(buffer.data() + offset);
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint64_t MetadataStore::ReadLe64(const std::vector<std::byte>& buffer, std::size_t offset)
{
    if (offset + sizeof(std::uint64_t) > buffer.size())
    {
        return 0;
    }

    const auto* p = reinterpret_cast<const unsigned char*>(buffer.data() + offset);
    return static_cast<std::uint64_t>(p[0]) |
           (static_cast<std::uint64_t>(p[1]) << 8) |
           (static_cast<std::uint64_t>(p[2]) << 16) |
           (static_cast<std::uint64_t>(p[3]) << 24) |
           (static_cast<std::uint64_t>(p[4]) << 32) |
           (static_cast<std::uint64_t>(p[5]) << 40) |
           (static_cast<std::uint64_t>(p[6]) << 48) |
           (static_cast<std::uint64_t>(p[7]) << 56);
}
} // namespace apfsaccess::rw

namespace apfsaccess::rw
{
bool MetadataStore::IsOrdinaryCapacityOperation(MutationOperation operation) noexcept
{
    switch (operation)
    {
    case MutationOperation::CreateFile:
    // A new empty directory: one inode, one entry and its parent's stats.
    case MutationOperation::CreateDirectory:
    case MutationOperation::Write:
    case MutationOperation::SetFileSize:
    case MutationOperation::SetAllocationSize:
    case MutationOperation::SetInodeMetadata:
    case MutationOperation::SetExtendedAttribute:
    case MutationOperation::SetBasicInfo:
    case MutationOperation::Delete:
    // No content; one directory-entry move plus an inode update, within
    // the same per-mutation worst case (a replaced target is a Delete).
    case MutationOperation::Rename:
        return true;
    default:
        return false;
    }
}

bool MetadataStore::PendingMutationsAreOrdinarySince(std::size_t first) const noexcept
{
    if (first > pending_mutations_.size()) return false;
    if (pending_mutations_.AllOrdinary()) return true;
    return std::all_of(pending_mutations_.begin() + static_cast<std::ptrdiff_t>(first), pending_mutations_.end(),
        [](const auto& mutation) { return IsOrdinaryCapacityOperation(mutation.operation); });
}

std::uint64_t MetadataStore::PendingContentBytesUpperBound() const
{
    const auto content = pending_mutations_.ContentBytes();
    return pending_payload_total_bytes_ > UINT64_MAX - content ? UINT64_MAX : content + pending_payload_total_bytes_;
}
}

namespace apfsaccess::rw
{
bool MetadataStore::PendingMutationsTouchContent(const std::wstring& path, std::uint64_t object_id) const
{
    if (object_id != 0 && pending_payload_object_ids_.contains(object_id)) return true;
    // Case-insensitive on purpose: a case-variant spelling may only over-refuse.
    const auto same = [&](const std::wstring& candidate)
    {
        return !candidate.empty() && candidate.size() == path.size() &&
            std::equal(candidate.begin(), candidate.end(), path.begin(),
                [](wchar_t a, wchar_t b) { return std::towlower(a) == std::towlower(b); });
    };
    for (const auto& mutation : pending_mutations_)
    {
        // Timestamps never change what a committed read of the bytes returns.
        if (mutation.operation == MutationOperation::SetInodeMetadata ||
            mutation.operation == MutationOperation::SetBasicInfo) continue;
        if (same(mutation.path) || same(mutation.secondary_path)) return true;
    }
    return false;
}
} // namespace apfsaccess::rw
