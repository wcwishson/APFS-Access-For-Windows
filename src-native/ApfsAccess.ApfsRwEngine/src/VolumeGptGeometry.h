#pragma once
#include "ApfsFormat.h"
#include <array>
#include <functional>
#include <optional>

namespace apfsaccess::rw::volume_geometry
{
using Bytes = std::vector<std::byte>;
struct Write
{
    std::uint64_t offset = 0;
    Bytes before, after;
};
std::uint32_t Crc32(std::span<const std::byte>);

// Gives one APFS partition another length. A stop while the two copies of the table are written
// leaves at least one of them whole; planning the same again finishes the work.
struct PartitionPlace
{
    std::uint32_t sector_bytes = 0;
    std::uint64_t start_bytes = 0;
    std::optional<std::array<std::byte, 16>> disk_guid, partition_guid; // Checked when given.
};
struct PartitionPlan
{
    std::uint64_t length_bytes = 0, most_bytes = 0; // Now, and at most (whole blocks).
    std::vector<Write> writes;
};
// Length 0: only look. The second copy goes to the end of the disk if the disk has become larger.
PartitionPlan PlanPartition(const catalog::RandomAccessSource& whole_disk, const PartitionPlace&, std::uint64_t length_bytes);
void PublishPartition(const PartitionPlan&, const std::function<bool(std::uint64_t, std::span<const std::byte>)>& write,
    const std::function<bool()>& flush, const catalog::RandomAccessSource& whole_disk);
}
