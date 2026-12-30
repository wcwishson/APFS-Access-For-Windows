#include "ApfsSpacemanStore.h"

#include <algorithm>
#include <array>
#include <limits>
#include <optional>

namespace apfsaccess::rw
{
bool ApfsSpacemanStore::ValidateState(
    const std::vector<ApfsExtent>& allocations,
    const std::vector<ApfsExtent>& free_extents) const
{
    const auto build_normalized = [](const std::vector<ApfsExtent>& source, std::vector<ApfsExtent>& normalized) -> bool
    {
        normalized = source;
        std::sort(
            normalized.begin(),
            normalized.end(),
            [](const ApfsExtent& lhs, const ApfsExtent& rhs)
            {
                if (lhs.physical_address == rhs.physical_address)
                {
                    return lhs.bytes < rhs.bytes;
                }
                return lhs.physical_address < rhs.physical_address;
            });

        std::optional<std::uint64_t> previous_end;
        for (const auto& extent : normalized)
        {
            if (extent.physical_address == 0 || extent.bytes == 0)
            {
                return false;
            }
            if (extent.physical_address > (std::numeric_limits<std::uint64_t>::max() - extent.bytes))
            {
                return false;
            }

            const auto extent_end = extent.physical_address + extent.bytes;
            if (previous_end.has_value() && extent.physical_address < previous_end.value())
            {
                return false;
            }
            previous_end = extent_end;
        }

        return true;
    };

    std::vector<ApfsExtent> normalized_allocations;
    std::vector<ApfsExtent> normalized_free_extents;
    if (!build_normalized(allocations, normalized_allocations) ||
        !build_normalized(free_extents, normalized_free_extents))
    {
        return false;
    }

    std::size_t allocation_index = 0;
    std::size_t free_index = 0;
    while (allocation_index < normalized_allocations.size() &&
           free_index < normalized_free_extents.size())
    {
        const auto& allocation = normalized_allocations[allocation_index];
        const auto& free_extent = normalized_free_extents[free_index];
        const auto allocation_end = allocation.physical_address + allocation.bytes;
        const auto free_end = free_extent.physical_address + free_extent.bytes;

        if (allocation_end <= free_extent.physical_address)
        {
            ++allocation_index;
            continue;
        }
        if (free_end <= allocation.physical_address)
        {
            ++free_index;
            continue;
        }

        if (allocation.physical_address < free_end &&
            free_extent.physical_address < allocation_end)
        {
            return false;
        }
    }

    return true;
}
} // namespace apfsaccess::rw
