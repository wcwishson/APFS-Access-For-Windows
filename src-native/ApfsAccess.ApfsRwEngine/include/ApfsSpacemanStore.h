#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace apfsaccess::rw
{
struct ApfsExtent
{
    std::uint64_t physical_address = 0;
    std::uint64_t bytes = 0;
};

class ApfsSpacemanStore
{
public:

    [[nodiscard]] bool ValidateState(
        const std::vector<ApfsExtent>& allocations,
        const std::vector<ApfsExtent>& free_extents) const;
};
} // namespace apfsaccess::rw

