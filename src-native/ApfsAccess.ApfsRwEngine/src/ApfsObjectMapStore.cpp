#include "ApfsObjectMapStore.h"

#include <algorithm>
#include <array>
#include <limits>
#include <unordered_set>

namespace apfsaccess::rw
{
bool ApfsObjectMapStore::ValidateEntries(const std::vector<ApfsObjectMapEntry>& entries) const
{
    std::unordered_set<std::uint64_t> seen_ids;
    seen_ids.reserve(entries.size());
    std::unordered_set<std::uint64_t> seen_nonzero_physical_addresses;
    seen_nonzero_physical_addresses.reserve(entries.size());

    for (const auto& entry : entries)
    {
        if (entry.object_id == 0)
        {
            return false;
        }
        if (!seen_ids.insert(entry.object_id).second)
        {
            return false;
        }
        if ((entry.physical_address == 0) != (entry.logical_size == 0))
        {
            return false;
        }
        if (entry.physical_address != 0 &&
            !seen_nonzero_physical_addresses.insert(entry.physical_address).second)
        {
            return false;
        }
        if (entry.xid == 0)
        {
            return false;
        }
    }

    return true;
}
} // namespace apfsaccess::rw
