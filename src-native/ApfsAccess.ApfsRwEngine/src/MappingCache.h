#pragma once
#include "ApfsFormat.h"
#include <map>

namespace apfsaccess::catalog
{
// Where the blocks of a volume's tree are. The object map is checked and read once, instead of
// once for every node of the tree.
class MappingCache
{
public:
    std::optional<OmapValue> Find(const RandomAccessSource& source, std::uint32_t block_size,
        std::uint64_t map, std::uint64_t oid, std::uint64_t xid, std::string& error)
    {
        if (map_ == map && xid_ == xid) {
            const auto known = newest_.find(oid);
            if (known != newest_.end() && known->second.physical_block && !(known->second.flags & 1)) return known->second;
        }
        auto value = ResolveOmapValue(source, block_size, map, oid, xid, error, true);
        if (!value || (map_ == map && xid_ == xid)) return value;
        std::vector<std::byte> object;
        std::vector<BtreeRecord> rows;
        std::string detail;
        if (!source.Read(map * block_size, block_size, object) ||
            !ReadBtreeLeafRecords(source, block_size, ReadU64LE(object, 0x30).value_or(0), true, 0, xid, rows, detail)) return value;
        newest_.clear();
        for (const auto& row : rows) {
            const auto found = ReadU64LE(row.key, 0).value_or(0), at = ReadU64LE(row.key, 8).value_or(0);
            auto& newest = newest_[found];
            if (at <= xid && at >= newest.xid)
                newest = {ReadU32LE(row.value, 0).value_or(1), ReadU32LE(row.value, 4).value_or(0), ReadU64LE(row.value, 8).value_or(0), at};
        }
        map_ = map; xid_ = xid;
        return value;
    }
private:
    std::uint64_t map_ = 0, xid_ = 0;
    std::map<std::uint64_t, OmapValue> newest_;
};
}
