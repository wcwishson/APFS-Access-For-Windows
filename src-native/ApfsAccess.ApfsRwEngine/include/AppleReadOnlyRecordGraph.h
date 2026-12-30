#pragma once
#include "AppleVolumeTransaction.h"

namespace apfsaccess::rw {
[[nodiscard]] bool ValidateAppleReadOnlyPayloadExtentGraph(
    const std::vector<catalog::BtreeRecord>& fs, const std::vector<catalog::BtreeRecord>& refs,
    std::uint32_t block_size, std::uint64_t blocks,
    std::vector<ApplePhysicalExtentRecord>& out, std::string& error);
[[nodiscard]] bool ResolveAppleReadOnlySnapshotExtentLayer(
    const std::vector<ApplePhysicalExtentRecord>& prior, const std::vector<ApplePhysicalExtentRecord>& historical,
    const std::vector<catalog::BtreeRecord>& fs, const std::vector<catalog::BtreeRecord>& refs,
    std::uint32_t block_size, std::uint64_t blocks,
    std::vector<ApplePhysicalExtentRecord>& out, std::string& error);
}
