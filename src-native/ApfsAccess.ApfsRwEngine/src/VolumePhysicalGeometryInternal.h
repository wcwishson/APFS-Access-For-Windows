#pragma once
#include "VolumePhysicalGeometry.h"
#include <functional>
#include <mutex>

namespace apfsaccess::rw
{
struct VolumePhysicalGeometrySource::Impl
{
    RawSnapshotBinding original;
    std::wstring instance;
    mutable std::mutex gate;
    bool poisoned = false;
    std::function<bool()> current, flush, refresh;
    std::function<bool(std::uint64_t,std::size_t,std::vector<std::byte>&)> read;
    std::function<bool(std::uint64_t,std::span<const std::byte>)> write;
    bool Current() { if(poisoned)return false;if(current())return true;poisoned=true;return false; }
    bool Result(bool ok) { if(!ok)poisoned=true;return ok; }
};
}
