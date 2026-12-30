#include "VolumePhysicalGeometryInternal.h"
#include "Digest.h"
#include "VolumeGptGeometry.h"

namespace apfsaccess::rw
{
using digest::Need;
VolumePhysicalGeometrySource::VolumePhysicalGeometrySource(std::unique_ptr<Impl> impl):impl_(std::move(impl)){}
VolumePhysicalGeometrySource::~VolumePhysicalGeometrySource()=default;
std::uint64_t VolumePhysicalGeometrySource::SizeBytes() const{return impl_->original.media.disk_size_bytes;}
bool VolumePhysicalGeometrySource::Revalidate() const{std::lock_guard lock(impl_->gate);return impl_->Current();}
bool VolumePhysicalGeometrySource::Read(std::uint64_t offset,std::size_t size,std::vector<std::byte>& out) const
{
    out.clear();std::lock_guard lock(impl_->gate);
    const auto sector=impl_->original.media.logical_sector_bytes;
    if(!size || size>(4u<<20) || offset>SizeBytes() || size>SizeBytes()-offset || !impl_->Current())return false;
    const auto begin=offset-offset%sector,end=(offset+size+sector-1)/sector*sector;
    std::vector<std::byte> bytes;
    if(!impl_->Result(impl_->read(begin,static_cast<std::size_t>(end-begin),bytes) && bytes.size()==end-begin) || !impl_->Current())return false;
    out.assign(bytes.begin()+offset-begin,bytes.begin()+offset-begin+size);return true;
}
void SetPartitionLength(const std::shared_ptr<VolumePhysicalGeometrySource>& source,std::uint64_t length)
{
    Need(source && source->Revalidate(),"VolumeGeometryHeldSourceRequired");
    const auto& media=source->impl_->original.media;
    const auto plan=volume_geometry::PlanPartition(*source,{media.logical_sector_bytes,media.partition_offset_bytes,media.disk_guid,media.partition_guid},length);
    volume_geometry::PublishPartition(plan,[&](auto offset,auto bytes){std::lock_guard lock(source->impl_->gate);auto& impl=*source->impl_;return impl.Current() &&
        impl.Result(impl.write(offset,bytes)) && impl.Current();},
        [&]{std::lock_guard lock(source->impl_->gate);auto& impl=*source->impl_;return impl.Current() && impl.Result(impl.flush()) && impl.Current();},*source);
    std::lock_guard lock(source->impl_->gate);auto& impl=*source->impl_;
    Need(impl.Current() && impl.Result(impl.refresh()) && impl.Current(),"VolumeGeometryPartitionRefreshFailed");
}
}
