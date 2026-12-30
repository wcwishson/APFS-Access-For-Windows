#pragma once
// One APFS container on a drive or in an image, held so that nobody else can write to it.
#include "BlockDevice.h"
#include "../src/VolumeGptGeometry.h"
#include "VolumePhysicalGeometry.h"
#include "VolumePhysicalMedia.h"
#include <Windows.h>
#include <array>
#include <memory>

namespace apfsaccess::rw::container_read
{
using Bytes = std::vector<std::byte>;
class Held : public catalog::RandomAccessSource, protected AppleCheckpointWriteTarget
{
public:
    std::string identity; const RawSnapshotBinding* binding = nullptr;
    virtual bool Current() const = 0; // Still the same drive, asked of Windows.
    // Writes to the container and forgets what was read ahead of the same place.
    AppleCheckpointWriteTarget& Target() { return *this; }
    // The partition around the container. A plain image of a container has none: there its file takes that part.
    virtual volume_geometry::PartitionPlan Partition() const = 0;
    std::uint64_t SizeBytes() const override { return size_; }
    // Metadata comes in single blocks that lie close together: read a little around each.
    bool Read(std::uint64_t at, std::size_t count, Bytes& out) const override
    {
        out.clear(); if (at > size_ || count > size_ - at) return false;
        const auto number = at / WindowBytes; if (!count || (at + count - 1) / WindowBytes != number || count > 65536) return Fetch(at, count, out);
        auto& window = windows_[number % windows_.size()];
        if (window.number != number) {
            window.number = ~0ull; const auto first = number * WindowBytes;
            if (!Fetch(first, static_cast<std::size_t>((std::min)(WindowBytes, size_ - first)), window.bytes)) return Fetch(at, count, out); // One bad place must not spoil its neighbours.
            window.number = number;
        }
        const auto from = window.bytes.begin() + static_cast<std::ptrdiff_t>(at % WindowBytes); out.assign(from, from + static_cast<std::ptrdiff_t>(count)); return true;
    }
protected:
    virtual bool Fetch(std::uint64_t at, std::size_t count, Bytes& out) const = 0;
    virtual AppleCheckpointWriteTarget& Raw() = 0;
    std::uint64_t size_ = 0;
private:
    void Forget(std::uint64_t block) { const auto number = block * 4096 / WindowBytes; if (auto& w = windows_[number % windows_.size()]; w.number == number) w.number = ~0ull; }
    bool ReadBlock(std::uint64_t block, std::uint32_t bytes, Bytes& out) override { return Raw().ReadBlock(block, bytes, out); }
    bool ReadBlockRange(std::uint64_t block, std::uint32_t bytes, std::size_t most, Bytes& out) override { return Raw().ReadBlockRange(block, bytes, most, out); }
    bool ReadBlockRangeForVerification(std::uint64_t block, std::uint32_t bytes, std::size_t most, Bytes& out) override { return Raw().ReadBlockRangeForVerification(block, bytes, most, out); }
    bool WriteBlock(std::uint64_t block, std::span<const std::byte> bytes) override { Forget(block); return Raw().WriteBlock(block, bytes); }
    bool WriteBlocks(std::span<const AppleCheckpointPlannedWrite> writes) override { for (const auto& w : writes) Forget(w.physical_block); return Raw().WriteBlocks(writes); }
    bool Flush() override { return Raw().Flush(); }
    static constexpr std::uint64_t WindowBytes = 128 * 1024;
    struct Window { std::uint64_t number = ~0ull; Bytes bytes; };
    mutable std::array<Window, 256> windows_;
};
class HeldDrive final : public Held
{
public:
    HeldDrive(std::shared_ptr<VolumePhysicalSource> source, std::shared_ptr<BlockDevice> device, const BlockDevice::RawSnapshotLease& lease) : source_(std::move(source)), device_(std::move(device)), lease_(lease)
    { size_ = source_->SizeBytes(); identity = source_->Identity(); binding = &source_->Binding(); }
    bool Current() const override { return source_->Revalidate(); }
    volume_geometry::PartitionPlan Partition() const override
    {
        struct Disk final : catalog::RandomAccessSource {
            const VolumePhysicalSource& s; explicit Disk(const VolumePhysicalSource& source) : s(source) {} std::uint64_t SizeBytes() const override { return s.Binding().media.disk_size_bytes; }
            bool Read(std::uint64_t at, std::size_t n, Bytes& out) const override { return s.ReadDisk(at, n, out); } }; const Disk disk(*source_); const auto& m = binding->media;
        return volume_geometry::PlanPartition(disk, {m.logical_sector_bytes, m.partition_offset_bytes, m.disk_guid, m.partition_guid}, 0);
    }
protected:
    AppleCheckpointWriteTarget& Raw() override { return *source_; }
    // Asking Windows for the whole identity of the drive takes longer than a read, so that is done around the work and at each write.
    bool Fetch(std::uint64_t at, std::size_t count, Bytes& out) const override
    {
        const auto first = at / 4096 * 4096, end = (at + count + 4095) / 4096 * 4096; Bytes all;
        if (!device_->IsHeldRawSnapshotLeaseCurrent(lease_) || !device_->Read(first, static_cast<std::size_t>(end - first), all) || all.size() != end - first) return false;
        if (first == at && end == at + count) out = std::move(all); else out.assign(all.begin() + (at - first), all.begin() + (at - first) + count);
        return true;
    }
private:
    std::shared_ptr<VolumePhysicalSource> source_; std::shared_ptr<BlockDevice> device_; BlockDevice::RawSnapshotLease lease_;
};
struct ImageFile final : catalog::RandomAccessSource
{
    HANDLE handle = INVALID_HANDLE_VALUE; std::uint64_t size = 0;
    ~ImageFile() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    bool Seek(std::uint64_t at) const { LARGE_INTEGER to{}; to.QuadPart = static_cast<LONGLONG>(at); return SetFilePointerEx(handle, to, nullptr, FILE_BEGIN) != FALSE; }
    std::uint64_t SizeBytes() const override { return size; }
    bool Read(std::uint64_t at, std::size_t count, Bytes& out) const override
    { out.resize(count); DWORD got = 0; return count <= MAXDWORD && Seek(at) && ReadFile(handle, out.data(), static_cast<DWORD>(count), &got, nullptr) && got == count; }
    bool Write(std::uint64_t at, std::span<const std::byte> bytes) const {
        DWORD got = 0; return bytes.size() <= MAXDWORD && Seek(at) && WriteFile(handle, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) && got == bytes.size(); }
    bool Flush() const { return FlushFileBuffers(handle) != FALSE; }
};
class HeldImage final : public Held
{
public:
    bool Open(const std::wstring& path, std::uint64_t offset, std::uint64_t size)
    {
        const auto handle = file_.handle = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        FILE_STANDARD_INFO info{}; FILE_ID_INFO id{}; FILE_ATTRIBUTE_TAG_INFO tag{};
        if (handle == INVALID_HANDLE_VALUE || GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandleEx(handle, FileStandardInfo, &info, sizeof info) || info.Directory || info.NumberOfLinks != 1 ||
            !GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof tag) || (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                !GetFileInformationByHandleEx(handle, FileIdInfo, &id, sizeof id)) return false;
        const auto all = file_.size = static_cast<std::uint64_t>(info.EndOfFile.QuadPart); offset_ = offset; size_ = size ? size : all; whole_ = !offset && size_ == all;
        if (offset % 4096 || size_ % 4096 || offset > all || size_ > all - offset) return false;
        const auto hex = [&](std::uint64_t n) { char text[17]; sprintf_s(text, "%016llx", n); identity += text; };
        hex(id.VolumeSerialNumber); for (const auto b : id.FileId.Identifier) { char text[3]; sprintf_s(text, "%02x", b); identity += text; } hex(offset); hex(offset + size_); return true;
    }
    bool Current() const override { return true; }
    volume_geometry::PartitionPlan Partition() const override {
        return whole_ ? volume_geometry::PartitionPlan{file_.size, INT64_MAX / 4096 * 4096, {}} : volume_geometry::PlanPartition(file_, {Sector(), offset_, {}, {}}, 0); }
    void SetPartition(std::uint64_t length)
    {
        FILE_END_OF_FILE_INFO end{}; end.EndOfFile.QuadPart = static_cast<LONGLONG>(length);
        if (whole_) { if (!SetFileInformationByHandle(file_.handle, FileEndOfFileInfo, &end, sizeof end) || !file_.Flush()) throw std::runtime_error("the image could not be given its new size"); }
        else volume_geometry::PublishPartition(volume_geometry::PlanPartition(file_, {Sector(), offset_, {}, {}}, length), [&](auto at, auto bytes) { return file_.Write(at, bytes); }, [&] {
            return file_.Flush(); }, file_);
    }
protected:
    AppleCheckpointWriteTarget& Raw() override { return blocks_; }
    bool Fetch(std::uint64_t at, std::size_t count, Bytes& out) const override { return file_.Read(offset_ + at, count, out); }
private:
    struct Blocks final : AppleCheckpointWriteTarget
    {
        const HeldImage& image; explicit Blocks(const HeldImage& i) : image(i) {}
        bool ReadBlock(std::uint64_t block, std::uint32_t bytes, Bytes& out) override { return image.Fetch(block * bytes, bytes, out); }
        bool ReadBlockRange(std::uint64_t block, std::uint32_t bytes, std::size_t most, Bytes& out) override { return image.Fetch(block * bytes, bytes * most, out); }
        bool WriteBlock(std::uint64_t block, std::span<const std::byte> bytes) override { return block < image.size_ / 4096 && bytes.size() == 4096 && image.file_.Write(image.offset_ + block * 4096, bytes); }
        bool Flush() override { return image.file_.Flush(); }
    };
    std::uint32_t Sector() const { Bytes b; return file_.Read(512, 8, b) && std::memcmp(b.data(), "EFI PART", 8) == 0 ? 512 : 4096; }
    ImageFile file_; Blocks blocks_{*this}; std::uint64_t offset_ = 0; bool whole_ = false;
};
inline std::unique_ptr<Held> OpenImage(const std::wstring& path, std::uint64_t offset, std::uint64_t size, std::string& error)
{
    auto image = std::make_unique<HeldImage>(); if (image->Open(path, offset, size)) return image;
    error = "ImageBusyOrInvalid:" + std::to_string(GetLastError()); return {};
}
inline std::unique_ptr<Held> OpenDrive(const std::wstring& device, const std::wstring& instance, std::uint64_t offset, std::uint64_t size, const RawHardwareQualification& hardware, std::string& error)
{
    const auto source = VolumePhysicalSource::ObserveExclusiveRaw(device, instance, offset, size, hardware, error); if (!source) return {};
    auto raw = VolumePhysicalSource::RetainMetadataDevice(source, source->Binding(), source->InstanceId(), error); if (!raw) return {};
    const auto lease = raw->CaptureHeldRawSnapshotLease(); if (!lease) { error = "LeaseUnavailable"; return {}; }
    return std::make_unique<HeldDrive>(source, std::move(raw), *lease);
}
}
