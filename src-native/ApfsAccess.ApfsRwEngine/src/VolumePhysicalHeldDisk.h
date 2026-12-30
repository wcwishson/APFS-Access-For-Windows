#pragma once
#include "RawSnapshotBinding.h"
#include "VolumePhysicalInstanceInternal.h"
#include <ntddstor.h>

// One whole disk held open by its handle, with the hardware facts read back
// from that same handle. Whoever opens it decides whether it may be changed.
namespace apfsaccess::rw::physical_host
{
struct HeldDisk
{
    HANDLE handle = INVALID_HANDLE_VALUE;
    STORAGE_DEVICE_NUMBER admitted{};
    HeldDisk() = default;
    HeldDisk(const HeldDisk&) = delete;
    HeldDisk& operator=(const HeldDisk&) = delete;
    ~HeldDisk() { Close(); }
    // Writers share reading only, so no other program can start to write.
    bool Open(const std::wstring& path, bool write)
    {
        handle = CreateFileW(path.c_str(), write ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ,
            write ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, write ? FILE_FLAG_WRITE_THROUGH : 0, nullptr);
        return handle != INVALID_HANDLE_VALUE;
    }
    bool Identify() { return GetFileType(handle) == FILE_TYPE_DISK && Number(admitted); }
    bool Close()
    {
        if (handle == INVALID_HANDLE_VALUE) return false;
        const auto ok = CloseHandle(handle); handle = INVALID_HANDLE_VALUE; return !!ok;
    }
    bool Control(DWORD code, void* in, DWORD in_size, void* out, DWORD out_size, DWORD& got) const
    { return handle != INVALID_HANDLE_VALUE && DeviceIoControl(handle, code, in, in_size, out, out_size, &got, nullptr); }
    bool Number(STORAGE_DEVICE_NUMBER& number) const
    {
        DWORD got = 0;
        return Control(IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0, &number, sizeof(number), got) && physical_instance::WholeDisk(number, got, number.DeviceNumber);
    }
    // Fills the hardware identity, the disk size and the sector sizes.
    bool Observe(RawSnapshotBinding& out) const
    {
        STORAGE_DEVICE_NUMBER number{};
        if (!Number(number) || number.DeviceNumber != admitted.DeviceNumber || number.PartitionNumber != admitted.PartitionNumber) return false;
        STORAGE_PROPERTY_QUERY query{}; query.PropertyId = StorageDeviceProperty; query.QueryType = PropertyStandardQuery;
        STORAGE_DESCRIPTOR_HEADER header{}; DWORD got = 0;
        if (!Control(IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &header, sizeof(header), got) || got != sizeof(header) ||
            header.Size < sizeof(STORAGE_DEVICE_DESCRIPTOR) || header.Size > 65536 || header.Version > header.Size) return false;
        std::vector<std::byte> bytes(header.Size); RawDeviceDescriptor descriptor; std::string error;
        if (!Control(IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), bytes.data(), header.Size, got) || got > bytes.size() ||
            !ParseRawDeviceDescriptor(std::span(bytes).first(got), descriptor, error)) return false;
        GET_LENGTH_INFORMATION length{};
        if (!Control(IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &length, sizeof(length), got) || got != sizeof(length) || length.Length.QuadPart <= 0) return false;
        out.hardware = {RawHardwareIdentityKind::QualifiedSerialTuple, descriptor.bus_type, descriptor.vendor, descriptor.product, descriptor.revision, descriptor.serial};
        out.media.disk_size_bytes = static_cast<std::uint64_t>(length.Length.QuadPart);
        query.PropertyId = StorageAccessAlignmentProperty; STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment{};
        if (Control(IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), &alignment, sizeof(alignment), got)) {
            if (got != sizeof(alignment) || alignment.Size != sizeof(alignment) || alignment.Version != sizeof(alignment)) return false;
            out.media.logical_sector_bytes = alignment.BytesPerLogicalSector; out.media.physical_sector_bytes = alignment.BytesPerPhysicalSector; return true;
        }
        const auto failure = GetLastError();
        if (failure != ERROR_NOT_SUPPORTED && failure != ERROR_INVALID_FUNCTION && failure != ERROR_INVALID_PARAMETER) return false;
        DISK_GEOMETRY geometry{};
        if (!Control(IOCTL_DISK_GET_DRIVE_GEOMETRY, nullptr, 0, &geometry, sizeof(geometry), got) || got != sizeof(geometry)) return false;
        out.media.logical_sector_bytes = geometry.BytesPerSector; out.media.physical_sector_bytes = 0; return true;
    }
    bool Matches(const RawSnapshotBinding& expected) const
    {
        RawSnapshotBinding now;
        return Observe(now) && now.hardware == expected.hardware && now.media.disk_size_bytes == expected.media.disk_size_bytes &&
            now.media.logical_sector_bytes == expected.media.logical_sector_bytes && now.media.physical_sector_bytes == expected.media.physical_sector_bytes;
    }
    bool Seek(std::uint64_t offset) const { LARGE_INTEGER at{}; at.QuadPart = static_cast<LONGLONG>(offset); return SetFilePointerEx(handle, at, nullptr, FILE_BEGIN) != FALSE; }
    bool Read(std::uint64_t offset, std::size_t size, std::vector<std::byte>& out) const
    {
        DWORD got = 0; out.resize(size);
        const auto ok = size <= MAXDWORD && Seek(offset) && ReadFile(handle, out.data(), static_cast<DWORD>(size), &got, nullptr) && got == size;
        if (!ok) out.clear(); return ok;
    }
    bool Write(std::uint64_t offset, std::span<const std::byte> bytes) const
    {
        DWORD got = 0;
        return bytes.size() <= MAXDWORD && Seek(offset) && WriteFile(handle, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr) && got == bytes.size();
    }
    bool Zero(std::uint64_t offset, std::size_t size) const
    {
        const std::vector<std::byte> zero(65536);
        for (std::size_t at = 0; at < size; at += zero.size())
            if (!Write(offset + at, std::span(zero).first((std::min)(zero.size(), size - at)))) return false;
        return true;
    }
    bool Flush() const { return FlushFileBuffers(handle) != FALSE; }
    bool Refresh() const { DWORD got = 0; return Control(IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, got); }
};
}
