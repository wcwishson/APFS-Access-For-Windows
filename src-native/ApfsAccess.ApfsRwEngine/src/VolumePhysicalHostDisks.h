#pragma once
#include "VolumePhysicalInstanceInternal.h"
#include <psapi.h>
#include <cstddef>
#include <span>
#include <utility>
#include <vector>

// Which disks this Windows installation runs from. Drive management may take
// any other local disk, so these are the disks it must never take. Everything
// here only asks Windows where a volume lives; no disk is opened.
namespace apfsaccess::rw::physical_host
{
struct HostDisks
{
    // The disks holding the running Windows and its boot partition, the
    // active page files, and the files of the running program.
    std::vector<DWORD> windows, page_files, program;
};
inline bool Contains(const std::vector<DWORD>& disks, DWORD disk)
{ return std::find(disks.begin(), disks.end(), disk) != disks.end(); }
// Empty when the disk may be managed. An incomplete census must not reach this.
inline std::string Refusal(const HostDisks& host, DWORD disk)
{
    if (Contains(host.windows, disk)) return "VolumePhysicalWindowsDisk: Windows runs from this disk, so it cannot be changed here.";
    if (Contains(host.page_files, disk)) return "VolumePhysicalPageFileDisk: Windows keeps a page file on this disk, so it cannot be changed while Windows is running.";
    if (Contains(host.program, disk)) return "VolumePhysicalProgramDisk: APFS Access itself runs from this disk, so it cannot be changed here.";
    return {};
}
// "\Device\HarddiskVolume3\pagefile.sys", "\??\C:\pagefile.sys" and "C:\Windows"
// name the volume they start with; anything else is not a local volume path.
inline std::wstring VolumeDevice(std::wstring_view path)
{
    constexpr std::wstring_view device = L"\\Device\\", dos = L"\\??\\";
    const auto starts = [&](std::wstring_view prefix) { return path.size() > prefix.size() && CompareStringOrdinal(path.data(),
        static_cast<int>(prefix.size()), prefix.data(), static_cast<int>(prefix.size()), TRUE) == CSTR_EQUAL; };
    if (starts(device)) {
        const auto end = path.find(L'\\', device.size());
        return end == device.size() ? std::wstring{} : L"\\\\?\\GLOBALROOT" + std::wstring(path.substr(0, end));
    }
    if (starts(dos)) path.remove_prefix(dos.size());
    const auto letter = path.empty() ? L'\0' : path.front() & ~0x20;
    return path.size() >= 2 && path[1] == L':' && letter >= L'A' && letter <= L'Z' && (path.size() == 2 || path[2] == L'\\')
        ? L"\\\\.\\" + std::wstring(path.substr(0, 2)) : std::wstring{};
}
// On failure GetLastError() tells why.
inline bool AddDisks(const std::wstring& volume, std::vector<DWORD>& disks)
{
    if (volume.empty()) { SetLastError(ERROR_INVALID_NAME); return false; }
    const auto handle = CreateFileW(volume.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    alignas(VOLUME_DISK_EXTENTS) std::byte buffer[offsetof(VOLUME_DISK_EXTENTS, Extents) + 128 * sizeof(DISK_EXTENT)]{}; DWORD got = 0;
    const auto ok = DeviceIoControl(handle, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, buffer, sizeof(buffer), &got, nullptr);
    const auto reason = GetLastError(); CloseHandle(handle); SetLastError(reason);
    const auto& extents = *reinterpret_cast<const VOLUME_DISK_EXTENTS*>(buffer);
    if (!ok || got < offsetof(VOLUME_DISK_EXTENTS, Extents) || !extents.NumberOfDiskExtents || extents.NumberOfDiskExtents > 128) return false;
    for (const auto& extent : std::span(extents.Extents, extents.NumberOfDiskExtents)) disks.push_back(extent.DiskNumber);
    return true;
}
// False when any of the answers is missing: an unknown host disk is never guessed.
inline bool LoadHostDisks(HostDisks& out)
{
    HostDisks host; std::wstring text(32768, L'\0');
    auto length = GetSystemWindowsDirectoryW(text.data(), static_cast<UINT>(text.size()));
    if (!length || length >= text.size() || !AddDisks(VolumeDevice(text.substr(0, length)), host.windows)) return false;
    // The partition the firmware started Windows from can be on another disk.
    DWORD bytes = static_cast<DWORD>(text.size() * sizeof(wchar_t));
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Setup", L"SystemPartition", RRF_RT_REG_SZ, nullptr, text.data(), &bytes) != ERROR_SUCCESS ||
        !AddDisks(VolumeDevice(std::wstring(text.c_str())), host.windows)) return false;
    struct Pages { std::vector<DWORD>* disks; bool complete = true; } pages{&host.page_files};
    if (!K32EnumPageFilesW([](void* context, PENUM_PAGE_FILE_INFORMATION, LPCWSTR name) -> BOOL {
            auto& state = *static_cast<Pages*>(context); state.complete &= name && AddDisks(VolumeDevice(name), *state.disks); return TRUE; }, &pages) ||
        !pages.complete) return false;
    length = GetModuleFileNameW(nullptr, text.data(), static_cast<DWORD>(text.size()));
    if (!length || length >= text.size()) return false;
    // A program started from a network share runs from none of the local disks.
    auto program = std::wstring_view(text).substr(0, length);
    if (program.starts_with(L"\\\\?\\") && VolumeDevice(program.substr(4)).size()) program.remove_prefix(4);
    const bool network = program.starts_with(L"\\\\") || GetDriveTypeW(std::wstring(program.substr(0, 3)).c_str()) == DRIVE_REMOTE;
    if (!network && !AddDisks(VolumeDevice(program), host.program)) return false;
    out = std::move(host); return true;
}
// The held disk must accept writes: neither write protected by its hardware
// nor set read-only or offline in Windows.
inline bool Writable(HANDLE disk)
{
    DWORD got = 0; GET_DISK_ATTRIBUTES attributes{};
    return DeviceIoControl(disk, IOCTL_DISK_IS_WRITABLE, nullptr, 0, nullptr, 0, &got, nullptr) &&
        DeviceIoControl(disk, IOCTL_DISK_GET_DISK_ATTRIBUTES, nullptr, 0, &attributes, sizeof(attributes), &got, nullptr) &&
        got == sizeof(attributes) && !(attributes.Attributes & (DISK_ATTRIBUTE_READ_ONLY | DISK_ATTRIBUTE_OFFLINE));
}
inline bool Admit(HANDLE disk, DWORD number, std::string& error)
{
    HostDisks host;
    if (!LoadHostDisks(host)) error = "VolumePhysicalHostDisksUnknown: APFS Access could not find out which disk Windows runs from, so it will not change any disk.";
    else if (error = Refusal(host, number); error.empty() && !Writable(disk))
        error = "VolumePhysicalDiskReadOnly: this disk is write protected or offline.";
    return error.empty();
}
// A Windows volume locked and dismounted for as long as this lives.
struct HeldVolume
{
    HANDLE handle = INVALID_HANDLE_VALUE;
    explicit HeldVolume(HANDLE value) : handle(value) {}
    HeldVolume(HeldVolume&& other) noexcept : handle(std::exchange(other.handle, INVALID_HANDLE_VALUE)) {}
    HeldVolume& operator=(HeldVolume&&) = delete;
    ~HeldVolume() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
};
// Every Windows volume with a part on this disk. A volume that also uses another
// disk is refused, and so is one that a program has files open on.
inline bool TakeVolumes(DWORD disk, std::vector<HeldVolume>& held, std::string& error)
{
    wchar_t name[MAX_PATH]{}; const auto search = FindFirstVolumeW(name, MAX_PATH);
    if (search == INVALID_HANDLE_VALUE) { error = "DriveEraseVolumesUnknown: Windows did not say which volumes are on this drive."; return false; }
    struct Close { HANDLE h; ~Close() { FindVolumeClose(h); } } close{search};
    do {
        std::wstring path = name; if (GetDriveTypeW(path.c_str()) == DRIVE_CDROM) continue;
        if (path.ends_with(L'\\')) path.pop_back(); std::vector<DWORD> disks;
        if (!AddDisks(path, disks)) {
            // An empty card reader, or a volume that is not on a disk at all.
            const auto why = GetLastError(); if (why == ERROR_NOT_READY || why == ERROR_NO_MEDIA_IN_DRIVE || why == ERROR_INVALID_FUNCTION) continue;
            error = "DriveEraseVolumesUnknown: Windows did not say which volumes are on this drive."; return false;
        }
        if (!Contains(disks, disk)) continue;
        if (std::any_of(disks.begin(), disks.end(), [&](DWORD other) { return other != disk; })) {
            error = "DriveEraseSpannedVolume: a volume on this drive also uses another drive."; return false;
        }
        HeldVolume volume(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
        DWORD got = 0; bool locked = false;
        // Windows itself (search, antivirus) can hold a file for a moment.
        for (int attempt = 0; attempt < 10 && volume.handle != INVALID_HANDLE_VALUE && !locked; ++attempt) {
            locked = DeviceIoControl(volume.handle, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &got, nullptr) != FALSE; if (!locked) Sleep(200);
        }
        if (!locked || !DeviceIoControl(volume.handle, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &got, nullptr)) {
            error = "DriveEraseVolumeInUse: a program is using a volume on this drive. Close all files on it and try again."; return false;
        }
        held.push_back(std::move(volume));
    } while (FindNextVolumeW(search, name, MAX_PATH));
    if (GetLastError() != ERROR_NO_MORE_FILES) { error = "DriveEraseVolumesUnknown: Windows did not say which volumes are on this drive."; return false; }
    return true;
}
}
