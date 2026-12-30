#pragma once
#include "DriveErase.h"
#include "MetadataStore.h"
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <winioctl.h>
#include <filesystem>

// A freshly erased APFS image for tests: what the app itself writes to an empty drive.
namespace apfsaccess::rw::fresh_test
{
constexpr std::uint64_t VolumeId = 1024;
inline bool Create(const std::filesystem::path& path, std::uint64_t bytes = 64ull << 20, bool case_sensitive = false)
{
    FreshContainer container{(std::max)(bytes, 64ull << 20) / 4096, std::string(32, '1'), {{"Test", case_sensitive, std::string(32, '2')}}, 1'700'000'000'000'000'000ull};
    std::vector<DriveWrite> writes; std::string error;
    if (!BuildFreshContainer(container, writes, error)) return false;
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD done = 0; LARGE_INTEGER at; at.QuadPart = static_cast<LONGLONG>(container.block_count * 4096);
    bool ok = DeviceIoControl(file, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &done, nullptr) &&
        SetFilePointerEx(file, at, nullptr, FILE_BEGIN) && SetEndOfFile(file);
    for (const auto& write : writes)
    {
        at.QuadPart = static_cast<LONGLONG>(write.offset);
        ok = ok && SetFilePointerEx(file, at, nullptr, FILE_BEGIN) &&
            WriteFile(file, write.bytes.data(), static_cast<DWORD>(write.bytes.size()), &done, nullptr) && done == write.bytes.size();
    }
    return CloseHandle(file) && ok;
}
struct Context : MetadataStore::VolumeContext
{
    Context() : Context({}, {}) {}
    Context(std::wstring path, std::wstring name)
    {
        device_path = std::move(path); volume_name = std::move(name);
        volume_object_id = VolumeId; 
    }
};
}
