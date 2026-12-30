#pragma once
#include <string>
#define WIN32_LEAN_AND_MEAN
#include <Windows.h>

namespace apfsaccess::rw
{
// An open snapshot shows blocks that the drive keeps only for that snapshot. Nothing may give them away
// meanwhile. The program that shows a snapshot, and those that delete, resize or erase, each say so
// under a name made of the drive and only then look for the other: whoever comes second sees the first.
class DriveUse
{
public:
    enum class Kind { ShowsSnapshot, TakesAway };
    DriveUse(const std::wstring& drive, Kind kind) : other_(Name(drive, kind == Kind::TakesAway)),
        mine_(CreateEventW(nullptr, TRUE, FALSE, Name(drive, kind != Kind::TakesAway).c_str())) {}
    DriveUse(const DriveUse&) = delete;
    DriveUse& operator=(const DriveUse&) = delete;
    ~DriveUse() { if (mine_) CloseHandle(mine_); }
    // Also when this cannot be found out.
    [[nodiscard]] bool OtherIsThere() const
    {
        const auto other = OpenEventW(SYNCHRONIZE, FALSE, other_.c_str());
        const auto is_absent = !other && GetLastError() == ERROR_FILE_NOT_FOUND;
        if (other) CloseHandle(other);
        return !mine_ || !is_absent;
    }

private:
    static std::wstring Name(const std::wstring& drive, bool snapshot)
    {
        wchar_t full[1024]{};
        const auto length = GetFullPathNameW(drive.c_str(), 1024, full, nullptr);
        std::wstring path = length && length < 1024 ? std::wstring(full, length) : drive;
        CharUpperBuffW(path.data(), static_cast<DWORD>(path.size()));
        unsigned long long hash = 14695981039346656037ull;
        for (const auto unit : path) hash = (hash ^ unit) * 1099511628211ull;
        return (snapshot ? L"Global\\ApfsAccess.SnapshotOpen." : L"Global\\ApfsAccess.DriveChanging.") + std::to_wstring(hash);
    }
    std::wstring other_;
    HANDLE mine_;
};
}
