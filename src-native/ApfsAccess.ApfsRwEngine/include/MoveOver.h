#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <filesystem>

namespace apfsaccess::rw
{
// Replaces a file in one step, durably. A virus scanner or the search indexer may hold a file for a
// moment after it was written; waiting that out (one second at most) beats making a volume read-only.
inline bool MoveOver(const std::filesystem::path& from, const std::filesystem::path& to)
{
    for (DWORD wait = 1;; wait *= 2)
    {
        if (MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) return true;
        const auto error = GetLastError();
        const bool held = error == ERROR_ACCESS_DENIED || error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION;
        if (!held || wait > 512) { SetLastError(error); return false; }
        Sleep(wait);
    }
}
}
