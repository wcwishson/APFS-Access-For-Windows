// Linked into every test program. The journal's writer lock is machine-wide and the fixtures reuse
// the same volume identities, so tests running side by side would lock each other out. Each run gets
// its own locks; processes it starts inherit them through the environment.
#include "WriteAheadLog.h"

#include <windows.h>

#include <cstdio>

namespace
{
[[maybe_unused]] const bool scoped = [] {
    constexpr auto name = "APFSACCESS_TEST_LEASE_SCOPE";
    char scope[64]{};
    if (GetEnvironmentVariableA(name, scope, sizeof(scope)) == 0)
    {
        std::snprintf(scope, sizeof(scope), "%lu-%llu", GetCurrentProcessId(), GetTickCount64());
        SetEnvironmentVariableA(name, scope);
    }
    // The build's own temporary folder may have been tidied away since it was configured.
    char temporary[MAX_PATH]{};
    if (GetTempPathA(sizeof(temporary), temporary) != 0) CreateDirectoryA(temporary, nullptr);
    apfsaccess::rw::WriteAheadLog::SetWriterLeaseScopeForTest(scope);
    return true;
}();
}
