#pragma once

#include "RandomAccessSource.h"
#include <array>

namespace apfsaccess::catalog
{
enum class KeybagKind { Container, Volume };
// Explicit because Apple Reference p.145 says entry bytes, but apfs-fuse
// Keybag::Init copies kl_nbytes starting at the locker header. No autodetection.
enum class KeybagLength { EntriesOnly, IncludesHeader };
inline constexpr std::size_t kMaxKeybagEntries = 1024;
} // namespace apfsaccess::catalog
