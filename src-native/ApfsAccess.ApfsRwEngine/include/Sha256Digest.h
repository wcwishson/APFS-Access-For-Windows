#pragma once

#include <Windows.h>
#include <bcrypt.h>
#include <climits>
#include <cstddef>
#include <span>

namespace apfsaccess::rw
{
// SHA-256 of `bytes`; false (and zeros) when it cannot be computed. Uses the system's permanent
// provider: opening one for each digest costs far more than hashing a small record.
template<class Byte>
[[nodiscard]] bool Sha256(std::span<const std::byte> bytes, std::span<Byte, 32> digest) noexcept
{
    static_assert(sizeof(Byte) == 1);
    const auto out = reinterpret_cast<PUCHAR>(digest.data());
    if (bytes.size() <= ULONG_MAX && BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
            reinterpret_cast<PUCHAR>(const_cast<std::byte*>(bytes.data())), static_cast<ULONG>(bytes.size()), out, 32) >= 0)
        return true;
    for (auto& byte : digest) byte = Byte{};
    return false;
}
}
