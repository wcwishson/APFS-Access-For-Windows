#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <bcrypt.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

// SHA-256 over bytes that a caller collects, numbers as 8 bytes, lowest first.
namespace apfsaccess::rw::digest
{
using Digest = std::array<std::byte, 32>;
inline void Need(bool ok, const char* error)
{ if (!ok) throw std::runtime_error(error); }
inline Digest Sha256(std::span<const std::byte> bytes)
{
    Digest digest{};
    Need(bytes.size() <= ULONG_MAX && BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<std::byte*>(bytes.data())),
        static_cast<ULONG>(bytes.size()), reinterpret_cast<PUCHAR>(digest.data()), 32) >= 0, "HashFailed");
    return digest;
}
inline void Number(std::vector<std::byte>& bytes, std::uint64_t value)
{ for (unsigned i = 0; i < 8; ++i) bytes.push_back(std::byte((value >> (8 * i)) & 255)); }
}
