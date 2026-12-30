// The stored encrypted image and its password, for the tests that need one.
#pragma once
#include "EncryptedImageRuntime.h"
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>

inline constexpr std::uint64_t ImageBytes = 64ull << 20;
inline constexpr std::string_view OldPassword = "a password only this test uses";
inline apfsaccess::crypto::SecureBytes Password(std::string_view text = OldPassword)
{
    auto secret = apfsaccess::crypto::SecureBytes::Allocate(text.size());
    std::memcpy(secret.bytes.Bytes().data(), text.data(), text.size());
    return std::move(secret.bytes);
}

// The stored image: offset, length and bytes of everything in it that is not zero.
inline bool Unpack(const std::filesystem::path& target)
{
    std::ifstream runs(std::filesystem::path(__FILE__).parent_path() / "fixtures" / "encrypted-64mb.runs", std::ios::binary);
    std::ofstream image(target, std::ios::binary);
    std::uint64_t offset = 0;
    std::uint32_t length = 0;
    static std::array<char, 1 << 20> bytes;
    while (runs.read(reinterpret_cast<char*>(&offset), 8) && runs.read(reinterpret_cast<char*>(&length), 4) &&
        length <= bytes.size() && runs.read(bytes.data(), length))
    {
        image.seekp(static_cast<std::streamoff>(offset));
        image.write(bytes.data(), length);
    }
    image.close();
    std::filesystem::resize_file(target, ImageBytes);
    return offset != 0 && image.good();
}
