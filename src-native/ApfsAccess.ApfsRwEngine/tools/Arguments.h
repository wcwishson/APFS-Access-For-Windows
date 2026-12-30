#pragma once
// Command line values.
#include <Windows.h>
#include <charconv>
#include <cstdint>
#include <stdexcept>
#include <string>
namespace apfsaccess::rw::volume_image_cli
{
inline std::string Utf8(std::wstring_view s)
{
    if (s.empty()) return {};
    const auto n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) throw std::runtime_error("invalid Unicode"); std::string out(n, ' ');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr); return out;
}
inline std::uint64_t Number(std::wstring_view s)
{
    const auto text = Utf8(s); std::uint64_t n{}; const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), n);
    if (error != std::errc{} || end != text.data() + text.size() || std::to_string(n) != text) throw std::runtime_error("canonical decimal uint64 required");
    return n;
}
}
