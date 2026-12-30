#pragma once
#include "AppleCheckpointPublisher.h"
#include "ApfsTransactionWriter.h"
#include <stdexcept>
#include <string>
#include <vector>

// Little-endian numbers, bits and checksums in blocks that are being built.
namespace apfsaccess::rw::volume_image
{
using Bytes = std::vector<std::byte>;
constexpr std::uint32_t Block = 4096;
inline void Require(bool ok, const std::string& error) { if (!ok) throw std::runtime_error(error); }
inline void Put(Bytes& b, std::size_t at, std::uint64_t value, unsigned width = 8)
{ for (unsigned i = 0; i < width; ++i) b.at(at + i) = std::byte((value >> (8 * i)) & 255); }
inline bool Bit(const Bytes& b, std::uint64_t n)
{ return !b.empty() && (std::to_integer<unsigned>(b.at(n / 8)) & (1u << (n % 8))); }
inline void SetBit(Bytes& b, std::uint64_t n, bool set)
{ const auto mask = std::byte(1u << (n % 8)); if (set) b.at(n / 8) |= mask; else b.at(n / 8) &= ~mask; }
inline void Checksum(Bytes& b)
{ std::string e; Require(FinalizeAppleObjectChecksum(b, e), e); }
}
