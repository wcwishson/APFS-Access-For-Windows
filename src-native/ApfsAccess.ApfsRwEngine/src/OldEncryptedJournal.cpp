#include "OldEncryptedJournal.h"
#include "ApfsCrypto.h"
#include "ApfsFormat.h"
#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>

namespace apfsaccess::catalog
{
namespace
{
using Bytes = std::vector<std::byte>;
using Digest = std::array<std::byte, 32>;

Digest Hash(std::span<const std::byte> bytes)
{
    Digest out{};
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<std::byte*>(bytes.data())),
            static_cast<ULONG>(bytes.size()), reinterpret_cast<PUCHAR>(out.data()), 32) < 0) throw std::runtime_error("hash");
    return out;
}
Digest Hash(std::string_view text) { return Hash(std::as_bytes(std::span(text))); }

Bytes Load(const std::filesystem::path& path, std::size_t most)
{
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto size = file ? static_cast<std::streamoff>(file.tellg()) : -1;
    Bytes bytes(size < 0 || size > static_cast<std::streamoff>(most) ? 0 : static_cast<std::size_t>(size));
    file.seekg(0); file.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return file ? bytes : Bytes{};
}

void Append(Bytes& out, const void* data, std::size_t size)
{ const auto* from = static_cast<const std::byte*>(data); out.insert(out.end(), from, from + size); }

// A key file: 72 bytes of header, the key wrapped for this Windows user, a checksum.
crypto::SecureBytes Key(const std::filesystem::path& folder, std::span<const std::byte> id, const Digest& binding)
{
    std::wstring name = L"epoch-";
    for (const auto b : id) for (const int shift : {4, 0}) name += L"0123456789abcdef"[(std::to_integer<int>(b) >> shift) & 15];
    auto slot = Load(folder / (name + L".key"), 4096);
    Bytes entropy; Append(entropy, "APFSKEY1", 8); Append(entropy, id.data(), 16); Append(entropy, binding.data(), 32);
    if (slot.size() < 72 + 32) throw std::runtime_error("key file");
    DATA_BLOB in{static_cast<DWORD>(slot.size() - 72 - 32), reinterpret_cast<BYTE*>(slot.data() + 72)}, plain{};
    DATA_BLOB with{static_cast<DWORD>(entropy.size()), reinterpret_cast<BYTE*>(entropy.data())};
    if (!CryptUnprotectData(&in, nullptr, &with, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain)) throw std::runtime_error("key");
    auto key = crypto::SecureBytes::Allocate(32);
    const bool ok = key && plain.cbData == 88;
    if (ok) std::memcpy(key.bytes.Bytes().data(), plain.pbData + 56, 32);
    SecureZeroMemory(plain.pbData, plain.cbData); LocalFree(plain.pbData);
    if (!ok) throw std::runtime_error("key");
    return std::move(key.bytes);
}
}

bool OldKeyChangeUnfinished(const std::filesystem::path& folder, const std::string& source_identity,
    const std::string& container_uuid, const std::string& volume_uuid, std::uint64_t volume_oid)
{
    std::uint64_t begun = 0, cleaned = 0;
    if (folder.empty()) return false;
    try {
        const auto wal = Load(folder / L"original.wal", 64u << 20);
        const auto binding = Hash("apfs-image-writer-binding-v2:" + source_identity + ":" + container_uuid + ":" +
            std::to_string(volume_oid) + ":" + volume_uuid);
        const auto journal = Hash("apfs-encrypted-runtime-original-v1");
        const auto volume = Hash("apfs-vol:" + container_uuid + ":" + std::to_string(volume_oid));
        Digest previous{};
        Bytes key_id; crypto::SecureBytes key;
        std::uint64_t sequence = 0, ordinal = 0;
        // Every frame is sealed with its place in the file and the hash of the frame before it.
        for (std::size_t at = 16; at < wal.size(); ++ordinal) {
            const auto left = std::span(wal).subspan(at);
            const auto length = left.size() < 80 ? 0u : ReadU32LE(left, 16).value_or(0);
            if (length < 80 || length > left.size()) throw std::runtime_error("frame");
            const auto frame = left.first(length);
            std::array<std::uint64_t, 3> place{at, ordinal, sequence};
            Bytes context(160); std::memcpy(context.data(), "APFS-WAL-CONTEXT1", 17);
            std::memcpy(context.data() + 24, journal.data(), 32); std::memcpy(context.data() + 56, volume.data(), 32);
            std::memcpy(context.data() + 88, place.data(), 24); std::memcpy(context.data() + 128, previous.data(), 32);
            const auto operation = Hash(context);
            const std::uint32_t purpose = ordinal ? 0x57414c02 : 0x57414c01;
            Bytes sealed_with(frame.begin(), frame.begin() + 64);
            Append(sealed_with, binding.data(), 32); Append(sealed_with, &purpose, 4);
            Append(sealed_with, operation.data(), 32); Append(sealed_with, &ordinal, 8);
            const auto id = frame.subspan(24, 16);
            if (!std::equal(id.begin(), id.end(), key_id.begin(), key_id.end())) {
                key = Key(folder / L"original-keys", id, binding); key_id.assign(id.begin(), id.end());
            }
            const auto plain = crypto::Aes256GcmOpen(key.Bytes(), frame.subspan(40, 12), frame.subspan(64), sealed_with);
            if (!plain) throw std::runtime_error("seal");
            if (ordinal) {
                const std::span<const std::byte> record = plain.bytes.Bytes();
                const auto header = ReadU16LE(record, 6).value_or(0), version = ReadU16LE(record, 4).value_or(0);
                sequence = ReadU64LE(record, 24).value_or(0);
                const auto kind = ReadU32LE(record, 32).value_or(0), state = ReadU32LE(record, 36).value_or(0);
                const auto path_bytes = ReadU32LE(record, 104).value_or(0);
                if (header > record.size() || path_bytes > record.size() - header || !version) throw std::runtime_error("record");
                const std::string_view path(reinterpret_cast<const char*>(record.data()) + header, path_bytes);
                if (path == "\\$apfs-software-transition-v1" || path == "\\$apfs-software-key-rotation-v1") begun = sequence;
                if (kind == 102 && state == 4) cleaned = ReadU64LE(record, 80).value_or(0); // everything up to here is done
            }
            previous = Hash(frame); at += length;
        }
    } catch (const std::exception&) {} // what was read up to here still counts
    return begun > cleaned;
}
}
