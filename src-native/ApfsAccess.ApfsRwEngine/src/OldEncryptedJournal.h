#pragma once
#include <filesystem>
#include <string>

namespace apfsaccess::catalog
{
// Version 1.0.7 kept a journal beside every encrypted image it changed. True when that journal
// shows an encryption, decryption or key change that never finished. A journal that is missing,
// belongs to another image or can't be read by this user says nothing: a change is one
// checkpoint, so the image itself is in the state before or after it either way.
bool OldKeyChangeUnfinished(const std::filesystem::path& folder, const std::string& source_identity,
    const std::string& container_uuid, const std::string& volume_uuid, std::uint64_t volume_oid);
}
