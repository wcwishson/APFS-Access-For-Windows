// ApfsObserver: the fixed repo-owned read-only APFS observer.
//
// Reads a fixture image or a raw device through the
// authoritative native catalog and emits one C0a evidence record
// (apfs-access-raw-evidence v1) as JSON. It never writes to the observed
// bytes, never follows symlink inputs, and exits nonzero (fail-closed) on any
// structural problem. Unknown feature bits are reported, never fatal.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifdef _WIN32
#include <Windows.h>
#endif

#include "ApfsContainerCatalog.h"
#include "ApfsFormat.h"
#include "ApfsSnapshotStore.h"
#ifdef _WIN32
#include "BlockDevice.h"
#endif
#include "RandomAccessSource.h"
#include "Sha256.h"

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace
{
constexpr char kFormat[] = "apfs-access-raw-evidence";
constexpr int kVersion = 1;
// The app's name for a look at the volumes; the answer repeats it.
constexpr char kProfile[] = "managed-discovery";
constexpr char kObserverId[] = "apfs-access-owned-raw-observer";
constexpr char kObserverVersion[] = "1.1.0";

int Usage()
{
    std::cerr << "Usage:\n"
              << "  ApfsObserver --image <file> --profile managed-discovery --mode collect "
                 "[--device-id <slug>]\n"
              << "  ApfsObserver --device <path> --profile managed-discovery --mode collect "
                 "[--device-id <slug>]\n"
              << "  ApfsObserver --image <file> --mode snapshots --container-uuid <hex32> "
                 "--volume-oid <decimal>\n"
              << "  ApfsObserver --help\n";
    return 2;
}

[[noreturn]] void Fail(const std::string& message)
{
    std::cerr << "error: " << message << "\n";
    std::exit(2);
}

int WriteStdoutEvidence(const std::string& text)
{
    std::cout << text << '\n';
    std::cout.flush();
    // Check the synchronized CRT buffer too, before process teardown hides errors.
    const int flush_result = std::fflush(stdout);
    if (!std::cout.good() || flush_result != 0 || std::ferror(stdout) != 0)
    {
        std::cerr << "error: observer stdout transport failed\n" << std::flush;
        return 5;
    }
    return 0;
}

bool IsSlugChar(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-';
}

bool IsValidSlug(const std::string& slug)
{
    if (slug.empty() || slug.size() > 128)
    {
        return false;
    }
    for (char ch : slug)
    {
        if (!IsSlugChar(ch))
        {
            return false;
        }
    }
    return true;
}

#ifdef _WIN32
std::string ToUtf8(std::wstring_view text)
{
    if (text.empty()) return {};
    if (text.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
        Fail("argument is too long");
    const auto length = static_cast<int>(text.size());
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        text.data(), length, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) Fail("argument is not valid UTF-16");
    std::string utf8(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), length,
            utf8.data(), needed, nullptr, nullptr) != needed)
        Fail("argument is not valid UTF-16");
    return utf8;
}

std::wstring ToWide(const std::string& text)
{
    if (text.empty())
    {
        return std::wstring{};
    }
    if (text.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)()))
        Fail("device path is too long");
    const auto length = static_cast<int>(text.size());
    const int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length, nullptr, 0);
    if (needed <= 0)
    {
        Fail("device path is not valid UTF-8");
    }
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), length,
            wide.data(), needed) != needed)
        Fail("device path is not valid UTF-8");
    return wide;
}
#endif

std::filesystem::path ObserverPath(const std::string& text)
{
#ifdef _WIN32
    return std::filesystem::path(ToWide(text));
#else
    return std::filesystem::path(text);
#endif
}

void RequireRegularInputFile(const std::string& path, const std::string& what)
{
    namespace fs = std::filesystem;
    std::error_code code;
    const auto native_path = ObserverPath(path);
    if (fs::is_symlink(native_path, code) && !code)
    {
        Fail(std::string("refusing symlinked observer input: ") + what);
    }
    if (!fs::is_regular_file(native_path, code) || code)
    {
        Fail(std::string("observer input is not a regular file: ") + what);
    }
}

struct SourceHash
{
    std::string hex; // "" when unhashed
    std::uint64_t size_bytes = 0;
};

// Streams SHA-256 over one held source in 1 MiB chunks through the
// platform-selected implementation (CNG on Windows, portable elsewhere).
// The SAME open handle feeds both hashing and parsing; callers re-verify
// the source identity afterwards.
SourceHash HashHeldSource(const apfsaccess::catalog::HeldFileSource& source, const std::string& path)
{
    SourceHash out;
    out.size_bytes = source.SizeBytes();
    std::string error;
    auto hash = apfsaccess::observer::Sha256Stream::Create(error);
    if (!hash)
    {
        Fail("hash init failed for " + path + ": " + error);
    }
    bool failed = false;
    std::vector<std::byte> chunk;
    for (std::uint64_t offset = 0; offset < out.size_bytes;)
    {
        const std::size_t want = static_cast<std::size_t>(
            (std::min)(out.size_bytes - offset, static_cast<std::uint64_t>(1024 * 1024)));
        if (!source.Read(offset, want, chunk) || chunk.size() != want)
        {
            failed = true;
            break;
        }
        if (!hash->Update(chunk.data(), chunk.size()))
        {
            failed = true;
            break;
        }
        offset += want;
    }
    if (failed || !hash->FinalHex(out.hex))
    {
        Fail("hashing observer input failed: " + path);
    }
    return out;
}

// Minimal JSON writer: objects/arrays, exact key order, strict string
// escaping. Volume names arrive as validated UTF-8 (or empty); paths use the
// platform byte string with JSON-special escaping.
class JsonWriter
{
public:
    void BeginObject()
    {
        EmitValuePrefix();
        buffer_ += '{';
        stack_.push_back(Context{true, true, false});
    }

    void EndObject()
    {
        buffer_ += '}';
        stack_.pop_back();
        MarkValueWritten();
    }

    void BeginArray()
    {
        EmitValuePrefix();
        buffer_ += '[';
        stack_.push_back(Context{false, true, false});
    }

    void EndArray()
    {
        buffer_ += ']';
        stack_.pop_back();
        MarkValueWritten();
    }

    void Key(const char* key)
    {
        EmitComma();
        WriteString(key);
        buffer_ += ": ";
        stack_.back().first = false;
        stack_.back().after_key = true;
    }

    void String(const std::string& value)
    {
        EmitValuePrefix();
        WriteString(value.c_str());
        MarkValueWritten();
    }

    void Integer(std::uint64_t value)
    {
        EmitValuePrefix();
        char text[24];
        std::snprintf(text, sizeof(text), "%llu", static_cast<unsigned long long>(value));
        buffer_ += text;
        MarkValueWritten();
    }

    void Bool(bool value)
    {
        EmitValuePrefix();
        buffer_ += value ? "true" : "false";
        MarkValueWritten();
    }

    void Null()
    {
        EmitValuePrefix();
        buffer_ += "null";
        MarkValueWritten();
    }

    [[nodiscard]] const std::string& Text() const noexcept
    {
        return buffer_;
    }

private:
    struct Context
    {
        bool object = false;
        bool first = true;
        bool after_key = false;
    };

    void EmitComma()
    {
        if (!stack_.empty() && !stack_.back().first)
        {
            buffer_ += ", ";
        }
    }

    void EmitValuePrefix()
    {
        if (!stack_.empty() && !stack_.back().after_key)
        {
            EmitComma();
        }
    }

    void MarkValueWritten()
    {
        if (!stack_.empty())
        {
            stack_.back().first = false;
            stack_.back().after_key = false;
        }
    }

    void WriteString(const char* text)
    {
        buffer_ += '"';
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(text); *p; ++p)
        {
            switch (*p)
            {
            case '"': buffer_ += "\\\""; break;
            case '\\': buffer_ += "\\\\"; break;
            case '\b': buffer_ += "\\b"; break;
            case '\f': buffer_ += "\\f"; break;
            case '\n': buffer_ += "\\n"; break;
            case '\r': buffer_ += "\\r"; break;
            case '\t': buffer_ += "\\t"; break;
            default:
                if (*p < 0x20)
                {
                    char escape[8];
                    std::snprintf(escape, sizeof(escape), "\\u%04x", *p);
                    buffer_ += escape;
                }
                else
                {
                    buffer_ += static_cast<char>(*p);
                }
                break;
            }
        }
        buffer_ += '"';
    }

    std::string buffer_;
    std::vector<Context> stack_;
};

void WriteStringList(JsonWriter& json, const std::vector<std::string>& items)
{
    json.BeginArray();
    for (const std::string& item : items)
    {
        json.String(item);
    }
    json.EndArray();
}

void WriteSource(JsonWriter& json, const std::string& kind, const std::string& path,
    std::uint64_t size_bytes, const std::string& hash_scope, const std::string& sha256)
{
    json.BeginObject();
    json.Key("kind");
    json.String(kind);
    json.Key("path");
    json.String(path);
    json.Key("sizeBytes");
    json.Integer(size_bytes);
    json.Key("hashScope");
    json.String(hash_scope);
    json.Key("sha256");
    if (sha256.empty())
    {
        json.Null();
    }
    else
    {
        json.String(sha256);
    }
    json.EndObject();
}

void WriteDisk(JsonWriter& json, const std::string& disk_id,
    const std::string& device_identifier, const std::string& disk_uuid, std::uint64_t disk_size)
{
    json.BeginObject();
    json.Key("id");
    json.String("apfs-disk:" + disk_id);
    json.Key("deviceIdentifier");
    json.String(device_identifier);
    json.Key("uuid");
    if (disk_uuid.empty())
    {
        json.Null();
    }
    else
    {
        json.String(disk_uuid);
    }
    json.Key("sizeBytes");
    json.Integer(disk_size);
    json.EndObject();
}

void WritePartition(JsonWriter& json, const std::string& disk_id,
    const apfsaccess::catalog::GptPartitionDescriptor& partition)
{
    json.BeginObject();
    json.Key("id");
    json.String(partition.stable_partition_id);
    json.Key("uuid");
    json.String(partition.partition_guid);
    json.Key("diskId");
    json.String("apfs-disk:" + disk_id);
    json.Key("index");
    json.Integer(partition.partition_number);
    json.Key("startByte");
    json.Integer(partition.offset_bytes);
    json.Key("sizeBytes");
    json.Integer(partition.length_bytes);
    json.Key("typeGuid");
    json.String(partition.type_guid);
    json.Key("usage");
    json.String(partition.usage);
    json.EndObject();
}

void WriteStore(JsonWriter& json, const apfsaccess::catalog::ApfsPhysicalStoreDescriptor& store)
{
    json.BeginObject();
    json.Key("id");
    json.String(store.stable_store_id);
    json.Key("uuid");
    json.String(store.container_uuid_hex);
    json.Key("partitionId");
    json.String(store.partition_id);
    json.Key("containerId");
    json.String("apfs-container:" + store.container_uuid_hex);
    json.Key("offsetBytes");
    json.Integer(store.offset_bytes);
    json.Key("sizeBytes");
    json.Integer(store.size_bytes);
    json.Key("blockSizeBytes");
    json.Integer(store.block_size_bytes);
    json.Key("totalBlocks");
    json.Integer(store.total_blocks);
    json.EndObject();
}

void WriteAmount(JsonWriter& json, const apfsaccess::catalog::ApfsSpaceAmount& amount)
{
    json.BeginObject();
    json.Key("blocks"); json.String(std::to_string(amount.blocks));
    json.Key("bytes"); json.String(std::to_string(amount.bytes));
    json.EndObject();
}

void WriteOptionalAmount(JsonWriter& json,
    const std::optional<apfsaccess::catalog::ApfsSpaceAmount>& amount)
{
    if (amount) WriteAmount(json, *amount);
    else json.Null();
}

void WriteSharedSpace(JsonWriter& json, const apfsaccess::catalog::ApfsSharedSpaceProjection& space)
{
    json.BeginObject();
    json.Key("containerId"); json.String("apfs-container:" + space.container_uuid_hex);
    json.Key("checkpointXid"); json.String(std::to_string(space.checkpoint_xid));
    json.Key("allocationUnitBytes"); json.Integer(space.allocation_unit_bytes);
    json.Key("total"); WriteAmount(json, space.total);
    json.Key("free"); WriteAmount(json, space.free);
    json.Key("used"); WriteAmount(json, space.used);
    json.Key("volumes"); json.BeginArray();
    for (const auto& volume : space.volumes)
    {
        json.BeginObject();
        json.Key("volumeId"); json.String("apfs-vol:" + space.container_uuid_hex + ":" + std::to_string(volume.object_id));
        json.Key("objectId"); json.String(std::to_string(volume.object_id));
        json.Key("allocated"); WriteAmount(json, volume.allocated);
        json.Key("reserve"); WriteOptionalAmount(json, volume.reserve);
        json.Key("quota"); WriteOptionalAmount(json, volume.quota);
        json.Key("siblingReserveRemaining"); WriteAmount(json, volume.sibling_reserve_remaining);
        json.Key("available"); WriteAmount(json, volume.available);
        json.Key("snapshot"); WriteOptionalAmount(json, volume.snapshot);
        json.Key("purgeable"); WriteOptionalAmount(json, volume.purgeable);
        json.EndObject();
    }
    json.EndArray();
    json.EndObject();
}

void WriteContainer(JsonWriter& json, const apfsaccess::catalog::ApfsContainerDescriptor& container,
    const apfsaccess::catalog::ApfsContainerCatalog* catalog = nullptr)
{
    json.BeginObject();
    json.Key("id");
    json.String("apfs-container:" + container.container_uuid_hex);
    json.Key("uuid");
    json.String(container.container_uuid_hex);
    json.Key("blockSizeBytes");
    json.Integer(container.block_size);
    json.Key("storeIds");
    WriteStringList(json, container.member_store_ids);
    json.Key("volumeIds");
    json.BeginArray();
    for (const auto& volume : container.volumes)
    {
        json.String("apfs-vol:" + container.container_uuid_hex + ":" +
            std::to_string(volume.object_id));
    }
    json.EndArray();
    json.Key("fusion");
    json.Bool(container.fusion);
    json.Key("checkpointXid");
    json.String(std::to_string(container.checkpoint_xid));
    json.Key("compatibleFeatureBits");
    WriteStringList(json, container.compatible_bits);
    json.Key("readonlyFeatureBits");
    WriteStringList(json, container.readonly_bits);
    json.Key("unknownFeatureBits");
    WriteStringList(json, container.unknown_bits);
    json.Key("incompatibleFeatureBits");
    WriteStringList(json, container.incompatible_bits);
    json.Key("sharedSpace");
    apfsaccess::catalog::ApfsSharedSpaceProjection space;
    std::string space_error;
    // Failure/unsupported accounting is unknown, never a zero-capacity claim.
    if (catalog && !container.fusion && catalog->TryProjectSharedSpace(container.container_uuid_hex, space, space_error))
        WriteSharedSpace(json, space);
    else json.Null();
    json.EndObject();
}

std::string FindGroupId(
    const apfsaccess::catalog::ApfsContainerDescriptor& container, const std::string& volume_id)
{
    for (const auto& group : container.groups)
    {
        for (const auto& member : group.member_volume_ids)
        {
            if (member == volume_id)
            {
                return "apfs-group:" + group.group_uuid_hex;
            }
        }
    }
    return "";
}

void WriteVolume(JsonWriter& json, const std::string& container_uuid,
    const apfsaccess::catalog::ApfsVolumeDescriptor& volume, const std::string& group_id)
{
    json.BeginObject();
    json.Key("id");
    json.String("apfs-vol:" + container_uuid + ":" + std::to_string(volume.object_id));
    json.Key("uuid");
    json.String(volume.volume_uuid_hex);
    json.Key("objectId");
    json.String(std::to_string(volume.object_id));
    json.Key("containerId");
    json.String("apfs-container:" + container_uuid);
    json.Key("name");
    json.String(volume.name_utf8);
    json.Key("nameUtf8Valid");
    json.Bool(volume.name_valid);
    json.Key("roles");
    WriteStringList(json, volume.roles);
    json.Key("roleRaw");
    json.Integer(volume.role_raw);
    json.Key("roleName"); json.String(volume.role_name);
    json.Key("groupUuid");
    if (volume.group_uuid_hex.empty()) json.Null();
    else json.String(volume.group_uuid_hex);
    json.Key("groupMetadataValid"); json.Bool(volume.group_metadata_valid);
    json.Key("groupAssociationStatus"); json.String(volume.group_association_status);
    json.Key("groupId");
    if (group_id.empty())
    {
        json.Null();
    }
    else
    {
        json.String(group_id);
    }
    json.Key("caseMode");
    json.String(volume.case_mode);
    json.Key("encryptionMode");
    json.String(volume.encryption_mode);
    json.Key("locked");
    json.Bool(volume.locked);
    json.Key("compatibleFeatureBits");
    WriteStringList(json, volume.compatible_bits);
    json.Key("readonlyFeatureBits");
    WriteStringList(json, volume.readonly_bits);
    json.Key("unknownFeatureBits");
    WriteStringList(json, volume.unknown_bits);
    json.Key("incompatibleFeatureBits");
    WriteStringList(json, volume.incompatible_bits);
    json.Key("superblockBlock");
    json.String(std::to_string(volume.superblock_block));
    json.Key("superblockXid");
    json.String(std::to_string(volume.superblock_xid));
    json.EndObject();
}

void WriteGroup(JsonWriter& json, const apfsaccess::catalog::ApfsVolumeGroupDescriptor& group)
{
    json.BeginObject();
    json.Key("id");
    json.String("apfs-group:" + group.group_uuid_hex);
    json.Key("uuid");
    json.String(group.group_uuid_hex);
    json.Key("volumeIds");
    WriteStringList(json, group.member_volume_ids);
    json.Key("containerId"); json.String("apfs-container:" + group.container_uuid_hex);
    json.Key("associationStatus"); json.String(group.association_status);
    json.Key("systemVolumeId");
    if (group.system_volume_id.empty()) json.Null();
    else json.String(group.system_volume_id);
    json.Key("dataVolumeId");
    if (group.data_volume_id.empty()) json.Null();
    else json.String(group.data_volume_id);
    json.EndObject();
}

void WriteTopology(JsonWriter& json, const apfsaccess::catalog::ApfsContainerCatalog& catalog,
    const std::string& disk_id, const std::string& device_identifier, std::uint64_t disk_size,
    const std::string& disk_uuid)
{
    json.BeginObject();
    json.Key("disks");
    json.BeginArray();
    WriteDisk(json, disk_id, device_identifier, disk_uuid, disk_size);
    json.EndArray();

    json.Key("partitions");
    json.BeginArray();
    for (const auto& partition : catalog.Partitions())
    {
        WritePartition(json, disk_id, partition);
    }
    json.EndArray();

    json.Key("stores");
    json.BeginArray();
    for (const auto& store : catalog.Stores())
    {
        WriteStore(json, store);
    }
    json.EndArray();

    json.Key("containers");
    json.BeginArray();
    for (const auto& container : catalog.Containers())
    {
        WriteContainer(json, container, &catalog);
    }
    json.EndArray();

    json.Key("volumes");
    json.BeginArray();
    for (const auto& container : catalog.Containers())
    {
        for (const auto& volume : container.volumes)
        {
            const std::string volume_id = "apfs-vol:" + container.container_uuid_hex + ":" +
                std::to_string(volume.object_id);
            WriteVolume(json, container.container_uuid_hex, volume,
                FindGroupId(container, volume_id));
        }
    }
    json.EndArray();

    json.Key("groups");
    json.BeginArray();
    for (const auto& container : catalog.Containers())
    {
        for (const auto& group : container.groups)
        {
            WriteGroup(json, group);
        }
    }
    json.EndArray();
    json.EndObject();
}

struct ObserverOptions
{
    std::string image;
    std::string device;
    std::string profile;
    std::string mode;
    std::string device_id;
    std::string container_uuid;
    std::string volume_oid;
};

ObserverOptions ParseOptions(int argc, char** argv)
{
    ObserverOptions options;
    for (int index = 1; index < argc; ++index)
    {
        const std::string arg = argv[index];
        auto need_value = [&](const char* flag) -> std::string {
            if (index + 1 >= argc)
            {
                Fail(std::string("missing value for ") + flag);
            }
            return argv[++index];
        };
        if (arg == "--image")
        {
            options.image = need_value("--image");
        }
        else if (arg == "--device")
        {
            options.device = need_value("--device");
        }
        else if (arg == "--profile")
        {
            options.profile = need_value("--profile");
        }
        else if (arg == "--mode")
        {
            options.mode = need_value("--mode");
        }
        else if (arg == "--device-id")
        {
            options.device_id = need_value("--device-id");
        }
        else if (arg == "--container-uuid")
        {
            options.container_uuid = need_value("--container-uuid");
        }
        else if (arg == "--volume-oid")
        {
            options.volume_oid = need_value("--volume-oid");
        }
        else if (arg == "--help" || arg == "-h" || arg == "/?")
        {
            std::exit(Usage());
        }
        else
        {
            Fail("unknown argument: " + arg);
        }
    }
    return options;
}

void ValidateOptions(const ObserverOptions& options)
{
    const bool has_image = !options.image.empty();
    const bool has_device = !options.device.empty();
    const int sources = (has_image ? 1 : 0) + (has_device ? 1 : 0);
    if (sources != 1)
    {
        Fail("exactly one of --image or --device is required");
    }
    if (options.mode != "collect" && options.mode != "snapshots") Fail("--mode must be collect or snapshots");
    if (options.mode == "collect" && options.profile != kProfile) Fail(std::string("--mode collect requires --profile ") + kProfile);
    if (!options.device_id.empty() && !IsValidSlug(options.device_id))
    {
        Fail("--device-id must match [A-Za-z0-9_.-]{1,128}");
    }
    if (options.mode == "snapshots")
    {
        if (!has_image || has_device)
            Fail("snapshot inventory requires one regular --image input");
        if (options.container_uuid.size() != 32 ||
            options.container_uuid.find_first_not_of("0123456789abcdef") != std::string::npos ||
            options.container_uuid == std::string(32, '0'))
            Fail("--container-uuid must be a nonzero lowercase 32-digit hex UUID");
        std::uint64_t oid = 0;
        const auto parsed = std::from_chars(options.volume_oid.data(),
            options.volume_oid.data() + options.volume_oid.size(), oid);
        if (parsed.ec != std::errc{} || parsed.ptr != options.volume_oid.data() + options.volume_oid.size() ||
            oid == 0 || options.volume_oid != std::to_string(oid))
            Fail("--volume-oid must be a nonzero canonical decimal object ID");
    }
    else if (!options.container_uuid.empty() || !options.volume_oid.empty())
        Fail("identity selectors require --mode snapshots");
}

int ObserveSnapshots(const ObserverOptions& options)
{
    using namespace apfsaccess::catalog;
    RequireRegularInputFile(options.image, "snapshot input");
    HeldFileSource source(options.image);
    if (!source.IsOpen()) Fail("cannot open snapshot input");
    const auto digest = HashHeldSource(source, options.image);
    auto budget = std::make_shared<ApfsReadBudget>(65536, 256ull * 1024 * 1024,
        1024 * 1024, 256ull * 1024 * 1024);
    BudgetedRandomAccessSource bounded(source, budget);
    ApfsContainerCatalog catalog;
    std::string error;
    if (!ApfsContainerCatalog::TryLoadImage(bounded, "snapshot-inventory", options.image,
            catalog, error, CatalogLoadPolicy::StrictApple))
        Fail("snapshot catalog failed: " + error);
    std::uint64_t oid = 0;
    std::from_chars(options.volume_oid.data(), options.volume_oid.data() + options.volume_oid.size(), oid);
    ResolvedMountVolume volume;
    if (!catalog.TryResolveVolume(options.container_uuid, oid, volume, error))
        Fail("snapshot volume selection failed: " + error);
    const ApfsContainerDescriptor* container = nullptr;
    const ApfsPhysicalStoreDescriptor* store = nullptr;
    for (const auto& item : catalog.Containers())
    {
        if (item.container_uuid_hex != options.container_uuid) continue;
        if (container) Fail("ambiguous snapshot container");
        container = &item;
    }
    if (!container || container->fusion || container->member_store_ids.size() != 1)
        Fail("snapshot inventory requires an exact single-store container");
    for (const auto& item : catalog.Stores())
    {
        if (item.stable_store_id != container->member_store_ids.front()) continue;
        if (store || item.container_uuid_hex != options.container_uuid)
            Fail("ambiguous snapshot store");
        store = &item;
    }
    if (!store) Fail("snapshot store is absent");
    const ApfsSnapshotScope scope{store->offset_bytes, store->size_bytes,
        options.container_uuid, volume.volume_uuid_hex, oid, container->checkpoint_xid};
    std::vector<ApfsSnapshotInfo> snapshots;
    if (!ApfsSnapshotStore::List(bounded, scope, snapshots, error))
        Fail("snapshot enumeration failed: " + error);
    if (!source.VerifyUnchanged(error)) Fail("snapshot input changed: " + error);

    JsonWriter json;
    json.BeginObject();
    json.Key("format"); json.String("apfs-access-snapshot-inventory");
    json.Key("version"); json.Integer(1);
    json.Key("readOnly"); json.Bool(true);
    json.Key("source"); WriteSource(json, "image", options.image, digest.size_bytes, "full", digest.hex);
    json.Key("containerUuid"); json.String(scope.container_uuid_hex);
    json.Key("volumeUuid"); json.String(scope.volume_uuid_hex);
    json.Key("volumeId"); json.String("apfs-vol:" + scope.container_uuid_hex + ":" + options.volume_oid);
    // Identities and nanosecond counters stay exact in JavaScript JSON consumers.
    json.Key("volumeOid"); json.String(options.volume_oid);
    json.Key("checkpointXid"); json.String(std::to_string(scope.checkpoint_xid));
    json.Key("storeOffsetBytes"); json.String(std::to_string(scope.store_offset_bytes));
    json.Key("storeSizeBytes"); json.String(std::to_string(scope.store_size_bytes));
    json.Key("snapshots"); json.BeginArray();
    for (const auto& snapshot : snapshots)
    {
        const auto& id = snapshot.identity;
        json.BeginObject();
        json.Key("xid"); json.String(std::to_string(id.snapshot_xid));
        json.Key("name"); json.String(id.name_utf8);
        json.Key("uuid");
        if (snapshot.snapshot_uuid_hex) json.String(*snapshot.snapshot_uuid_hex);
        else json.Null();
        json.Key("createTimeNs"); json.String(std::to_string(snapshot.metadata.create_time_ns));
        json.Key("superblockPhysicalBlock"); json.String(std::to_string(id.superblock_physical_block));
        json.Key("omapPhysicalBlock"); json.String(std::to_string(id.omap_physical_block));
        json.Key("omapTreePhysicalBlock"); json.String(std::to_string(id.omap_tree_physical_block));
        json.Key("rootOid"); json.String(std::to_string(id.root_oid));
        json.Key("rootPhysicalBlock"); json.String(std::to_string(id.root_physical_block));
        json.Key("extentrefPhysicalBlock"); json.String(std::to_string(id.extentref_physical_block));
        json.EndObject();
    }
    json.EndArray(); json.EndObject();
    return WriteStdoutEvidence(json.Text());
}

std::string DefaultDeviceId(const std::string& path, const std::string& fallback)
{
    const std::size_t slash = path.find_last_of("/\\");
    std::string base = slash == std::string::npos ? path : path.substr(slash + 1);
    std::string slug;
    for (char ch : base)
    {
        slug.push_back(IsSlugChar(ch) ? ch : '-');
    }
    while (!slug.empty() && slug.front() == '-')
    {
        slug.erase(slug.begin());
    }
    if (slug.empty() || !IsValidSlug(slug))
    {
        return fallback;
    }
    return slug;
}

} // namespace

#ifdef _WIN32
int ObserverUtf8Main(int argc, char** argv)
#else
int main(int argc, char** argv)
#endif
{
    if (argc <= 1)
    {
        return Usage();
    }
    const ObserverOptions options = ParseOptions(argc, argv);
    ValidateOptions(options);
    if (options.mode == "snapshots") return ObserveSnapshots(options);

    using apfsaccess::catalog::ApfsContainerCatalog;
    using apfsaccess::catalog::HeldFileSource;

    JsonWriter json;
    json.BeginObject();
    json.Key("format");
    json.String(kFormat);
    json.Key("version");
    json.Integer(kVersion);
    json.Key("topologyMetadataVersion");
    json.Integer(1);
    json.Key("observerId");
    json.String(kObserverId);
    json.Key("observerVersion");
    json.String(kObserverVersion);
    json.Key("mode");
    json.String(options.mode);
    json.Key("profile");
    json.String(options.profile);
    json.Key("synthetic");
    json.Bool(false);

    const std::string primary_path = !options.image.empty()
        ? options.image
        : options.device;
    const std::string disk_id = options.device_id.empty()
        ? DefaultDeviceId(primary_path, "observed")
        : options.device_id;

    if (!options.device.empty())
    {
#ifdef _WIN32
        apfsaccess::rw::BlockDevice device(ToWide(options.device));
        ApfsContainerCatalog catalog;
        std::wstring werror;
        if (!ApfsContainerCatalog::TryLoadDevice(device, catalog, werror,
                apfsaccess::catalog::CatalogLoadPolicy::AppleListing))
        {
            std::string narrow;
            for (wchar_t ch : werror)
            {
                narrow.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
            }
            Fail("device catalog failed: " + narrow);
        }
        const std::uint64_t size = device.GetGeometry().total_bytes;
        json.Key("source");
        WriteSource(json, "device", options.device, size, "none", "");
        json.Key("secondarySources");
        json.BeginArray();
        json.EndArray();
        json.Key("topology");
        WriteTopology(json, catalog, disk_id, options.device, size, catalog.DiskGuid());
#else
        Fail("--device requires a Windows observer build");
#endif
    }
    else
    {
        // The file is checked again afterwards, so that one that changed meanwhile is noticed.
        RequireRegularInputFile(primary_path, "primary input");
        HeldFileSource primary_source(primary_path);
        if (!primary_source.IsOpen())
        {
            Fail("cannot open observer input: " + primary_path);
        }
        // The app looks at a drive again and again; it needs the volume list, not a digest of
        // the whole image (minutes on a large one).
        const std::uint64_t size = primary_source.SizeBytes();
        ApfsContainerCatalog primary_catalog;
        std::string error;
        if (!ApfsContainerCatalog::TryLoadImage(
                primary_source, disk_id, primary_path, primary_catalog, error,
                apfsaccess::catalog::CatalogLoadPolicy::AppleListing))
        {
            Fail("primary input catalog failed: " + error);
        }
        if (!primary_source.VerifyUnchanged(error))
        {
            Fail("primary input changed during observation: " + error);
        }
        json.Key("source");
        WriteSource(json, "image", primary_path, size, "none", "");
        json.Key("secondarySources");
        json.BeginArray();
        json.EndArray();
        json.Key("topology");
        WriteTopology(json, primary_catalog, disk_id, primary_path,
            size, primary_catalog.DiskGuid());
    }
    json.EndObject();
    return WriteStdoutEvidence(json.Text());
}

#ifdef _WIN32
int wmain(int argc, wchar_t** argv)
{
    std::vector<std::string> arguments;
    arguments.reserve(static_cast<std::size_t>(argc));
    for (int index = 0; index < argc; ++index) arguments.push_back(ToUtf8(argv[index]));
    std::vector<char*> utf8_argv;
    utf8_argv.reserve(arguments.size() + 1);
    for (auto& argument : arguments) utf8_argv.push_back(argument.data());
    utf8_argv.push_back(nullptr);
    return ObserverUtf8Main(argc, utf8_argv.data());
}
#endif
