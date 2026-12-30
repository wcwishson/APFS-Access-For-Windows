#pragma once
#include "ApfsFormat.h"
#include <memory>
#include <span>
#include <string>
#include <vector>

// Erases a whole drive as APFS: a GUID partition table with the EFI partition
// Disk Utility makes and one APFS container holding one or more empty volumes.
// Metadata only, so it takes seconds at any size. Old file contents stay on the
// drive until they are overwritten.
//
// Order of the writes, each step flushed before the next:
//   1. the old partition tables at both ends are cleared; no file of the old
//      drive has been touched before this,
//   2. the EFI file system and the new container are written and read back, the
//      container's first block last,
//   3. the new tables follow, backup first, and the protective boot record that
//      makes them count comes last.
// A drive interrupted at any point is therefore the old one, an empty drive, or
// the finished new one. An empty drive is simply erased again; there is no journal.
namespace apfsaccess::rw
{
// The whole drive, held so that nobody else can write to it until it is closed.
class DriveEraseTarget : public catalog::RandomAccessSource
{
public:
    // Names this very drive; the preview is only valid for it.
    virtual std::string Identity() const = 0;
    virtual std::uint32_t SectorBytes() const = 0;
    virtual bool Current() const = 0;
    virtual bool Write(std::uint64_t offset, std::span<const std::byte>) = 0;
    virtual bool Flush() = 0;
    virtual bool AnnounceNewTable() = 0;
};
struct FreshVolume
{
    std::string name_utf8;
    bool case_sensitive = false;
    std::string uuid_hex; // Chosen by the erase.
};
struct FreshContainer
{
    std::uint64_t block_count = 0; // of 4096 bytes
    std::string uuid_hex;
    std::vector<FreshVolume> volumes;
    std::uint64_t created_ns = 0;
};
struct DriveWrite
{
    std::uint64_t offset = 0;
    std::vector<std::byte> bytes;
};
// Every block of an empty container that must be written, in ascending order except block
// zero, which comes last: until it is written there is no container.
bool BuildFreshContainer(const FreshContainer&, std::vector<DriveWrite>& writes, std::string& error);

struct DriveEraseRequest
{
    std::vector<FreshVolume> volumes; // They share the space of the drive.
};
struct DrivePartition
{
    std::uint64_t offset = 0, bytes = 0;
    std::string type, name_utf8; // type: "apfs", "efi", "windows", "linux", "mac", "other"
};
struct DriveErasePreview
{
    std::string error; // Empty when the drive can be erased.
    std::vector<DrivePartition> partitions; // What the drive holds now, as far as its table tells.
    std::uint64_t container_bytes = 0, expires_unix = 0;
    std::string confirm;
};
struct DriveEraseResult
{
    bool erased = false;
    bool changed = false; // The old contents are gone even when `erased` is false.
    bool announced = false; // False: unplug the drive and plug it in again.
    std::string error;
    FreshContainer container; // As written, with the new identifiers.
    std::uint64_t container_offset = 0;
};
DriveErasePreview PrepareDriveErase(const DriveEraseTarget&, const DriveEraseRequest&, std::uint64_t now_unix);
DriveEraseResult ApplyDriveErase(DriveEraseTarget&, const DriveEraseRequest&, std::string_view confirm, std::uint64_t now_unix);

// What the caller saw of the drive before it asked; every field must still match.
struct DriveEraseSelection
{
    std::wstring device, instance; // "\\.\PhysicalDriveN"; the instance may be empty
    std::uint32_t bus_type = 0;
    std::string vendor, product, serial;
    std::uint64_t size_bytes = 0;
};
// Refuses the disks Windows and the app run from. `take_volumes` also locks and
// dismounts every Windows volume on the drive, and fails while a program uses one.
std::unique_ptr<DriveEraseTarget> OpenDriveForErase(const DriveEraseSelection&, bool take_volumes, std::string& error);
}
