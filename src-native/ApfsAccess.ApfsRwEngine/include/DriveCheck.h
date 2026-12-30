#pragma once
#include "RandomAccessSource.h"
#include <functional>
#include <optional>
#include <string>
#include <vector>

// Checks a whole APFS container without writing a byte: every metadata block, every file and
// folder record, and the list of free space against everything that is really used.
// Nothing is repaired. Encrypted volumes are checked as far as that works without a password.
namespace apfsaccess::rw
{
struct DriveCheckProgress
{
    const char* stage; // "container", "files", "space", "contents"
    const std::string* volume; // null outside a volume
    std::uint64_t done, total;
};
struct DriveCheckOptions
{
    bool read_files = false; // Also read every byte of every file.
    std::function<bool()> cancelled; // Asked often, from two threads.
    std::function<void(const DriveCheckProgress&)> progress; // At most four times a second.
    std::size_t extent_table = 24'000'000; // Entries (24 bytes) held at once; more take extra passes.
};
struct DriveCheckProblem
{
    std::string code;
    bool error = true; // False: a warning, nothing is at risk.
    std::optional<std::string> volume, path;
    std::string text;
};
enum class DriveCheckOutcome { Clean, Problems, Incomplete };
struct DriveCheckReport
{
    DriveCheckOutcome outcome = DriveCheckOutcome::Incomplete; // Warnings alone are still "clean".
    std::string error; // "Code: sentence", only when incomplete
    std::uint64_t volumes = 0, files = 0, folders = 0, file_bytes = 0, metadata_blocks = 0;
    std::vector<DriveCheckProblem> problems; // The first 200.
    std::uint64_t problem_count = 0;
    [[nodiscard]] bool Found(std::string_view code) const
    { for (const auto& p : problems) if (p.code == code) return true; return false; }
};
// `container` starts at the container's first block. Its Read must allow two threads at once.
DriveCheckReport CheckDrive(const catalog::RandomAccessSource& container, const DriveCheckOptions&);
}
