// Checks an APFS drive or image and repairs nothing. The drive is opened for reading only.
//
// DriveCheck --device \\.\PhysicalDriveN --offset BYTES --size BYTES [--files]
// DriveCheck --image FILE [--offset BYTES --size BYTES] [--files]
//   --files also reads every byte of every file.
// JSON lines on stdout: "progress" lines, at most four a second, then one "result" line.
// Exit 0: clean (warnings may be listed); 1: problems found; 2: bad options; 3: could not finish.
// Closing the pipe on stdin, or Ctrl+C, stops the check within a second.
#include "Arguments.h"
#include "ApfsFormat.h"
#include "DriveCheck.h"
#include <atomic>
#include <iostream>
#include <map>
#include <set>
#include <thread>

namespace {
using namespace apfsaccess;
using namespace apfsaccess::rw;
using Bytes = std::vector<std::byte>;
std::atomic<bool> cancelled{false};
BOOL WINAPI OnBreak(DWORD) { cancelled = true; Sleep(2000); return TRUE; } // Time for the last line.

struct Handle { HANDLE h = INVALID_HANDLE_VALUE; ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); } };
class DriveSource final : public catalog::RandomAccessSource
{
public:
    DriveSource(const std::wstring& path) { file_.h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr); }
    bool Open() const { return file_.h != INVALID_HANDLE_VALUE; }
    std::uint64_t FileBytes() const { LARGE_INTEGER n{}; return GetFileSizeEx(file_.h, &n) ? static_cast<std::uint64_t>(n.QuadPart) : 0; }
    void Limit(std::uint64_t offset, std::uint64_t size) { offset_ = offset; size_ = size; }
    std::uint64_t SizeBytes() const override { return size_; }
    bool Read(std::uint64_t at, std::size_t count, Bytes& out) const override // Any thread; gives up at once when cancelled.
    {
        if (at > size_ || count > size_ - at || count > (1u << 30)) return false;
        const Handle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)}; if (!event.h) return false;
        const auto begin = offset_ + at, from = begin / 4096 * 4096, end = (begin + count + 4095) / 4096 * 4096; const bool whole = from == begin && end == begin + count; // Drives want whole sectors.
        Bytes wide; auto& target = whole ? out : wide; target.resize(static_cast<std::size_t>(end - from));
        OVERLAPPED io{}; io.Offset = static_cast<DWORD>(from); io.OffsetHigh = static_cast<DWORD>(from >> 32); io.hEvent = event.h; DWORD got = 0;
        if (!ReadFile(file_.h, target.data(), static_cast<DWORD>(target.size()), nullptr, &io) && GetLastError() != ERROR_IO_PENDING) return false;
        while (WaitForSingleObject(event.h, 100) == WAIT_TIMEOUT) if (cancelled) CancelIoEx(file_.h, &io);
        if (!GetOverlappedResult(file_.h, &io, &got, TRUE) || got < begin - from + count) return false;
        if (!whole) out.assign(wide.begin() + (begin - from), wide.begin() + (begin - from) + count);
        return true;
    }
private:
    Handle file_; std::uint64_t offset_ = 0, size_ = 0;
};
std::string Json(std::string_view value)
{
    std::string out = "\""; constexpr char hex[] = "0123456789abcdef";
    for (const unsigned char c : value) {
        if (c == '"' || c == '\\') { out += '\\'; out += static_cast<char>(c); }
        else if (c < 32) { out += "\\u00"; out += hex[c >> 4]; out += hex[c & 15]; }
        else out += static_cast<char>(c);
    }
    return out + '"';
}
std::string Json(const std::optional<std::string>& value) { return value ? Json(std::string_view(*value)) : "null"; }
std::string Json(std::uint64_t value) { return std::to_string(value); }
void Line(const std::string& text) // The reader is gone: nobody wants the result.
{
    const auto line = text + '\n'; DWORD done = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line.data(), static_cast<DWORD>(line.size()), &done, nullptr)) cancelled = true;
}
std::string ResultLine(const DriveCheckReport& r)
{
    const bool finished = r.outcome != DriveCheckOutcome::Incomplete;
    auto out = std::string("{\"type\":\"result\",\"schemaVersion\":1,\"operation\":\"drive-check\",\"success\":") + (finished ? "true" : "false") + ",\"outcome\":\"" +
        (r.outcome == DriveCheckOutcome::Clean ? "clean" : finished ? "problems" : "incomplete") + "\",\"error\":" + (finished ? "null" : Json(std::string_view(r.error))) +
        ",\"checked\":{\"volumes\":" + Json(r.volumes) + ",\"files\":" + Json(r.files) + ",\"folders\":" + Json(r.folders) + ",\"fileBytes\":" + Json(r.file_bytes) + ",\"metadataBlocks\":" + Json(r.metadata_blocks) + "},\"problems\":[";
    for (const auto& p : r.problems)
        out += std::string(&p == r.problems.data() ? "" : ",") + "{\"code\":" + Json(std::string_view(p.code)) + ",\"severity\":\"" + (p.error ? "error" : "warning") + "\",\"volume\":" + Json(p.volume) + ",\"path\":" + Json(p.path) + ",\"text\":" + Json(std::string_view(p.text)) + '}';
    return out + "],\"problemCount\":" + Json(r.problem_count) + '}';
}
}
int wmain(int argc, wchar_t** argv)
{
    using namespace volume_image_cli; DriveCheckReport report; DriveCheckOptions options; int code = 2;
    try {
        std::map<std::wstring, std::wstring> args;
        for (int i = 1; i < argc; ++i) {
            const std::wstring key = argv[i]; if (key == L"--files" && !options.read_files) { options.read_files = true; continue; }
            if ((key != L"--device" && key != L"--image" && key != L"--offset" && key != L"--size") || ++i >= argc || !args.emplace(key, argv[i]).second) throw std::runtime_error("OptionInvalid: Unknown, repeated or unfinished option.");
        }
        const bool device = args.contains(L"--device"), range = args.contains(L"--offset");
        if (device == args.contains(L"--image") || range != args.contains(L"--size") || (device && !range)) throw std::runtime_error("OptionMissing: Name one drive with offset and size, or one image.");
        const auto path = args.at(device ? L"--device" : L"--image"); std::uint64_t offset = range ? Number(args.at(L"--offset")) : 0, size = range ? Number(args.at(L"--size")) : 0;
        if (device && !path.starts_with(L"\\\\.\\")) throw std::runtime_error("OptionInvalid: This is not the name of a drive.");
        if (offset % 512 || size > ~0ull - offset) throw std::runtime_error("OptionInvalid: The offset is invalid.");
        code = 3; DriveSource source(path); if (!source.Open()) throw std::runtime_error(GetLastError() == ERROR_ACCESS_DENIED ? "AccessDenied: Windows does not allow this program to read the drive." : "OpenFailed: The drive or image cannot be opened.");
        if (!device) {
            const auto all = source.FileBytes(); if (!range) size = all; if (offset > all || size > all - offset) throw std::runtime_error("OptionInvalid: The image is smaller than that.");
            source.Limit(0, all); Bytes head;
            if (!range && !(source.Read(0, 4096, head) && catalog::ReadU32LE(head, 32) == catalog::kNxsbMagic)) // A whole drive: take its APFS partition.
                if (const auto table = catalog::ParseGpt(source, 0, all)) for (const auto& p : table->partitions) if (p.type_guid == "7c3457ef-0000-11aa-aa11-00306543ecac") { offset = p.start_bytes; size = p.size_bytes; break; }
        }
        source.Limit(offset, size); SetConsoleCtrlHandler(OnBreak, TRUE);
        if (const auto in = GetStdHandle(STD_INPUT_HANDLE); GetFileType(in) == FILE_TYPE_PIPE)
            std::thread([in] { char c; DWORD n; while (ReadFile(in, &c, 1, &n, nullptr) && n) {} cancelled = true; }).detach();
        options.cancelled = [] { return cancelled.load(); };
        options.progress = [](const DriveCheckProgress& p) { Line(std::string("{\"type\":\"progress\",\"stage\":\"") + p.stage + "\",\"volume\":" + (p.volume ? Json(std::string_view(*p.volume)) : "null") + ",\"done\":" + Json(p.done) + ",\"total\":" + Json(p.total) + '}'); };
        report = CheckDrive(source, options);
        code = report.outcome == DriveCheckOutcome::Clean ? 0 : report.outcome == DriveCheckOutcome::Problems ? 1 : 3;
    } catch (const std::exception& e) { report.error = e.what(); if (report.error.find(": ") == std::string::npos) report.error = "OptionInvalid: " + report.error + '.'; }
    Line(ResultLine(report)); std::cout.flush();
    ExitProcess(static_cast<UINT>(code)); // The thread that waits on stdin is still there.
}
