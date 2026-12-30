// Everyday life of an encrypted image that came from another PC: change files, fill it up, lose power,
// change the password. The image was formatted and encrypted by 1.0.7; it still holds states from
// before that.
#include "EncryptedTestImage.h"

#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <functional>
#include <iostream>
#include <map>
#include <random>

namespace c = apfsaccess::catalog;
namespace fs = std::filesystem;
using Runtime = c::EncryptedImageRuntime;
using Kind = c::EncryptedMutationKind;

namespace
{
int failures = 0;
std::string error; // the reason of the last refusal
bool Check(bool ok, const std::string& what)
{
    if (!ok) { ++failures; std::cout << "FAIL " << what << ": " << error << std::endl; }
    return ok;
}

struct Image
{
    struct File { std::uint64_t inode = 0; std::vector<std::byte> data; };
    fs::path path;
    std::unique_ptr<Runtime> runtime;
    std::map<std::string, File> files; // what must be in the root folder
    std::mt19937 random{1};
    std::string password{OldPassword};
    apfsaccess::rw::AppleCheckpointStageHook hook; // stops a change half way

    bool Open()
    {
        runtime.reset();
        Runtime::Options options;
        options.image = {path.wstring(), 0, ImageBytes, 1024, c::KeybagLength::IncludesHeader};
        runtime = Runtime::Open(options, error);
        c::PasswordUnlockBudget budget;
        return runtime && runtime->Unlock(Password(password), budget, error);
    }
    std::uint64_t Free() const { return runtime->CachedStatus().free_bytes; }
    std::uint64_t Apply(Kind kind, const std::string& name, const std::string& to = {})
    {
        c::EncryptedMutationRequest request;
        request.kind = kind;
        request.parent = 2;
        request.name = name;
        if (kind != Kind::Create) request.inode = files[name].inode;
        if (kind == Kind::Rename) { request.destination_parent = 2; request.destination_name = to; }
        std::uint64_t inode = 0;
        return runtime->Apply(request, inode, error, hook) ? inode ? inode : 1 : 0;
    }
    std::vector<std::byte> Data(std::size_t size)
    {
        std::vector<std::byte> data(size);
        for (auto& byte : data) byte = static_cast<std::byte>(random());
        return data;
    }
    // Creates the file if needed and writes from `at` on; `files` keeps what was acknowledged.
    bool Write(const std::string& name, std::size_t size, std::size_t at = 0)
    {
        const auto data = Data(size);
        if (!files.contains(name)) {
            const auto inode = Apply(Kind::Create, name);
            if (!inode) return false;
            files[name].inode = inode;
        }
        auto& file = files[name];
        std::size_t done = 0;
        const bool ok = runtime->Write(file.inode, at, data, done, error, hook);
        if (done) {
            file.data.resize((std::max)(file.data.size(), at + done));
            std::copy_n(data.begin(), done, file.data.begin() + static_cast<std::ptrdiff_t>(at));
        }
        return ok;
    }
    bool Append(const std::string& name, std::size_t size)
    { return Write(name, size, files.contains(name) ? files[name].data.size() : 0); }
    bool Resize(const std::string& name, std::size_t size)
    {
        c::EncryptedMutationRequest request;
        request.kind = Kind::Resize; request.inode = files[name].inode; request.size = size;
        std::uint64_t inode = 0;
        if (!runtime->Apply(request, inode, error, hook)) return false;
        files[name].data.resize(size);
        return true;
    }
    bool Rename(const std::string& name, const std::string& to)
    {
        if (!Apply(Kind::Rename, name, to)) return false;
        files[to] = std::move(files[name]);
        return files.erase(name) == 1;
    }
    bool Delete(const std::string& name) { return Apply(Kind::Unlink, name) && files.erase(name) == 1; }

    bool Same(const std::string& when)
    {
        c::EncryptedReadError status{};
        const auto view = runtime->OpenReadView(status);
        if (!Check(static_cast<bool>(view), when + ": open for reading")) return false;
        std::vector<c::EncryptedDirectoryEntry> listed;
        bool ok = Check(view->ListDirectory(2, listed) == c::EncryptedReadError::None, when + ": list");
        std::erase_if(listed, [](const auto& entry) { return entry.name_utf8 == "first"; }); // written by 1.0.7
        ok &= Check(listed.size() == files.size(), when + ": " + std::to_string(listed.size()) + " files listed");
        for (const auto& [name, file] : files)
            for (std::size_t at = 0; at < file.data.size(); at += 65536)
            {
                std::vector<std::byte> read;
                const auto size = (std::min)(file.data.size() - at, std::size_t{65536});
                if (!Check(view->ReadFile(file.inode, at, size, read) == c::EncryptedReadError::None &&
                    std::equal(read.begin(), read.end(), file.data.begin() + at, file.data.begin() + at + size),
                    when + ": " + name + " at " + std::to_string(at))) { ok = false; break; }
            }
        return ok;
    }
};

using Clock = std::chrono::steady_clock;
double Seconds(Clock::time_point since) { return std::chrono::duration<double>(Clock::now() - since).count(); }

bool Start(Image& image, const fs::path& folder, const char* name)
{
    image.path = folder / name;
    return Check(Unpack(image.path), "unpack") && Check(image.Open(), "unlock") &&
        Check(image.runtime->CanChange(error), "can be changed");
}

void Everyday(const fs::path& folder)
{
    Image image;
    if (!Start(image, folder, "everyday.img")) return;
    for (int i = 0; i < 6; ++i)
        if (!Check(image.Write("file " + std::to_string(i), 1 + image.random() % 20'000), "write a file")) return;
    Check(image.Write("big", 130'000), "write a big file");
    Check(image.Rename("file 1", "new name"), "rename");
    Check(image.Delete("file 2"), "delete");
    image.Same("before closing");
    // Anything, many times: the image is far too small for this without using freed blocks again.
    std::uint64_t written = 0;
    for (int i = 0; i < 400 && !failures; ++i) {
        const auto name = "r" + std::to_string(image.random() % 12);
        auto& random = image.random;
        const bool known = image.files.contains(name);
        const auto size = known ? image.files[name].data.size() : 0;
        const auto what = random() % 8;
        if (!known || what < 4) {
            const std::size_t bytes = 1 + random() % (random() % 4 ? 30'000 : 2'500'000);
            written += bytes;
            Check(image.Write(name, bytes, size ? random() % size : 0), "write " + name);
        }
        else if (what == 4) Check(image.Resize(name, size ? random() % size : 0), "shorten " + name);
        else if (what == 5) Check(image.Resize(name, size + random() % 100'000), "lengthen " + name);
        else if (what == 6) Check(image.Rename(name, name + "x") && image.Rename(name + "x", name), "rename " + name);
        else Check(image.Delete(name), "delete " + name);
        if (i % 50 == 49) {
            image.Same("round " + std::to_string(i));
            if (i % 100 == 99 && !Check(image.Open(), "open again")) return;
        }
    }
    image.Same("at the end");
    std::cout << "random changes wrote " << (written >> 20) << " MB into a 64 MB image\n";
}

void Space(const fs::path& folder)
{
    Image image;
    if (!Start(image, folder, "space.img") || !Check(image.Write("small", 10), "write")) return;
    const auto before = image.Free();
    Check(image.Write("three", 3 << 20), "write 3 MB");
    Check(image.Write("small", 10), "write again"); // now the blocks replaced by the change before are free
    const auto used = before - image.Free();
    std::cout << "3 MB used " << used << " bytes\n";
    Check(used < (3 << 20) + 100'000, "3 MB take 3 MB");
    Check(image.Delete("three") && image.Write("small", 10) && image.Write("small", 10), "delete it");
    Check(image.Free() + 100'000 > before, "the space comes back");

    int count = 0;
    while (image.Write("fill " + std::to_string(count), 5 << 20) && count < 20) ++count;
    Check(error == c::EncryptedImageFull, "a full image says so");
    Check(image.runtime->CachedStatus().phase == c::EncryptedImagePhase::Ready, "a full image stays usable");
    while (image.Append("fill last", 4096)) {}
    Check(error == c::EncryptedImageFull, "a full image says so again");
    std::cout << "full with " << (image.Free() >> 10) << " KB left\n";
    Check(image.Free() < 400'000, "little is left over");
    image.Same("full");
    Check(image.runtime->CanChange(error), "a full image can still be changed");
    if (!Check(image.Open(), "open the full image")) return;
    for (int i = 0; i < count; ++i) Check(image.Delete("fill " + std::to_string(i)), "delete from a full image");
    Check(image.Write("after", 20 << 20), "write after deleting");
    image.Same("after deleting");
}

void OpenFile(const fs::path& folder)
{
    Image image;
    if (!Start(image, folder, "open.img") || !Check(image.Write("open", 300'000), "write")) return;
    const auto kept = image.files["open"];
    auto open = image.runtime->RetainReadInode(kept.inode, error);
    if (!Check(open && image.Delete("open"), "delete an open file")) return;
    const auto read_open = [&](std::vector<std::byte>& read) {
        c::EncryptedReadError status{};
        const auto view = image.runtime->OpenReadView(*open, status);
        if (!view) return false;
        read.clear();
        for (std::vector<std::byte> piece; read.size() < kept.data.size(); read.insert(read.end(), piece.begin(), piece.end()))
            if (view->ReadFile(kept.inode, read.size(), (std::min<std::size_t>)(65536, kept.data.size() - read.size()), piece) !=
                c::EncryptedReadError::None) return false;
        return true;
    };
    std::vector<std::byte> read;
    Check(image.Write("other", 700'000) && read_open(read) && read == kept.data, "a deleted open file keeps its data");
    // Room for new data goes before that, but it never turns into other data.
    int kept_for = 0;
    while (image.Append("fill", 1 << 20)) {
        if (!read_open(read)) continue;
        ++kept_for;
        Check(read == kept.data, "never other data in a deleted open file");
    }
    Check(error == c::EncryptedImageFull, "fill with an open file");
    std::cout << "a deleted open file was readable for " << kept_for << " more changes\n";
    image.Same("with an open file");
}

std::vector<char> Load(const fs::path& path)
{
    std::vector<char> bytes(ImageBytes);
    std::ifstream(path, std::ios::binary).read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return bytes;
}
void PowerLoss(const fs::path& folder)
{
    Image image;
    if (!Start(image, folder, "power.img")) return;
    for (int i = 0; i < 4; ++i) Check(image.Write("p" + std::to_string(i), 50'000), "write");
    // Each of them is one checkpoint, so that any part of its blocks can be missing after a power cut.
    const std::array<std::function<bool()>, 5> changes{
        [&] { return image.Write("p0", 200'000, 10'000); }, [&] {
            const auto inode = image.Apply(Kind::Create, "new");
            if (inode) image.files["new"].inode = inode;
            return inode != 0;
        },
        [&] { return image.Rename("p1", "renamed"); }, [&] { return image.Delete("p2"); },
        [&] { return image.Resize("p3", 60'000); }};
    int stops = 0;
    for (std::size_t change = 0; change < changes.size(); ++change)
        for (int stage = 0; stage < 4; ++stage) {
            const auto label = "change " + std::to_string(change) + " stopped at stage " + std::to_string(stage);
            image.runtime.reset();
            const auto old_bytes = Load(image.path);
            if (!Check(image.Open(), label + ": open")) return;
            const auto old_files = image.files;
            int seen = 0;
            image.hook = [&](std::string_view) { return seen++ != stage; };
            Check(!changes[change](), label + ": reported");
            Check(image.runtime->CachedStatus().phase == c::EncryptedImagePhase::Failed, label + ": nothing more is written");
            image.hook = {}; ++stops;
            if (!Check(image.Open(), label + ": open afterwards")) return;
            image.files = old_files;
            if (stage < 3) image.Same(label);
            // The same change again, whole; then a copy that got only some of its blocks.
            image.runtime.reset();
            std::ofstream(image.path, std::ios::binary).write(old_bytes.data(), static_cast<std::streamsize>(old_bytes.size()));
            if (!Check(image.Open() && changes[change](), label + ": the change itself")) return;
            image.Same(label + ", then done");
            image.runtime.reset();
            const auto new_bytes = Load(image.path);
            auto torn = old_bytes;
            for (std::size_t at = 0; at < torn.size(); at += 4096)
                if (std::memcmp(&torn[at], &new_bytes[at], 4096) && std::memcmp(&new_bytes[at + 32], "NXSB", 4) && image.random() % 2)
                    std::memcpy(&torn[at], &new_bytes[at], 4096);
            Image half;
            half.path = folder / "torn.img"; half.files = old_files;
            std::ofstream(half.path, std::ios::binary).write(torn.data(), static_cast<std::streamsize>(torn.size()));
            if (!Check(half.Open(), label + ": torn")) return;
            half.Same(label + ", torn");
            Check(half.Write("again", 9'000), label + ": write after it");
            half.Same(label + ", written after it");
            half.runtime.reset();
            std::ofstream(image.path, std::ios::binary).write(old_bytes.data(), static_cast<std::streamsize>(old_bytes.size()));
            image.files = old_files;
        }
    std::cout << stops << " interrupted changes\n";
}

void PasswordChange(const fs::path& folder)
{
    Image image;
    if (!Start(image, folder, "password.img") || !Check(image.Write("kept", 40'000), "write")) return;
    const auto change = [&](std::string_view from, std::string_view to, const apfsaccess::rw::AppleCheckpointStageHook& hook = {}) {
        c::PasswordUnlockBudget budget;
        return image.runtime->ChangePassword(Password(from), Password(to), budget, error, hook);
    };
    Check(!change("wrong", "second"), "a wrong password changes nothing");
    Check(image.runtime->CachedStatus().phase == c::EncryptedImagePhase::Ready, "still open");
    for (int stage = 0; stage < 3; ++stage) {
        int seen = 0;
        Check(!change(OldPassword, "second", [&](std::string_view) { return seen++ != stage; }), "stopped password change");
        if (!Check(image.Open(), "the old password still opens")) return;
    }
    if (!Check(change(OldPassword, "second"), "change the password")) return;
    Check(!image.Open(), "the old password is refused");
    image.password = "second";
    if (!Check(image.Open(), "the new password opens")) return;
    image.Same("after the password change");
    Check(image.Write("later", 70'000), "write after the password change");
    if (!Check(change("second", "third"), "change it again")) return;
    image.password = "third";
    if (Check(image.Open(), "the third password opens")) image.Same("after the second password change");
}

void Speed(const fs::path& folder)
{
    Image image;
    if (!Start(image, folder, "speed.img")) return;
    auto start = Clock::now();
    Check(image.Write("big", 20 << 20), "write 20 MB");
    std::cout << "20 MB: " << Seconds(start) << " s\n";
    start = Clock::now();
    for (int i = 0; i < 200; ++i) if (!Check(image.Write("s" + std::to_string(i), 1000), "small file")) return;
    std::cout << "200 small files: " << Seconds(start) << " s\n";
    image.Same("speed");
}
}

// Without an argument everything runs; with a folder the images stay there for other programs to check.
int wmain(int argc, wchar_t** argv)
{
    const auto root = argc > 1 ? fs::path(argv[1]) : fs::temp_directory_path() / ("ee-" + std::to_string(std::random_device{}()));
    fs::create_directories(root);
    const std::pair<const char*, void (*)(const fs::path&)> parts[]{{"everyday", Everyday}, {"space", Space},
        {"open file", OpenFile}, {"power loss", PowerLoss}, {"password", PasswordChange}, {"speed", Speed}};
    for (const auto& [name, run] : parts) {
        if (argc > 2 && fs::path(argv[2]).string() != name) continue;
        const auto start = Clock::now();
        run(root);
        std::cout << name << ": " << Seconds(start) << " s" << std::endl;
    }
    std::error_code ignored;
    if (argc < 2) fs::remove_all(root, ignored);
    std::cout << (failures ? "failed\n" : "PASS\n");
    return failures != 0;
}
