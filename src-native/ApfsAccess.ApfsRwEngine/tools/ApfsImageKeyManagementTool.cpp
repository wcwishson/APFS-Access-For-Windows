// Changes the password of an encrypted image. The old and the new password come through standard
// input; what happened is written to the receipt file.
#include "MaintenanceCredentialTransport.h"
#include "KeyManagementProcessLease.h"
#include <map>
#include <sstream>

using namespace apfsaccess;
namespace
{
std::uint64_t Number(const std::wstring& value)
{
    if (value.empty() || value.size() > 19 || value.find_first_not_of(L"0123456789") != value.npos)
        throw std::runtime_error("KeyToolNumberInvalid");
    return std::stoull(value);
}
std::string Ascii(const std::wstring& value)
{
    std::string text;
    for (const auto c : value) {
        if (c < 32 || c > 126) throw std::runtime_error("KeyToolTextInvalid");
        text.push_back(static_cast<char>(c));
    }
    return text;
}
void Change(const std::map<std::wstring, std::wstring>& arguments, transport::KeyManagementProcessLease& supervisor, std::ostream& receipt)
{
    const auto get = [&](const wchar_t* name) { return arguments.at(name); };
    const auto require = [](bool ok, const std::string& reason) { if (!ok) throw std::runtime_error(reason); };
    auto passwords = transport::ReceiveCredentials(GetStdHandle(STD_INPUT_HANDLE), 2, std::chrono::seconds(5), supervisor.cancelled);
    require(static_cast<bool>(passwords), "KeyToolPasswordsMissing");
    auto& [old_password, new_password] = passwords.credentials;
    catalog::EncryptedImageRuntime::Options options;
    options.image.path = get(L"--image"); options.image.offset = Number(get(L"--store-offset"));
    options.image.bytes = Number(get(L"--store-size")); options.image.volume_oid = Number(get(L"--volume-oid"));
    options.image.keybag_length = get(L"--bag-length") == L"entries-only" ? catalog::KeybagLength::EntriesOnly : catalog::KeybagLength::IncludesHeader;
    options.recovery_directory = get(L"--recovery-directory");
    std::string error;
    const auto image = catalog::EncryptedImageRuntime::Open(options, error);
    require(static_cast<bool>(image), error);
    struct Attached {
        transport::KeyManagementProcessLease& supervisor;
        ~Attached() { supervisor.Attach(nullptr); }
    } attached{supervisor};
    supervisor.Attach(image.get());
    require(image->SourceIdentity() == Ascii(get(L"--source-id")) && image->ContainerUuid() == Ascii(get(L"--container-uuid")) &&
        image->VolumeUuid() == Ascii(get(L"--volume-uuid")) && image->CachedStatus().checkpoint_xid == Number(get(L"--checkpoint-xid")),
        "KeyToolImageChanged");
    const auto unlock = [&](const crypto::SecureBytes& password) {
        catalog::PasswordUnlockBudget attempts;
        require(image->Unlock(password, attempts, error), error);
    };
    unlock(old_password);
    catalog::PasswordUnlockBudget attempts;
    require(image->ChangePassword(old_password, new_password, attempts, error), error);
    unlock(new_password);
    const auto now = image->UnlockedSelection();
    require(now.has_value(), "KeyToolImageClosed");
    receipt << "\"changed\":true,\"checkpointXid\":" << now->checkpoint_xid
        << ",\"containerBagOid\":" << now->container_bag.oid << ",\"containerBagXid\":" << now->container_bag.xid
        << ",\"volumeBagOid\":" << now->volume_bag.oid << ",\"volumeBagXid\":" << now->volume_bag.xid;
}
}
int wmain(int argc, wchar_t** argv)
{
    try {
        std::map<std::wstring, std::wstring> arguments;
        for (int i = 1; i + 1 < argc; i += 2) arguments[argv[i]] = argv[i + 1];
        transport::KeyManagementProcessLease supervisor(static_cast<DWORD>(Number(arguments.at(L"--parent-pid"))),
            arguments.at(L"--lifetime-file"), arguments.at(L"--startup-gate-file"),
            Ascii(arguments.at(L"--startup-gate-token")), arguments.at(L"--receipt-file"));
        FILETIME created{}, ignored{};
        GetProcessTimes(GetCurrentProcess(), &created, &ignored, &ignored, &ignored);
        std::ostringstream receipt;
        receipt << "{\"hostPid\":" << GetCurrentProcessId() << ",\"hostCreationTimeFileTimeUtc\":"
            << ((std::uint64_t{created.dwHighDateTime} << 32) | created.dwLowDateTime) << ',';
        int code = 0;
        try { Change(arguments, supervisor, receipt); }
        catch (const std::exception& ex) { receipt << "\"changed\":false,\"reason\":\"" << ex.what() << '"'; code = 1; } // Reasons are plain names.
        supervisor.Receipt(receipt.str() + "}\n");
        return code;
    }
    catch (...) { return 2; }
}
