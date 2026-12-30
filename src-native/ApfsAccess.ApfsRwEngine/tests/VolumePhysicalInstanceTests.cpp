#include "../src/VolumePhysicalHostDisks.h"
#include <iostream>
#include <stdexcept>

using namespace apfsaccess::rw::physical_instance;
namespace {
unsigned checks = 0;
void Check(bool value) { ++checks; if (!value) throw std::runtime_error("selected instance admission control failed"); }
}
int wmain(int argc, wchar_t** argv)
{
    try {
        if (argc == 3 && std::wstring_view(argv[1]) == L"--metadata") {
            std::wstring instance;
            if (!Selected(argv[2], instance)) { std::cerr << "SelectedWmiAssociationUnavailable\n"; return 1; }
            std::wcout << instance << L'\n'; return 0;
        }
        Check(argc == 1);
        const std::wstring selected = L"\\\\.\\PhysicalDrive42", pnp = L"USBSTOR\\DISK&VEN_FICTIONAL&PROD_STORAGE\\SERIAL42&0";
        Check(DiskNumber(selected) == 42UL);
        Check(DiskNumber(L"\\\\.\\physicaldrive42") == 42UL);
        for (const auto* bad : {L"", L"\\\\.\\PhysicalDrive042", L"\\\\.\\PhysicalDrive-1", L"\\\\.\\PhysicalDrive42x", L"\\\\.\\PhysicalDrive420000000", L"\\\\?\\PhysicalDrive42", L"\\\\.\\PhysicalDrive42\\Partition1"}) Check(!DiskNumber(bad));
        const auto query = QueryText(42);
        Check(query == L"SELECT DeviceID, Index, PNPDeviceID FROM Win32_DiskDrive WHERE Index = 42 AND DeviceID = '\\\\\\\\.\\\\PhysicalDrive42'");
        auto instance = pnp;
        Check(MatchRow(selected, 42, L"\\\\.\\physicaldrive42", instance) && instance == pnp);
        instance = pnp; Check(!MatchRow(selected, 41, selected, instance));
        instance = pnp; Check(!MatchRow(selected, 42, L"\\\\.\\PhysicalDrive41", instance));
        instance = pnp; Check(!MatchRow(L"\\\\.\\PhysicalDrive042", 42, selected, instance));
        instance = L"usbstor\\disk&ven_fictional&prod_storage\\serial42&0";
        Check(MatchRow(selected, 42, selected, instance) && instance == pnp);
        for (const auto* bad : {L"", L"USBSTOR\\ONE", L"USBSTOR\\\\DISK\\SERIAL", L"\\USBSTOR\\DISK\\SERIAL", L"USBSTOR\\DISK\\SERIAL\\", L"USBSTOR\\DISK\\SER:IAL", L"USBSTOR\\DISK\\SER IAL", L"USBSTOR\\DISK\\SER\nIAL"}) { instance = bad; Check(!MatchRow(selected, 42, selected, instance)); }
        instance = L"USBSTOR\\DISK\\" + std::wstring(400, L'X'); Check(!MatchRow(selected, 42, selected, instance));
        STORAGE_DEVICE_NUMBER number{FILE_DEVICE_DISK, 42, 0};
        Check(WholeDisk(number, sizeof(number), 42));
        number.PartitionNumber = MAXDWORD; Check(WholeDisk(number, sizeof(number), 42));
        number.PartitionNumber = 1; Check(!WholeDisk(number, sizeof(number), 42));
        number.PartitionNumber = 0; Check(!WholeDisk(number, sizeof(number), 41));
        Check(!WholeDisk(number, sizeof(number) - 1, 42)); Check(!WholeDisk(number, sizeof(number) + 1, 42));
        number.DeviceType = FILE_DEVICE_CD_ROM; Check(!WholeDisk(number, sizeof(number), 42));
        const std::wstring interface_id = L"#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
        for (const auto* good : {L"\\\\?\\usbstor#disk&ven_fictional&prod_storage&rev_1#serial42&0", L"\\\\?\\scsi#disk&ven_&prod_fictional_ssd#5&2a&0&000000",
                L"\\\\?\\scsi#disk&ven_nvme&prod_fictional_nvme#5&1b&0&000000", L"\\\\?\\SD#DISK&FICTIONAL#1&0"}) Check(IsDiskInterface(good + interface_id));
        for (const auto* bad : {L"\\\\.\\PhysicalDrive42", L"\\\\?\\scsi#disk", L"\\\\?\\scsi#disk#a#b", L"\\\\?\\scsi#disk\\file#a", L"\\\\?\\#disk#a", L"scsi#disk#a"})
            Check(!IsDiskInterface(bad + interface_id));
        Check(!IsDiskInterface(L"\\\\?\\scsi#disk#a") && !IsDiskInterface(L"\\\\?\\scsi#disk#a#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"));
        using namespace apfsaccess::rw::physical_host;
        const HostDisks host{{0, 3}, {4}, {5}};
        Check(Refusal(host, 0).starts_with("VolumePhysicalWindowsDisk:") && Refusal(host, 3).starts_with("VolumePhysicalWindowsDisk:"));
        Check(Refusal(host, 4).starts_with("VolumePhysicalPageFileDisk:") && Refusal(host, 5).starts_with("VolumePhysicalProgramDisk:") && Refusal(host, 1).empty());
        Check(VolumeDevice(L"\\Device\\HarddiskVolume3\\pagefile.sys") == L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3" &&
            VolumeDevice(L"\\Device\\HarddiskVolume1") == L"\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1");
        Check(VolumeDevice(L"\\??\\D:\\pagefile.sys") == L"\\\\.\\D:" && VolumeDevice(L"C:\\Windows") == L"\\\\.\\C:");
        for (const auto* bad : {L"", L"C", L"C:relative", L"1:\\x", L"\\\\server\\share\\x", L"\\Device\\", L"\\Device\\\\x"}) Check(VolumeDevice(bad).empty());
        // This PC's own answer: Windows always runs from some disk, and that disk is refused.
        HostDisks current; Check(LoadHostDisks(current) && !current.windows.empty() && !Refusal(current, current.windows.front()).empty());
        std::cout << "PASS checks=" << checks << " metadataQueries=0 diskOpens=0 deviceIo=0\n"; return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL checks=" << checks << ' ' << error.what() << '\n'; return 1; }
}
