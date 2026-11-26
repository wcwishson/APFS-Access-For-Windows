using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ApfsAccess.Backend.Native;

/// <summary>
/// Enumerates present physical disk paths using Win32 disk-device interface
/// enumeration (<c>GUID_DEVINTERFACE_DISK</c> + <c>IOCTL_STORAGE_GET_DEVICE_NUMBER</c>)
/// and <c>QueryDosDeviceW</c> fallback so drives at any index (&gt; 16 included)
/// are discovered reliably without hardcoded index ceilings.
/// </summary>
internal static class Win32PhysicalDriveEnumerator
{
    private static readonly Guid GuidDevInterfaceDisk = new("53f56307-b6bf-11d0-94f2-00a0c91efb8b");
    private const uint DigcfPresent = 0x00000002;
    private const uint DigcfDeviceInterface = 0x00000010;
    private const uint ShareReadWriteDelete = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileDeviceDisk = 0x00000007;
    private const uint IoctlStorageGetDeviceNumber = 0x002D1080;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorNoMoreItems = 259;

    public static IReadOnlyList<string> EnumeratePhysicalDrives()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Array.Empty<string>();
        }

        var found = new List<string>();
        EnumerateFromSetupApi(found);
        EnumerateFromDosDevices(found);
        return DeduplicateAndSortPhysicalDrives(found);
    }

    internal static IReadOnlyList<string> MergeAndDeduplicateCandidates(
        IEnumerable<string?> configuredCandidates,
        IEnumerable<string?> ordinaryImages,
        IEnumerable<string?> enumeratedPhysicalDrives)
    {
        var seenPhysical = new HashSet<int>();
        var seenOther = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var ordered = new List<string>();

        void AddCandidate(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            var trimmed = raw.Trim();
            if (TryParsePhysicalDriveNumber(trimmed, out var driveNumber))
            {
                if (seenPhysical.Add(driveNumber))
                {
                    ordered.Add(FormatPhysicalDrivePath(driveNumber));
                }
                return;
            }

            if (seenOther.Add(trimmed))
            {
                ordered.Add(trimmed);
            }
        }

        foreach (var candidate in configuredCandidates)
        {
            AddCandidate(candidate);
        }

        foreach (var image in ordinaryImages)
        {
            AddCandidate(image);
        }

        var sortedPhysical = DeduplicateAndSortPhysicalDrives(enumeratedPhysicalDrives);
        foreach (var drive in sortedPhysical)
        {
            AddCandidate(drive);
        }

        return ordered;
    }

    internal static IReadOnlyList<string> DeduplicateAndSortPhysicalDrives(IEnumerable<string?> paths)
    {
        var numbers = new SortedSet<int>();
        var nonStandard = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var extra = new List<string>();

        foreach (var raw in paths)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (TryParsePhysicalDriveNumber(trimmed, out var number))
            {
                numbers.Add(number);
            }
            else if (nonStandard.Add(trimmed))
            {
                extra.Add(trimmed);
            }
        }

        var result = new List<string>(numbers.Count + extra.Count);
        foreach (var number in numbers)
        {
            result.Add(FormatPhysicalDrivePath(number));
        }

        result.AddRange(extra);
        return result;
    }

    internal static bool TryParsePhysicalDriveNumber(string? path, out int driveNumber)
    {
        driveNumber = -1;
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var normalized = path.Trim();
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            normalized = @"\\.\" + normalized[4..];
        }

        const string devicePrefix = @"\\.\PhysicalDrive";
        const string barePrefix = "PhysicalDrive";
        ReadOnlySpan<char> tail;
        if (normalized.StartsWith(devicePrefix, StringComparison.OrdinalIgnoreCase))
        {
            tail = normalized.AsSpan(devicePrefix.Length);
        }
        else if (normalized.StartsWith(barePrefix, StringComparison.OrdinalIgnoreCase))
        {
            tail = normalized.AsSpan(barePrefix.Length);
        }
        else
        {
            return false;
        }

        if (tail.IsEmpty)
        {
            return false;
        }

        for (var i = 0; i < tail.Length; i++)
        {
            if (!char.IsAsciiDigit(tail[i]))
            {
                return false;
            }
        }

        return int.TryParse(tail, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out driveNumber) && driveNumber >= 0;
    }

    internal static string FormatPhysicalDrivePath(int driveNumber)
        => $@"\\.\PhysicalDrive{driveNumber}";

    internal static IReadOnlyList<string> ParseDosDeviceNamesBuffer(string? multiSzBuffer)
    {
        if (string.IsNullOrEmpty(multiSzBuffer))
        {
            return Array.Empty<string>();
        }

        var results = new List<string>();
        var segments = multiSzBuffer.Split('\0', StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (TryParsePhysicalDriveNumber(segment, out var number))
            {
                results.Add(FormatPhysicalDrivePath(number));
            }
        }

        return DeduplicateAndSortPhysicalDrives(results);
    }

    private static void EnumerateFromSetupApi(List<string> found)
    {
        var diskClass = GuidDevInterfaceDisk;
        var deviceInfoSet = SetupDiGetClassDevsW(
            ref diskClass,
            nint.Zero,
            nint.Zero,
            DigcfPresent | DigcfDeviceInterface);
        if (deviceInfoSet == nint.Zero || deviceInfoSet == new nint(-1))
        {
            return;
        }

        try
        {
            var interfaceData = new SpDeviceInterfaceData
            {
                CbSize = Marshal.SizeOf<SpDeviceInterfaceData>()
            };

            for (uint index = 0; ; index++)
            {
                if (!SetupDiEnumDeviceInterfaces(deviceInfoSet, nint.Zero, ref diskClass, index, ref interfaceData))
                {
                    var err = Marshal.GetLastWin32Error();
                    if (err == ErrorNoMoreItems)
                    {
                        break;
                    }
                    break;
                }

                uint requiredBytes = 0;
                SetupDiGetDeviceInterfaceDetailW(
                    deviceInfoSet,
                    ref interfaceData,
                    nint.Zero,
                    0,
                    ref requiredBytes,
                    nint.Zero);
                if (requiredBytes <= sizeof(uint) || Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
                {
                    continue;
                }

                var detailBuffer = Marshal.AllocHGlobal((int)requiredBytes);
                try
                {
                    // On 64-bit Windows SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize is 8;
                    // on 32-bit Windows it is 4 + sizeof(wchar_t) = 6.
                    Marshal.WriteInt32(detailBuffer, nint.Size == 8 ? 8 : 6);
                    if (!SetupDiGetDeviceInterfaceDetailW(
                            deviceInfoSet,
                            ref interfaceData,
                            detailBuffer,
                            requiredBytes,
                            ref requiredBytes,
                            nint.Zero))
                    {
                        continue;
                    }

                    var interfacePath = Marshal.PtrToStringUni(detailBuffer + sizeof(uint));
                    if (string.IsNullOrWhiteSpace(interfacePath))
                    {
                        continue;
                    }

                    if (TryQueryStorageDeviceNumber(interfacePath, out var driveNumber))
                    {
                        found.Add(FormatPhysicalDrivePath(driveNumber));
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(detailBuffer);
                }
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(deviceInfoSet);
        }
    }

    private static bool TryQueryStorageDeviceNumber(string deviceInterfacePath, out int driveNumber)
    {
        driveNumber = -1;
        // Access 0 opens a metadata-only handle without granting read/write I/O.
        using var handle = CreateFileW(
            deviceInterfacePath,
            0,
            ShareReadWriteDelete,
            nint.Zero,
            OpenExisting,
            0,
            nint.Zero);
        if (handle.IsInvalid)
        {
            return false;
        }

        if (!DeviceIoControl(
                handle,
                IoctlStorageGetDeviceNumber,
                nint.Zero,
                0,
                out StorageDeviceNumber numberInfo,
                (uint)Marshal.SizeOf<StorageDeviceNumber>(),
                out _,
                nint.Zero))
        {
            return false;
        }

        if (numberInfo.DeviceType != FileDeviceDisk || numberInfo.DeviceNumber > int.MaxValue)
        {
            return false;
        }

        driveNumber = (int)numberInfo.DeviceNumber;
        return true;
    }

    private static void EnumerateFromDosDevices(List<string> found)
    {
        var capacity = 16 * 1024;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = new char[capacity];
            var length = QueryDosDeviceW(null, buffer, (uint)buffer.Length);
            if (length > 0 && length < buffer.Length)
            {
                var multiSz = new string(buffer, 0, (int)length);
                found.AddRange(ParseDosDeviceNamesBuffer(multiSz));
                return;
            }

            if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer)
            {
                return;
            }

            capacity *= 2;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SpDeviceInterfaceData
    {
        public int CbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public nuint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StorageDeviceNumber
    {
        public uint DeviceType;
        public uint DeviceNumber;
        public uint PartitionNumber;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint SetupDiGetClassDevsW(
        ref Guid classGuid,
        nint enumerator,
        nint hwndParent,
        uint flags);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(
        nint deviceInfoSet,
        nint deviceInfoData,
        ref Guid interfaceClassGuid,
        uint memberIndex,
        ref SpDeviceInterfaceData deviceInterfaceData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiGetDeviceInterfaceDetailW(
        nint deviceInfoSet,
        ref SpDeviceInterfaceData deviceInterfaceData,
        nint deviceInterfaceDetailData,
        uint deviceInterfaceDetailDataSize,
        ref uint requiredSize,
        nint deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(nint deviceInfoSet);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        nint lpInBuffer,
        uint nInBufferSize,
        out StorageDeviceNumber lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        nint lpOverlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(
        string? lpDeviceName,
        [Out] char[] lpTargetPath,
        uint ucchMax);
}
