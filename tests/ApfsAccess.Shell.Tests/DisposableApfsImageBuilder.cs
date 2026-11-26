using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ApfsAccess.Shell.Tests;

/// <summary>
/// Creates strictly disposable GPT + Apple-format authoritative-checkpoint APFS disk images
/// (4 MiB to 128 MiB) inside D:\ApfsAccessScratch\shell-tests\ for isolated Shell/WinFsp tests.
/// Refuses raw physical device paths and paths outside the designated scratch root.
/// </summary>
public static class DisposableApfsImageBuilder
{
    public const string DefaultScratchRoot = @"D:\ApfsAccessScratch\shell-tests";
    public const int BlockSize = 4096;
    public const int SectorSize = 512;
    public const int MinSizeMiB = 4;
    public const int MaxSizeMiB = 128; // Single chunk = 32768 blocks * 4096 = 128 MiB

    private const ulong NxsbOid = 1;
    private const ulong ContainerOmapOid = 2;
    private const ulong ContainerOmapBtreeBlock = 3;
    private const ulong VolumeOid = 101;
    private const ulong VolumeBlock = 4;
    private const ulong VolumeLayoutBase = 5;
    private const uint CheckpointRingBlocks = 32;
    private const uint IpBitmapRotationCount = 16;
    private const uint IpBlockCount = 4;
    private const ulong SpacemanOid = 0x4000;
    private const ulong FreeQueueOid = 0x4001;
    private const ulong MainFreeQueueOid = 0x4002;
    private const uint NxsbMagic = 0x4253584E;
    private const uint ApsbMagic = 0x42535041;
    private const ulong IncompatCaseInsensitive = 0x1UL;
    private const ulong IncompatNormalizationInsensitive = 0x8UL;
    private static readonly Guid ApfsPartitionTypeGuid = new("7C3457EF-0000-11AA-AA11-00306543ECAC");

    public sealed record CreatedImage(
        string ImagePath,
        long FileSizeBytes,
        long PartitionOffsetBytes,
        long PartitionSizeBytes,
        string ContainerUuidHex,
        string VolumeUuidHex,
        ulong VolumeObjectId,
        string VolumeName,
        bool CaseSensitive,
        ulong CheckpointXid,
        ulong TotalBlocks,
        ulong FreeBlocks,
        string Sha256);

    public sealed record ObserverCatalogSummary(
        bool Ok,
        int ExitCode,
        string? ContainerUuidHex,
        ulong? VolumeObjectId,
        string? VolumeName,
        string? CapabilityDecision,
        IReadOnlyList<string> Reasons,
        string RawOutput,
        string StandardError);

    /// <summary>
    /// Validates that <paramref name="imagePath"/> is a safe disposable .apfs.img path under D:\ApfsAccessScratch\shell-tests\.
    /// </summary>
    public static string ValidateSafeDisposableImagePath(string imagePath, string? allowedRoot = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);
        if (IsRawPhysicalPath(imagePath))
        {
            throw new InvalidOperationException($"Refusing raw physical disk path: {imagePath}");
        }

        var fullPath = Path.GetFullPath(imagePath);
        if (!fullPath.EndsWith(".apfs.img", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Disposable test image must end with .apfs.img: {fullPath}", nameof(imagePath));
        }

        var root = Path.GetFullPath(string.IsNullOrWhiteSpace(allowedRoot) ? DefaultScratchRoot : allowedRoot)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var requiredRoot = Path.GetFullPath(DefaultScratchRoot)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;

        if (!root.StartsWith(requiredRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Allowed root must remain inside '{requiredRoot}'. Got: {root}");
        }

        if (!fullPath.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Refusing image path outside '{root}': {fullPath}");
        }

        return fullPath;
    }

    public static bool IsRawPhysicalPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var trimmed = path.Trim();
        return trimmed.StartsWith(@"\\.\PhysicalDrive", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith(@"\\?\PhysicalDrive", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith(@"\Device\Harddisk", StringComparison.OrdinalIgnoreCase);
    }

    public static CreatedImage CreateAppleFormatImage(
        string imagePath,
        int sizeMiB = 64,
        string volumeName = "APFS Shell Test",
        bool caseSensitive = false,
        string? allowedRoot = null)
    {
        var fullPath = ValidateSafeDisposableImagePath(imagePath, allowedRoot);
        if (sizeMiB is < MinSizeMiB or > MaxSizeMiB)
        {
            throw new ArgumentOutOfRangeException(nameof(sizeMiB), sizeMiB, $"Size must be {MinSizeMiB}..{MaxSizeMiB} MiB.");
        }
        if (File.Exists(fullPath))
        {
            throw new IOException($"Refusing to overwrite existing test image: {fullPath}");
        }

        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);

        const ulong firstLba = 40; // 20480 bytes (4 KiB aligned)
        const ulong trailingGptSectors = 33;
        var containerBlocks = checked((ulong)sizeMiB * 1024UL * 1024UL / BlockSize);
        var partitionSectors = checked(containerBlocks * (BlockSize / SectorSize));
        var totalSectors = checked(firstLba + partitionSectors + trailingGptSectors);
        var fileSizeBytes = checked((long)(totalSectors * SectorSize));
        var partitionOffsetBytes = checked((long)(firstLba * SectorSize));
        var partitionSizeBytes = checked((long)(containerBlocks * BlockSize));

        var diskGuid = Guid.NewGuid();
        var partitionGuid = Guid.NewGuid();
        var containerUuidBytes = Guid.NewGuid().ToByteArray();
        var volumeUuidBytes = Guid.NewGuid().ToByteArray();
        var containerUuidHex = Convert.ToHexStringLower(containerUuidBytes);
        var volumeUuidHex = Convert.ToHexStringLower(volumeUuidBytes);
        const ulong xid = 7;

        var descriptorBase = VolumeLayoutBase + 6;
        var dataBase = descriptorBase + CheckpointRingBlocks;
        var ipBitmapBase = dataBase + CheckpointRingBlocks;
        var ipBase = ipBitmapBase + IpBitmapRotationCount;
        var cibBlock = ipBase;
        var chunkBitmapBlock = ipBase + 1;

        var rootOid = 0x2000UL + VolumeOid;
        var snapshotOid = 0x3000UL + VolumeOid;
        var volumeLayoutOmapBlock = VolumeLayoutBase;
        var volumeLayoutOmapTreeBlock = VolumeLayoutBase + 1;
        var rootBlock = VolumeLayoutBase + 2;
        var extentrefBlock = VolumeLayoutBase + 3;
        var snapshotBlock = VolumeLayoutBase + 4;
        var volumeIncompat = caseSensitive ? 0UL : (IncompatCaseInsensitive | IncompatNormalizationInsensitive);

        var populatedBlocks = new SortedDictionary<ulong, byte[]>();

        // 0: anchor NXSB (xid - 1)
        populatedBlocks[0] = BuildNxsb(
            xid - 1,
            containerBlocks,
            containerUuidBytes,
            descriptorBase,
            dataBase,
            selected: false);

        // 2: container OMAP, 3: container OMAP btree
        populatedBlocks[ContainerOmapOid] = BuildOmap(
            ContainerOmapBtreeBlock, xid, ContainerOmapOid, 0x4000000B, 0x40000002, 1);
        populatedBlocks[ContainerOmapBtreeBlock] = BuildOmapLeaf(
            [(VolumeOid, xid, VolumeBlock)],
            xid,
            ContainerOmapBtreeBlock,
            0x40000002,
            0x0000000B);

        // 4: APSB
        populatedBlocks[VolumeBlock] = BuildApsb(
            VolumeOid,
            xid,
            volumeUuidBytes,
            volumeName,
            volumeIncompat,
            volumeLayoutOmapBlock,
            rootOid,
            extentrefBlock,
            snapshotOid);

        // 5..9: volume OMAP, OMAP btree, root FS tree, extentref, snapshot meta
        populatedBlocks[volumeLayoutOmapBlock] = BuildOmap(
            volumeLayoutOmapTreeBlock, xid, volumeLayoutOmapBlock, 0x4000000B, 0x40000002, 0);
        populatedBlocks[volumeLayoutOmapTreeBlock] = BuildOmapLeaf(
            [
                (rootOid, xid, rootBlock),
                (snapshotOid, xid, snapshotBlock),
            ],
            xid,
            volumeLayoutOmapTreeBlock,
            0x40000002,
            0x0000000B);
        populatedBlocks[rootBlock] = BuildRootFsLeaf(xid, rootOid);
        populatedBlocks[extentrefBlock] = BuildTypedLeaf([], [], xid, extentrefBlock, 0x40000002, 0x0000000F);
        populatedBlocks[snapshotBlock] = BuildTypedLeaf([], [], xid, snapshotOid, 0x00000002, 0x00000010);

        // Checkpoint map & selected NXSB
        populatedBlocks[descriptorBase] = BuildCheckpointMap(
            xid,
            descriptorBase,
            [
                (0x80000005u, 0u, SpacemanOid, dataBase),
                (0x80000002u, 0x9u, FreeQueueOid, dataBase + 1),
                (0x80000002u, 0x9u, MainFreeQueueOid, dataBase + 2),
            ]);
        populatedBlocks[descriptorBase + 1] = BuildNxsb(
            xid,
            containerBlocks,
            containerUuidBytes,
            descriptorBase,
            dataBase,
            selected: true);
        populatedBlocks[dataBase + 1] = BuildEmptyFreeQueueNode(xid, FreeQueueOid);
        populatedBlocks[dataBase + 2] = BuildEmptyFreeQueueNode(xid, MainFreeQueueOid);

        // Chunk bitmap: mark populated blocks and reserved checkpoint/ip/spaceman rings
        var chunkBitmap = new byte[BlockSize];
        foreach (var blockIndex in populatedBlocks.Keys)
        {
            SetBit(chunkBitmap, blockIndex);
        }
        for (var b = descriptorBase; b < descriptorBase + CheckpointRingBlocks; b++) SetBit(chunkBitmap, b);
        for (var b = dataBase; b < dataBase + CheckpointRingBlocks; b++) SetBit(chunkBitmap, b);
        for (var b = ipBitmapBase; b < ipBitmapBase + IpBitmapRotationCount; b++) SetBit(chunkBitmap, b);
        for (var b = ipBase; b < ipBase + IpBlockCount; b++) SetBit(chunkBitmap, b);

        var allocatedBlocks = CountSetBits(chunkBitmap, containerBlocks);
        var freeBlocks = checked(containerBlocks - allocatedBlocks);
        populatedBlocks[chunkBitmapBlock] = chunkBitmap;

        var ipBitmap = new byte[BlockSize];
        SetBit(ipBitmap, cibBlock - ipBase);
        SetBit(ipBitmap, chunkBitmapBlock - ipBase);
        populatedBlocks[ipBitmapBase] = ipBitmap;

        populatedBlocks[cibBlock] = BuildCib(cibBlock, chunkBitmapBlock, xid, containerBlocks, allocatedBlocks);
        populatedBlocks[dataBase] = BuildSpaceman(
            xid,
            containerBlocks,
            allocatedBlocks,
            ipBitmapBase,
            ipBase,
            cibBlock);

        using (var stream = new FileStream(
                   fullPath,
                   FileMode.CreateNew,
                   FileAccess.ReadWrite,
                   FileShare.None,
                   bufferSize: 65536,
                   FileOptions.RandomAccess))
        {
            stream.SetLength(fileSizeBytes);
            WriteGpt(stream, diskGuid, partitionGuid, firstLba, partitionSectors, totalSectors - 1);
            foreach (var (blockIndex, bytes) in populatedBlocks)
            {
                stream.Seek(checked(partitionOffsetBytes + (long)blockIndex * BlockSize), SeekOrigin.Begin);
                stream.Write(bytes);
            }
            stream.Flush(flushToDisk: true);
        }

        string sha256;
        using (var readStream = File.OpenRead(fullPath))
        {
            sha256 = Convert.ToHexStringLower(SHA256.HashData(readStream));
        }

        return new CreatedImage(
            fullPath,
            fileSizeBytes,
            partitionOffsetBytes,
            partitionSizeBytes,
            containerUuidHex,
            volumeUuidHex,
            VolumeOid,
            volumeName,
            caseSensitive,
            xid,
            containerBlocks,
            freeBlocks,
            sha256);
    }

    public static ObserverCatalogSummary VerifyWithObserver(string observerExePath, string imagePath)
    {
        if (!File.Exists(observerExePath))
        {
            throw new FileNotFoundException("ApfsObserver.exe was not found.", observerExePath);
        }

        var psi = new ProcessStartInfo
        {
            FileName = observerExePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(observerExePath) ?? Environment.CurrentDirectory,
        };
        psi.ArgumentList.Add("--image");
        psi.ArgumentList.Add(imagePath);
        psi.ArgumentList.Add("--profile");
        psi.ArgumentList.Add("shell-verify");
        psi.ArgumentList.Add("--mode");
        psi.ArgumentList.Add("collect");
        psi.ArgumentList.Add("--device-id");
        psi.ArgumentList.Add("shell-test-image");

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start ApfsObserver.exe.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(30_000))
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException("ApfsObserver.exe timed out after 30s.");
        }

        var stdout = stdoutTask.GetAwaiter().GetResult();
        var stderr = stderrTask.GetAwaiter().GetResult();
        if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(stdout))
        {
            return new ObserverCatalogSummary(false, process.ExitCode, null, null, null, null, [], stdout, stderr);
        }

        using var doc = JsonDocument.Parse(stdout);
        var root = doc.RootElement;
        var topology = root.GetProperty("topology");
        var containers = topology.GetProperty("containers");
        var volumes = topology.GetProperty("volumes");
        string? containerUuid = containers.GetArrayLength() > 0 ? containers[0].GetProperty("uuid").GetString() : null;
        ulong? volumeOid = null;
        string? volumeName = null;
        string? decision = null;
        var reasons = new List<string>();
        if (volumes.GetArrayLength() > 0)
        {
            var vol = volumes[0];
            if (vol.TryGetProperty("objectId", out var oidEl))
            {
                if (oidEl.ValueKind == JsonValueKind.Number && oidEl.TryGetUInt64(out var parsedOid))
                {
                    volumeOid = parsedOid;
                }
                else if (oidEl.ValueKind == JsonValueKind.String && ulong.TryParse(oidEl.GetString(), out var parsedStrOid))
                {
                    volumeOid = parsedStrOid;
                }
            }
            volumeName = vol.GetProperty("name").GetString();

            var container = containers[0];
            var hasIncompatible =
                (vol.TryGetProperty("incompatibleFeatureBits", out var vIncomp) && vIncomp.GetArrayLength() > 0) ||
                (container.TryGetProperty("incompatibleFeatureBits", out var cIncomp) && cIncomp.GetArrayLength() > 0);
            var hasUnknown =
                (vol.TryGetProperty("unknownFeatureBits", out var vUnk) && vUnk.GetArrayLength() > 0) ||
                (container.TryGetProperty("unknownFeatureBits", out var cUnk) && cUnk.GetArrayLength() > 0);
            var locked = vol.TryGetProperty("locked", out var lockedEl) && lockedEl.GetBoolean();
            var roFeat =
                (vol.TryGetProperty("readonlyFeatureBits", out var vRo) && vRo.GetArrayLength() > 0) ||
                (container.TryGetProperty("readonlyFeatureBits", out var cRo) && cRo.GetArrayLength() > 0);

            if (hasIncompatible) { decision = "Unsupported"; reasons.Add("unknown-incompatible-bits"); }
            else if (hasUnknown) { decision = "Unsupported"; reasons.Add("unknown-features"); }
            else if (locked) { decision = "Locked"; reasons.Add("locked-encrypted"); }
            else if (roFeat) { decision = "ReadOnlyFeature"; reasons.Add("readonly-features"); }
            else { decision = "Writable"; }
        }

        return new ObserverCatalogSummary(true, process.ExitCode, containerUuid, volumeOid, volumeName, decision, reasons, stdout, stderr);
    }

    private static void WriteGpt(
        FileStream stream,
        Guid diskGuid,
        Guid partitionGuid,
        ulong firstLba,
        ulong partitionSectors,
        ulong backupLba)
    {
        var entries = new byte[128 * 128];
        var entry = entries.AsSpan(0, 128);
        ApfsPartitionTypeGuid.TryWriteBytes(entry[..16]);
        partitionGuid.TryWriteBytes(entry.Slice(16, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(32, 8), firstLba);
        BinaryPrimitives.WriteUInt64LittleEndian(entry.Slice(40, 8), firstLba + partitionSectors - 1);
        Encoding.Unicode.GetBytes("APFS").CopyTo(entry.Slice(56, 8));

        Span<byte> header = stackalloc byte[SectorSize];
        Encoding.ASCII.GetBytes("EFI PART").CopyTo(header);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(8, 4), 0x00010000u);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(12, 4), 92u);
        BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(24, 8), 1UL);
        BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(32, 8), backupLba);
        BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(40, 8), 34UL);
        BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(48, 8), backupLba - 33);
        diskGuid.TryWriteBytes(header.Slice(56, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(header.Slice(72, 8), 2UL);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(80, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(84, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(88, 4), ComputeCrc32(entries));
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(16, 4), ComputeCrc32(header[..92]));

        stream.Seek(SectorSize, SeekOrigin.Begin);
        stream.Write(header);
        stream.Seek(2 * SectorSize, SeekOrigin.Begin);
        stream.Write(entries);
    }

    private static byte[] BuildNxsb(
        ulong xid,
        ulong blockCount,
        byte[] containerUuidBytes,
        ulong descriptorBase,
        ulong dataBase,
        bool selected)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), NxsbOid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), 0x00000001u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20, 4), NxsbMagic);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24, 4), BlockSize);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x28, 8), blockCount);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x30, 8), 0x1UL);
        containerUuidBytes.AsSpan(0, 16).CopyTo(b.AsSpan(0x48, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x58, 8), 0x5000UL);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x60, 8), xid + 1);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x68, 4), CheckpointRingBlocks);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x6C, 4), CheckpointRingBlocks);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x70, 8), descriptorBase);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x78, 8), dataBase);
        if (selected)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x80, 4), 2u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x84, 4), 3u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x8C, 4), 2u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x94, 4), 3u);
        }
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x98, 8), SpacemanOid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xA0, 8), ContainerOmapOid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0xB4, 4), 1u);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB8, 8), VolumeOid);
        SealBlock(b);
        return b;
    }

    private static byte[] BuildOmap(
        ulong treeBlock,
        ulong xid,
        ulong oid,
        uint objectType,
        uint treeType,
        uint omapFlags)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), oid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), objectType);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20, 4), omapFlags);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x28, 4), treeType);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x30, 8), treeBlock);
        SealBlock(b);
        return b;
    }

    private static byte[] BuildOmapLeaf(
        IReadOnlyList<(ulong Oid, ulong Xid, ulong PhysicalBlock)> records,
        ulong xid,
        ulong nodeOid,
        uint objectType,
        uint objectSubtype)
    {
        var keys = new List<byte[]>(records.Count);
        var values = new List<byte[]>(records.Count);
        foreach (var (oid, rxid, paddr) in records)
        {
            var k = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(k.AsSpan(0, 8), oid);
            BinaryPrimitives.WriteUInt64LittleEndian(k.AsSpan(8, 8), rxid);
            var v = new byte[16];
            BinaryPrimitives.WriteUInt32LittleEndian(v.AsSpan(4, 4), BlockSize);
            BinaryPrimitives.WriteUInt64LittleEndian(v.AsSpan(8, 8), paddr);
            keys.Add(k);
            values.Add(v);
        }
        return BuildTypedLeaf(keys, values, xid, nodeOid, objectType, objectSubtype);
    }

    private static byte[] BuildApsb(
        ulong oid,
        ulong xid,
        byte[] volumeUuidBytes,
        string name,
        ulong incompat,
        ulong omapBlock,
        ulong rootOid,
        ulong extentrefBlock,
        ulong snapshotOid)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), oid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), 0x0000000Du);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20, 4), ApsbMagic);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24, 4), 1u);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x28, 8), 0x1UL);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x38, 8), incompat);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x58, 8), 6UL);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x74, 4), 0x00000002u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x78, 4), 0x40000002u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x7C, 4), 0x00000002u);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x80, 8), omapBlock);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x88, 8), rootOid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x90, 8), extentrefBlock);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x98, 8), snapshotOid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB0, 8), 0x6000UL);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB8, 8), 11UL);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xC0, 8), 3UL);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xE0, 8), 6UL);
        volumeUuidBytes.AsSpan(0, 16).CopyTo(b.AsSpan(0xF0, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x108, 8), 0x1UL); // unencrypted
        var nameBytes = Encoding.UTF8.GetBytes(name);
        var copyLen = Math.Min(nameBytes.Length, 255);
        nameBytes.AsSpan(0, copyLen).CopyTo(b.AsSpan(0x2C0, copyLen));
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x3C4, 2), 0x40); // Data role
        SealBlock(b);
        return b;
    }

    private static byte[] BuildRootFsLeaf(ulong xid, ulong rootOid)
    {
        var key = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(key, 2UL | (3UL << 60));
        var value = new byte[0x60];
        BinaryPrimitives.WriteUInt64LittleEndian(value.AsSpan(0, 8), 2UL);
        BinaryPrimitives.WriteUInt64LittleEndian(value.AsSpan(8, 8), 9UL);
        value[0x50] = 0xED;
        value[0x51] = 0x41; // directory mode 0040755
        return BuildTypedLeaf([key], [value], xid, rootOid, 0x00000002, 0x0000000E);
    }

    private static byte[] BuildCheckpointMap(
        ulong xid,
        ulong physicalBlock,
        IReadOnlyList<(uint Type, uint Subtype, ulong Oid, ulong PhysicalBlock)> mappings)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), physicalBlock);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), 0x4000000Cu);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24, 4), checked((uint)mappings.Count));
        for (var i = 0; i < mappings.Count; i++)
        {
            var at = 0x28 + i * 0x28;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(at + 0x00, 4), mappings[i].Type);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(at + 0x04, 4), mappings[i].Subtype);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(at + 0x08, 4), BlockSize);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(at + 0x18, 8), mappings[i].Oid);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(at + 0x20, 8), mappings[i].PhysicalBlock);
        }
        SealBlock(b);
        return b;
    }

    private static byte[] BuildEmptyFreeQueueNode(ulong xid, ulong oid)
        => BuildTypedLeaf([], [], xid, oid, 0x80000002, 0x00000009, fixedKeyValue: true);

    private static byte[] BuildCib(
        ulong cibBlock,
        ulong chunkBitmapBlock,
        ulong xid,
        ulong totalBlocks,
        ulong allocatedBlocks)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), cibBlock);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), 0x40000007u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20, 4), 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24, 4), 1u);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x28, 8), xid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x30, 8), 0UL);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x38, 4), checked((uint)totalBlocks));
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x3C, 4), checked((uint)(totalBlocks - allocatedBlocks)));
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x40, 8), chunkBitmapBlock);
        SealBlock(b);
        return b;
    }

    private static byte[] BuildSpaceman(
        ulong xid,
        ulong totalBlocks,
        ulong allocatedBlocks,
        ulong ipBitmapBase,
        ulong ipBase,
        ulong cibBlock)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), SpacemanOid);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), 0x80000005u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20, 4), BlockSize);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24, 4), BlockSize * 8);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x28, 4), (BlockSize - 0x28) / 0x20);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x2C, 4), (BlockSize - 0x28) / 8);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x30, 8), totalBlocks);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x38, 8), 1UL);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x40, 4), 1u);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x48, 8), totalBlocks - allocatedBlocks);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x50, 4), 0x600u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x94, 4), IpBitmapRotationCount);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x98, 8), IpBlockCount);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0xA0, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0xA4, 4), IpBitmapRotationCount);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xA8, 8), ipBitmapBase);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB0, 8), ipBase);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xC0, 8), 0xDEADBEEFDEADBEEFUL);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xD0, 8), FreeQueueOid);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0xE0, 2), 64);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xF8, 8), MainFreeQueueOid);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x108, 2), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x140, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x142, 2), (ushort)(IpBitmapRotationCount - 1));
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x144, 4), 0x700u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x148, 4), 0x708u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x14C, 4), 0x720u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x150, 4), 1u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x154, 4), 0x800u);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x600, 8), cibBlock);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x700, 8), xid);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x708, 2), 0);
        for (ushort i = 0; i < IpBitmapRotationCount; i++)
        {
            var next = (i == 0 || i + 1 == IpBitmapRotationCount) ? (ushort)0xFFFF : (ushort)(i + 1);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x720 + i * 2, 2), next);
        }
        SealBlock(b);
        return b;
    }

    private static byte[] BuildTypedLeaf(
        IReadOnlyList<byte[]> keys,
        IReadOnlyList<byte[]> values,
        ulong xid,
        ulong objectId,
        uint objectType,
        uint objectSubtype,
        bool fixedKeyValue = false)
    {
        var b = new byte[BlockSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08, 8), objectId);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10, 8), xid);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18, 4), objectType);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x1C, 4), objectSubtype);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x20, 2), fixedKeyValue ? (ushort)0x7 : (ushort)0x3);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24, 4), checked((uint)keys.Count));
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x2A, 2), checked((ushort)(keys.Count * 8)));

        var keyArea = checked(0x38 + keys.Count * 8);
        var keyCursor = 0;
        var valuePrefix = 0;
        for (var i = 0; i < keys.Count; i++)
        {
            valuePrefix = checked(valuePrefix + values[i].Length);
            var table = 0x38 + i * 8;
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(table, 2), checked((ushort)keyCursor));
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(table + 2, 2), checked((ushort)keys[i].Length));
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(table + 4, 2), checked((ushort)valuePrefix));
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(table + 6, 2), checked((ushort)values[i].Length));
            keyCursor = checked(keyCursor + keys[i].Length);
        }

        var keyWrite = keyArea;
        foreach (var k in keys)
        {
            k.CopyTo(b.AsSpan(keyWrite));
            keyWrite += k.Length;
        }

        const int infoStart = BlockSize - 40;
        var prefix = 0;
        foreach (var v in values)
        {
            prefix += v.Length;
            v.CopyTo(b.AsSpan(infoStart - prefix));
        }

        var valuesStart = infoStart - prefix;
        if (keyWrite > valuesStart)
        {
            throw new InvalidOperationException("B-tree leaf records exceed one block.");
        }

        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x2C, 2), checked((ushort)(keyWrite - keyArea)));
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x2E, 2), checked((ushort)(valuesStart - keyWrite)));
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x30, 2), 0xFFFF);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x34, 2), 0xFFFF);

        var storageType = objectType & 0xC0000000u;
        var flags = fixedKeyValue
            ? 0x0000000Fu
            : storageType == 0x40000000u
                ? 0x50u
                : storageType == 0x80000000u ? 0x48u : 0x40u;
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(infoStart, 4), flags);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(infoStart + 4, 4), BlockSize);
        if (fixedKeyValue)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(infoStart + 8, 4), 16u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(infoStart + 12, 4), 8u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(infoStart + 16, 4), 16u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(infoStart + 20, 4), 8u);
        }
        else
        {
            BinaryPrimitives.WriteUInt32LittleEndian(
                b.AsSpan(infoStart + 16, 4), checked((uint)(keys.Count == 0 ? 0 : keys.Max(k => k.Length))));
            BinaryPrimitives.WriteUInt32LittleEndian(
                b.AsSpan(infoStart + 20, 4), checked((uint)(values.Count == 0 ? 0 : values.Max(v => v.Length))));
        }
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(infoStart + 24, 8), checked((ulong)keys.Count));
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(infoStart + 32, 8), 1UL);
        SealBlock(b);
        return b;
    }

    private static void SetBit(byte[] bitmap, ulong bit)
        => bitmap[checked((int)(bit / 8))] |= checked((byte)(1u << checked((int)(bit % 8))));

    private static ulong CountSetBits(byte[] bitmap, ulong bitCount)
    {
        ulong count = 0;
        for (ulong bit = 0; bit < bitCount; bit++)
        {
            if ((bitmap[checked((int)(bit / 8))] & (1 << checked((int)(bit % 8)))) != 0)
            {
                count++;
            }
        }
        return count;
    }

    private static void SealBlock(byte[] block)
    {
        const ulong modulus = uint.MaxValue;
        ulong sum1 = 0;
        ulong sum2 = 0;
        for (var offset = 8; offset < block.Length; offset += sizeof(uint))
        {
            sum1 += BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(offset, sizeof(uint)));
            sum2 += sum1;
        }
        var low = modulus - ((sum1 + sum2) % modulus);
        var high = modulus - ((sum1 + low) % modulus);
        BinaryPrimitives.WriteUInt64LittleEndian(block.AsSpan(0, 8), (high << 32) | low);
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> bytes)
    {
        var crc = uint.MaxValue;
        foreach (var value in bytes)
        {
            crc ^= value;
            for (var bit = 0; bit < 8; bit++)
            {
                crc = (crc >> 1) ^ (0xEDB88320u & (uint)-(int)(crc & 1));
            }
        }
        return ~crc;
    }
}
