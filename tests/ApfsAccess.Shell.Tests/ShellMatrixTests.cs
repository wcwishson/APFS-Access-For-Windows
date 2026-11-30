using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ApfsAccess.Shell.Tests;

public sealed class ShellMatrixTests
{
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        FileShare dwShareMode,
        IntPtr lpSecurityAttributes,
        FileMode dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    private static (int Win32Error, byte[]? Bytes) ReadRawStream(string path)
    {
        using var handle = CreateFileW(
            path,
            0x80000000u,
            FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero,
            FileMode.Open,
            0x80u,
            IntPtr.Zero);
        if (handle.IsInvalid)
        {
            return (Marshal.GetLastWin32Error(), null);
        }

        using var stream = new FileStream(handle, FileAccess.Read, 4096, isAsync: false);
        using var copy = new MemoryStream();
        var buffer = new byte[4096];
        var iterations = 0;
        while (true)
        {
            var read = stream.Read(buffer, 0, buffer.Length);
            iterations++;
            if (read == 0) break;
            copy.Write(buffer, 0, read);
            if (iterations > 16384)
            {
                throw new InvalidOperationException($"Stream read loop exceeded 16384 iterations on '{path}'.");
            }
        }

        return (0, copy.ToArray());
    }

    [Fact]
    public void DisposableApfsImageBuilder_RefusesRawPhysicalPathsAndNonScratchRoots()
    {
        Assert.Throws<InvalidOperationException>(() =>
            DisposableApfsImageBuilder.ValidateSafeDisposableImagePath(@"\\.\PhysicalDrive2"));
        Assert.Throws<InvalidOperationException>(() =>
            DisposableApfsImageBuilder.ValidateSafeDisposableImagePath(@"\\?\PhysicalDrive0"));
        Assert.Throws<InvalidOperationException>(() =>
            DisposableApfsImageBuilder.ValidateSafeDisposableImagePath(@"C:\temp\not-allowed.apfs.img"));
        Assert.Throws<ArgumentException>(() =>
            DisposableApfsImageBuilder.ValidateSafeDisposableImagePath(@"D:\ApfsAccessScratch\shell-tests\bad.bin"));
    }

    [Fact]
    public void DisposableApfsImageBuilder_CreatesAppleFormatImageVerifiedWritableByObserver()
    {
        var runDir = Path.Combine(DisposableApfsImageBuilder.DefaultScratchRoot, $"unit-img-{Guid.NewGuid():N}");
        Directory.CreateDirectory(runDir);
        try
        {
            var imagePath = Path.Combine(runDir, "apple-format-64m.apfs.img");
            var created = DisposableApfsImageBuilder.CreateAppleFormatImage(imagePath, sizeMiB: 64, caseSensitive: false);
            Assert.True(File.Exists(created.ImagePath));
            Assert.Equal(64UL * 1024UL * 1024UL / 4096UL, created.TotalBlocks);
            Assert.True(created.FreeBlocks > 16000);

            var observerPath = WinFspMountController.ResolveObserverPath();
            var catalog = DisposableApfsImageBuilder.VerifyWithObserver(observerPath, created.ImagePath);
            Assert.True(catalog.Ok, catalog.StandardError);
            Assert.Equal("Writable", catalog.CapabilityDecision);
            Assert.Equal(created.ContainerUuidHex, catalog.ContainerUuidHex);
            Assert.Equal(created.VolumeObjectId, catalog.VolumeObjectId);
        }
        finally
        {
            try { Directory.Delete(runDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void BinaryDollarIParser_ValidatesWindows10HeaderAndRejectsPlaceholders()
    {
        var dir = Path.Combine(DisposableApfsImageBuilder.DefaultScratchRoot, $"unit-rb-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var placeholderI = Path.Combine(dir, "$IPLACE01.bin");
            var payload = Path.Combine(dir, "$RPLACE01.bin");
            File.WriteAllText(placeholderI, "APFS Access recycle metadata placeholder");
            File.WriteAllBytes(payload, new byte[64]);
            Assert.Throws<InvalidDataException>(() =>
                ShellFileOperationHarness.ParseBinaryDollarIFile(placeholderI, payload));

            var realI = Path.Combine(dir, "$IREAL001.bin");
            var realPayload = Path.Combine(dir, "$RREAL001.bin");
            File.WriteAllBytes(realPayload, new byte[1234]);
            const string origPath = @"M:\New folder\sample.bin";
            var pathBytes = Encoding.Unicode.GetBytes(origPath + "\0");
            var record = new byte[28 + pathBytes.Length];
            BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(0, 8), 2);
            BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(8, 8), 1234);
            BinaryPrimitives.WriteInt64LittleEndian(record.AsSpan(16, 8), DateTime.UtcNow.ToFileTimeUtc());
            BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(24, 4), (origPath.Length + 1));
            pathBytes.CopyTo(record, 28);
            File.WriteAllBytes(realI, record);

            var parsed = ShellFileOperationHarness.ParseBinaryDollarIFile(realI, realPayload);
            Assert.Equal(2, parsed.HeaderVersion);
            Assert.Equal(1234, parsed.OriginalSizeBytes);
            Assert.Equal(origPath, parsed.OriginalPath);
            Assert.True(parsed.PayloadExists);
            Assert.Equal(1234, parsed.PayloadActualSizeBytes);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ConsumerShellMatrix_RealWinFspIFileOperationAndRecycleBinEndToEnd()
    {
        var report = await ConsumerShellMatrixRunner.ExecuteAsync(
            ConsumerShellMatrixRunner.RunMode.All,
            new WinFspMountController.MountOptions(ImageSizeMiB: 64, EnablePerfCounters: true),
            CancellationToken.None);

        var failed = report.Steps.Where(s => !s.Passed).Select(s => $"{s.Name}: {s.Error}").ToArray();
        Assert.True(report.Passed,
            $"Shell matrix failed. Fatal={report.FatalError}; FailedSteps=[{string.Join(" | ", failed)}]; " +
            $"CleanUnmount={report.Unmount?.CleanUnmount}; PostCatalog={report.PostUnmountCatalogCheck?.CapabilityDecision}; " +
            $"Remount={report.RemountHashCheckPassed}");
    }

    [Fact]
    public async Task ConsumerShellMatrix_LargePdfWithZoneIdentifier_CompletesWithoutStallAndPreservesStream()
    {
        var controller = await WinFspMountController.MountFreshDisposableImageAsync(
            new WinFspMountController.MountOptions(ImageSizeMiB: 128, EnablePerfCounters: true),
            CancellationToken.None);

        var runRoot = controller.RunRoot;
        try
        {
            const int pdfSize = 47_906_339;
            var srcDir = Path.Combine(runRoot, "src-zone");
            Directory.CreateDirectory(srcDir);
            var fileName = "Sample Download (Z-Library).pdf";
            var srcPdf = Path.Combine(srcDir, fileName);
            var pdfBytes = new byte[pdfSize];
            new Random(42).NextBytes(pdfBytes);
            Encoding.ASCII.GetBytes("%PDF-1.5\n%\xe2\xe3\xcf\xd3\n").CopyTo(pdfBytes, 0);
            await File.WriteAllBytesAsync(srcPdf, pdfBytes);

            var zoneBytes = Encoding.UTF8.GetBytes(
                "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://z-library.example/\r\n" +
                "HostUrl=https://cdn.example/" + new string('a', 370) + "\r\n");
            using (var streamHandle = CreateFileW(
                       srcPdf + ":Zone.Identifier",
                       0x40000000u,
                       FileShare.ReadWrite | FileShare.Delete,
                       IntPtr.Zero,
                       FileMode.Create,
                       0x80u,
                       IntPtr.Zero))
            {
                if (streamHandle.IsInvalid)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to attach source :Zone.Identifier stream.");
                }
                using var stream = new FileStream(streamHandle, FileAccess.Write);
                stream.Write(zoneBytes);
            }

            var expectedPdfHash = SHA256.HashData(pdfBytes);
            var expectedZoneHash = SHA256.HashData(zoneBytes);

            var parentDir = ShellFileOperationHarness.NewDirectory(controller.MountRoot, "gg");
            Assert.True(parentDir.Succeeded, parentDir.ErrorMessage);
            var targetDir = ShellFileOperationHarness.NewDirectory(Path.Combine(controller.MountRoot, "gg"), "test");
            Assert.True(targetDir.Succeeded, targetDir.ErrorMessage);

            var dstDir = Path.Combine(controller.MountRoot, "gg", "test");
            var copyResult = ShellFileOperationHarness.CopyItems([srcPdf], dstDir);
            Assert.True(copyResult.Succeeded,
                $"CopyItems failed: HR=0x{copyResult.PerformHResult:X8}, Aborted={copyResult.AnyOperationsAborted}, Error={copyResult.ErrorMessage}");
            Assert.False(copyResult.AnyOperationsAborted);
            Assert.True(copyResult.ElapsedMs < 30_000, $"Expected fast copy (<30s), took {copyResult.ElapsedMs:F1}ms");

            var dstPdf = Path.Combine(dstDir, fileName);
            var preBaseBytes = await File.ReadAllBytesAsync(dstPdf);
            Assert.Equal(pdfSize, preBaseBytes.Length);
            Assert.True(SHA256.HashData(preBaseBytes).AsSpan().SequenceEqual(expectedPdfHash));

            var (preZiErr, preZiBytes) = ReadRawStream(dstPdf + ":Zone.Identifier");
            Assert.Equal(0, preZiErr);
            Assert.NotNull(preZiBytes);
            Assert.Equal(zoneBytes.Length, preZiBytes!.Length);
            Assert.True(SHA256.HashData(preZiBytes).AsSpan().SequenceEqual(expectedZoneHash));

            var drain = await controller.WaitForDurableDrainAsync(30_000, CancellationToken.None);
            Assert.True(drain.Reached, "Durable APFS drain did not complete in time.");

            var postBaseBytes = await File.ReadAllBytesAsync(dstPdf);
            Assert.Equal(pdfSize, postBaseBytes.Length);
            Assert.True(SHA256.HashData(postBaseBytes).AsSpan().SequenceEqual(expectedPdfHash));

            var (postZiErr, postZiBytes) = ReadRawStream(dstPdf + ":Zone.Identifier");
            Assert.Equal(0, postZiErr);
            Assert.NotNull(postZiBytes);
            Assert.True(SHA256.HashData(postZiBytes!).AsSpan().SequenceEqual(expectedZoneHash));

            var (postZiDataErr, postZiDataBytes) = ReadRawStream(dstPdf + ":Zone.Identifier:$DATA");
            Assert.Equal(0, postZiDataErr);
            Assert.NotNull(postZiDataBytes);
            Assert.True(SHA256.HashData(postZiDataBytes!).AsSpan().SequenceEqual(expectedZoneHash));

            using (var eofHandle = CreateFileW(
                       dstPdf + ":Zone.Identifier",
                       0x80000000u,
                       FileShare.ReadWrite | FileShare.Delete,
                       IntPtr.Zero,
                       FileMode.Open,
                       0x80u,
                       IntPtr.Zero))
            {
                Assert.False(eofHandle.IsInvalid, $"Reopen of :Zone.Identifier failed with Win32={Marshal.GetLastWin32Error()}");
                using var eofStream = new FileStream(eofHandle, FileAccess.Read);
                Assert.Equal(zoneBytes.Length, eofStream.Length);
                eofStream.Seek(1024 * 1024, SeekOrigin.Begin);
                var eofBuffer = new byte[4096];
                Assert.Equal(0, eofStream.Read(eofBuffer, 0, eofBuffer.Length));
            }

            var unmount = await controller.UnmountAsync();
            Assert.True(unmount.CleanUnmount, unmount.Error);
            var catalog = DisposableApfsImageBuilder.VerifyWithObserver(controller.ObserverPath, controller.Image.ImagePath);
            Assert.True(catalog.Ok, catalog.StandardError);
            Assert.Equal("Writable", catalog.CapabilityDecision);
        }
        finally
        {
            await controller.DisposeAsync();
            try { Directory.Delete(runRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ConsumerShellMatrix_UserExplorerCopyPasteCutInOutFolderAndLaunch_Succeeds()
    {
        var controller = await WinFspMountController.MountFreshDisposableImageAsync(
            new WinFspMountController.MountOptions(
                ImageSizeMiB: 64,
                EnablePerfCounters: true,
                UseDirectoryMount: true),
            CancellationToken.None);

        var runRoot = controller.RunRoot;
        try
        {
            var localWorkspace = Path.Combine(runRoot, "user-workspace");
            var localInFolder = Path.Combine(localWorkspace, "VacationPhotos");
            var localCopyOutDir = Path.Combine(localWorkspace, "CopiedOut");
            var localCutInFile = Path.Combine(localWorkspace, "cut-into-apfs.bin");
            var localCutOutDir = Path.Combine(localWorkspace, "MovedOut");
            Directory.CreateDirectory(localInFolder);
            Directory.CreateDirectory(localCopyOutDir);
            Directory.CreateDirectory(localCutOutDir);

            var payloadA = new byte[128 * 1024];
            var payloadB = new byte[256 * 1024];
            var payloadCut = new byte[96 * 1024];
            new Random(101).NextBytes(payloadA);
            new Random(202).NextBytes(payloadB);
            new Random(303).NextBytes(payloadCut);
            await File.WriteAllBytesAsync(Path.Combine(localInFolder, "note.txt"), Encoding.UTF8.GetBytes("hello from explorer test\r\n"));
            await File.WriteAllBytesAsync(Path.Combine(localInFolder, "photo.jpg"), payloadA);
            var soloIn = Path.Combine(localWorkspace, "solo.bin");
            await File.WriteAllBytesAsync(soloIn, payloadB);
            await File.WriteAllBytesAsync(localCutInFile, payloadCut);

            var hashNote = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("hello from explorer test\r\n")));
            var hashA = Convert.ToHexStringLower(SHA256.HashData(payloadA));
            var hashB = Convert.ToHexStringLower(SHA256.HashData(payloadB));
            var hashCut = Convert.ToHexStringLower(SHA256.HashData(payloadCut));

            // 1. Copy/paste a nested folder + file INTO the mounted APFS drive via Explorer IFileOperation
            var copyIn = ShellFileOperationHarness.CopyItems([localInFolder, soloIn], controller.MountRoot);
            Assert.True(copyIn.Succeeded, $"CopyIn failed: {copyIn.ErrorMessage}");
            Assert.False(copyIn.AnyOperationsAborted);

            // Immediately open/read copied files as a user launching them right after copy finishes
            var apfsFolder = Path.Combine(controller.MountRoot, "VacationPhotos");
            var apfsNote = Path.Combine(apfsFolder, "note.txt");
            var apfsPhoto = Path.Combine(apfsFolder, "photo.jpg");
            var apfsSolo = Path.Combine(controller.MountRoot, "solo.bin");
            Assert.Equal("hello from explorer test\r\n", await File.ReadAllTextAsync(apfsNote));
            Assert.Equal(hashA, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(apfsPhoto))));
            Assert.Equal(hashB, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(apfsSolo))));

            // 2. Copy/paste folder + file OUT of the APFS drive back to Windows
            var copyOut = ShellFileOperationHarness.CopyItems([apfsFolder, apfsSolo], localCopyOutDir);
            Assert.True(copyOut.Succeeded, $"CopyOut failed: {copyOut.ErrorMessage}");
            Assert.Equal(hashNote, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(localCopyOutDir, "VacationPhotos", "note.txt")))));
            Assert.Equal(hashA, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(localCopyOutDir, "VacationPhotos", "photo.jpg")))));
            Assert.Equal(hashB, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(localCopyOutDir, "solo.bin")))));

            // 3. Cut/paste (Move) INTO the APFS drive from local Windows
            var cutIn = ShellFileOperationHarness.MoveItems([localCutInFile], apfsFolder);
            Assert.True(cutIn.Succeeded, $"CutIn failed: {cutIn.ErrorMessage}");
            Assert.False(File.Exists(localCutInFile));
            var apfsCutIn = Path.Combine(apfsFolder, "cut-into-apfs.bin");
            Assert.Equal(hashCut, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(apfsCutIn))));

            // 4. Cut/paste (Move) WITHIN the APFS drive + Rename
            var movedSubRes = ShellFileOperationHarness.NewDirectory(controller.MountRoot, "MovedFolder");
            Assert.True(movedSubRes.Succeeded, movedSubRes.ErrorMessage);
            var apfsMovedDir = Path.Combine(controller.MountRoot, "MovedFolder");
            var moveWithin = ShellFileOperationHarness.MoveItems([apfsSolo], apfsMovedDir);
            Assert.True(moveWithin.Succeeded, $"MoveWithin failed: {moveWithin.ErrorMessage}");
            Assert.False(File.Exists(apfsSolo));
            var apfsMovedSolo = Path.Combine(apfsMovedDir, "solo.bin");
            var rename = ShellFileOperationHarness.RenameItem(apfsMovedSolo, "Solo-Renamed.bin");
            Assert.True(rename.Succeeded, rename.ErrorMessage);
            var apfsRenamedSolo = Path.Combine(apfsMovedDir, "Solo-Renamed.bin");
            Assert.Equal(hashB, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(apfsRenamedSolo))));

            // 5. Cut/paste (Move) OUT of APFS drive back to local Windows
            var cutOut = ShellFileOperationHarness.MoveItems([apfsCutIn], localCutOutDir);
            Assert.True(cutOut.Succeeded, $"CutOut failed: {cutOut.ErrorMessage}");
            Assert.False(File.Exists(apfsCutIn));
            Assert.Equal(hashCut, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(Path.Combine(localCutOutDir, "cut-into-apfs.bin")))));

            // 6. Delete a copied file permanently & ensure surviving files remain intact across drain + clean unmount + remount
            var del = ShellFileOperationHarness.PermanentDelete(apfsNote);
            Assert.True(del.Succeeded, del.ErrorMessage);
            Assert.False(File.Exists(apfsNote));

            var drain = await controller.WaitForDurableDrainAsync(20_000, CancellationToken.None);
            Assert.True(drain.Reached, drain.FailureReason);
            Assert.Equal(hashA, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(apfsPhoto))));
            Assert.Equal(hashB, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(apfsRenamedSolo))));

            var unmount = await controller.UnmountAsync();
            Assert.True(unmount.CleanUnmount, unmount.Error);
            var catalog = DisposableApfsImageBuilder.VerifyWithObserver(controller.ObserverPath, controller.Image.ImagePath);
            Assert.True(catalog.Ok, catalog.StandardError);
            Assert.Equal("Writable", catalog.CapabilityDecision);
        }
        finally
        {
            await controller.DisposeAsync();
            try { Directory.Delete(runRoot, recursive: true); } catch { }
        }
    }
}
