using System.Buffers.Binary;
using System.Text;

namespace ApfsAccess.Shell.Tests;

public sealed class ShellMatrixTests
{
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
}
