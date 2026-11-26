using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ApfsAccess.Bootstrap;

namespace ApfsAccess.Bootstrap.Tests;

[CollectionDefinition("BootstrapPortableEnv", DisableParallelization = true)]
public sealed class BootstrapPortableEnvCollection
{
}

[Collection("BootstrapPortableEnv")]
public sealed class PackagedPayloadIdentityTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly string? _originalPortableRoot;

    public PackagedPayloadIdentityTests()
    {
        _tempRoot = Path.Combine(
            Path.GetTempPath(),
            "ApfsAccessBootstrapTests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
        _originalPortableRoot = Environment.GetEnvironmentVariable("APFSACCESS_PORTABLE_ROOT");
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("APFSACCESS_PORTABLE_ROOT", _originalPortableRoot);
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Best effort test cleanup.
        }
    }

    [Fact]
    public void ExtractPayload_ValidCachedPayload_ReusesExistingDirectoryWithoutReextracting()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var firstDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var fsHostPath = Path.Combine(firstDirectory, "ApfsAccess.FsHost.exe");
        var sentinelTimestamp = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(fsHostPath, sentinelTimestamp);

        var secondDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(firstDirectory, secondDirectory);
        Assert.Equal(sentinelTimestamp, File.GetLastWriteTimeUtc(fsHostPath));
        Assert.Equal(firstDirectory, Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));
        Assert.Single(Directory.EnumerateDirectories(portableRoot, $"payload-{fixture.PayloadHash}*"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ExtractPayload_StaleOrCorruptedFsHost_RejectsCacheAndSelfHealsInPlace(bool preserveLength)
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var fsHostPath = Path.Combine(payloadDirectory, "ApfsAccess.FsHost.exe");
        var originalBytes = File.ReadAllBytes(fsHostPath);

        if (preserveLength)
        {
            var mutated = (byte[])originalBytes.Clone();
            mutated[^1] ^= 0xFF;
            File.WriteAllBytes(fsHostPath, mutated);
        }
        else
        {
            File.WriteAllBytes(fsHostPath, Encoding.UTF8.GetBytes("stale-fshost-binary"));
        }

        // Marker and Tray.exe are still present, so legacy marker-only logic would have accepted it.
        Assert.True(File.Exists(Path.Combine(payloadDirectory, PayloadManifest.MarkerFileName)));
        Assert.True(File.Exists(Path.Combine(payloadDirectory, "ApfsAccess.Tray.exe")));
        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));
        Assert.False(PayloadManifest.TryValidateDirectory(payloadDirectory, fixture.PayloadHash, fixture.Manifest, out var failureReason));
        Assert.Contains("ApfsAccess.FsHost.exe", failureReason, StringComparison.OrdinalIgnoreCase);

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.Equal(originalBytes, File.ReadAllBytes(fsHostPath));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
        Assert.Empty(Directory.EnumerateDirectories(portableRoot, "staging-*"));
        Assert.Empty(Directory.EnumerateDirectories(portableRoot, "stale-*"));
    }

    [Fact]
    public void ExtractPayload_MissingApfsObserver_RejectsCacheAndSelfHealsInPlace()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var observerPath = Path.Combine(payloadDirectory, "ApfsObserver.exe");
        var originalBytes = File.ReadAllBytes(observerPath);
        File.Delete(observerPath);

        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.True(File.Exists(observerPath));
        Assert.Equal(originalBytes, File.ReadAllBytes(observerPath));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
    }

    [Fact]
    public void ExtractPayload_TamperedAppsettings_RejectsCacheAndSelfHealsInPlace()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var settingsPath = Path.Combine(payloadDirectory, "appsettings.json");
        var originalText = File.ReadAllText(settingsPath, Encoding.UTF8);
        var tamperedText = originalText.Replace("true", "fals", StringComparison.Ordinal);
        Assert.Equal(originalText.Length, tamperedText.Length);
        File.WriteAllText(settingsPath, tamperedText, new UTF8Encoding(false));

        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.Equal(originalText, File.ReadAllText(settingsPath, Encoding.UTF8));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
    }

    [Fact]
    public void ExtractPayload_TamperedNativeDllOrUnexpectedExtraFile_RejectsCacheAndSelfHealsInPlace()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var dllPath = Path.Combine(payloadDirectory, "native-helper.dll");
        var originalDll = File.ReadAllBytes(dllPath);
        File.WriteAllBytes(dllPath, Encoding.UTF8.GetBytes("corrupt-dll"));
        var rogueDevSettings = Path.Combine(payloadDirectory, "appsettings.Development.json");
        File.WriteAllText(rogueDevSettings, "{\"Service\":{\"EnableNativeWrite\":false}}");

        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.Equal(originalDll, File.ReadAllBytes(dllPath));
        Assert.False(File.Exists(rogueDevSettings));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
    }

    [Fact]
    public void ExtractPayload_MissingManifestInCachedDirectory_RejectsCacheAndSelfHeals()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var manifestPath = Path.Combine(payloadDirectory, PayloadManifest.ManifestFileName);
        File.Delete(manifestPath);

        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash));
        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.True(File.Exists(manifestPath));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
    }

    [Fact]
    public void ExtractPayload_TamperedDiskManifestMatchingTamperedBinary_RejectsCacheAgainstEmbeddedManifest()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var fsHostPath = Path.Combine(payloadDirectory, "ApfsAccess.FsHost.exe");
        var originalBytes = File.ReadAllBytes(fsHostPath);
        var tamperedBytes = Encoding.UTF8.GetBytes("attacker-modified-fshost");
        File.WriteAllBytes(fsHostPath, tamperedBytes);

        var updatedEntries = fixture.Files
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        updatedEntries["ApfsAccess.FsHost.exe"] = tamperedBytes;
        File.WriteAllBytes(
            Path.Combine(payloadDirectory, PayloadManifest.ManifestFileName),
            BuildManifestBytes(updatedEntries));

        // Even though the tampered on-disk manifest matches the tampered binary, the embedded manifest rejects it.
        Assert.Null(Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest));

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.Equal(originalBytes, File.ReadAllBytes(fsHostPath));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
    }

    [Fact]
    public void ExtractPayload_ArchiveMissingManifest_FailsClosedWithoutCreatingPayloadDirectory()
    {
        var portableRoot = CreatePortableRoot();
        var files = CreateDefaultPayloadFiles();
        var zipWithoutManifest = BuildZipBytes(files, manifestBytes: null);

        var exception = Assert.Throws<InvalidDataException>(() => Program.ExtractPayload(zipWithoutManifest));
        Assert.Contains(PayloadManifest.ManifestFileName, exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.EnumerateDirectories(portableRoot));
    }

    [Fact]
    public void ExtractPayload_ArchiveWithMismatchedManifestEntry_FailsClosed()
    {
        var portableRoot = CreatePortableRoot();
        var files = CreateDefaultPayloadFiles();
        var forgedFiles = new Dictionary<string, byte[]>(files, StringComparer.OrdinalIgnoreCase)
        {
            ["ApfsAccess.FsHost.exe"] = Encoding.UTF8.GetBytes("different-fshost-bytes"),
        };
        var zipWithMismatchedManifest = BuildZipBytes(files, BuildManifestBytes(forgedFiles));

        var exception = Assert.Throws<InvalidDataException>(() => Program.ExtractPayload(zipWithMismatchedManifest));
        Assert.Contains("integrity verification", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.EnumerateDirectories(portableRoot, "payload-*"));
    }

    [Fact]
    public void PayloadManifest_RejectsUnsafePathsAndZipSlip()
    {
        var unsafePathManifest = Encoding.UTF8.GetBytes("""
            {
              "schemaVersion": 1,
              "format": "apfs-access-payload-manifest",
              "algorithm": "SHA256",
              "fileCount": 1,
              "files": [
                {
                  "relativePath": "../outside.exe",
                  "length": 4,
                  "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
                }
              ]
            }
            """);

        Assert.Throws<InvalidDataException>(() => PayloadManifest.Parse(unsafePathManifest));

        var staging = Path.Combine(_tempRoot, "zip-slip-staging");
        Directory.CreateDirectory(staging);
        using var zipMemory = new MemoryStream();
        using (var archive = new ZipArchive(zipMemory, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("../escape.txt");
            using var writer = new StreamWriter(entry.Open());
            writer.Write("escape");
        }

        zipMemory.Position = 0;
        using var readArchive = new ZipArchive(zipMemory, ZipArchiveMode.Read);
        Assert.Throws<InvalidDataException>(() => PayloadManifest.ExtractZipSafely(readArchive, staging));
    }

    [Fact]
    public async Task ExtractPayloadToRoot_TransientFileLock_RetriesAndHealsInPlace()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var payloadDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var fsHostPath = Path.Combine(payloadDirectory, "ApfsAccess.FsHost.exe");
        var originalBytes = File.ReadAllBytes(fsHostPath);
        File.WriteAllBytes(fsHostPath, Encoding.UTF8.GetBytes("stale-host"));

        var lockAcquired = new ManualResetEventSlim(false);
        var lockTask = Task.Run(async () =>
        {
            using var exclusive = new FileStream(
                Path.Combine(payloadDirectory, "ApfsAccess.Tray.exe"),
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.None);
            lockAcquired.Set();
            await Task.Delay(250);
        });

        Assert.True(lockAcquired.Wait(TimeSpan.FromSeconds(5)));

        var healedDirectory = Program.ExtractPayloadToRoot(
            fixture.ZipBytes,
            fixture.PayloadHash,
            fixture.Manifest,
            portableRoot,
            lockRetryTimeoutMs: 3000);
        await lockTask;

        Assert.Equal(payloadDirectory, healedDirectory);
        Assert.Equal(originalBytes, File.ReadAllBytes(fsHostPath));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));
    }

    [Fact]
    public void ExtractPayloadToRoot_PersistentLockedInUseDirectory_ProtectsActiveFilesAndActivatesVerifiedFallback()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var initialDirectory = Program.ExtractPayload(fixture.ZipBytes);
        var fsHostPath = Path.Combine(initialDirectory, "ApfsAccess.FsHost.exe");
        File.WriteAllBytes(fsHostPath, Encoding.UTF8.GetBytes("stale-host"));

        using var activeProcessLock = new FileStream(
            Path.Combine(initialDirectory, "ApfsAccess.Tray.exe"),
            FileMode.Open,
            FileAccess.ReadWrite,
            FileShare.None);

        var healedDirectory = Program.ExtractPayloadToRoot(
            fixture.ZipBytes,
            fixture.PayloadHash,
            fixture.Manifest,
            portableRoot,
            lockRetryTimeoutMs: 150);

        Assert.NotEqual(initialDirectory, healedDirectory);
        Assert.StartsWith(initialDirectory + "-", healedDirectory, StringComparison.OrdinalIgnoreCase);
        Assert.True(Directory.Exists(initialDirectory));
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));

        // Subsequent lookup skips the locked invalid directory and reuses the healed verified directory.
        var reusedDirectory = Program.TryFindExistingPayloadDirectory(portableRoot, fixture.PayloadHash, fixture.Manifest);
        Assert.Equal(healedDirectory, reusedDirectory);
    }

    [Fact]
    public void ExtractPayload_UnwritableOrBlockedPortableRoot_SurfacesClearErrorMessage()
    {
        var blockedRoot = Path.Combine(_tempRoot, "blocked-root");
        File.WriteAllText(blockedRoot, "not-a-directory");
        Environment.SetEnvironmentVariable("APFSACCESS_PORTABLE_ROOT", blockedRoot);

        var fixture = CreatePayloadFixture();
        var ex = Assert.Throws<InvalidOperationException>(() => Program.ExtractPayload(fixture.ZipBytes));

        Assert.Contains("could not prepare", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(ex.InnerException);

        var sharingException = new IOException("Sharing violation", unchecked((int)0x80070020));
        Assert.True(Program.IsInUseError(sharingException));
        var inUseMessage = Program.FormatExtractionFailureMessage(blockedRoot, sharingException);
        Assert.Contains("currently in use", inUseMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Close APFS Access", inUseMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ExtractPayload_LockedCanonicalDirectoryDuringHashProbe_SkipsAndActivatesOrReusesFallback()
    {
        var portableRoot = CreatePortableRoot();
        var fixture = CreatePayloadFixture();

        var canonicalDirectory = Program.ExtractPayload(fixture.ZipBytes);

        // Lock a file sorted AFTER ApfsAccess.FsHost.exe so validation hits an exclusive I/O sharing error mid-scan.
        using var exclusiveLock = new FileStream(
            Path.Combine(canonicalDirectory, "ApfsAccess.Tray.exe"),
            FileMode.Open,
            FileAccess.ReadWrite,
            FileShare.None);

        Assert.False(PayloadManifest.TryValidateDirectory(canonicalDirectory, fixture.PayloadHash, fixture.Manifest, out var reason));
        Assert.Contains("I/O or access error", reason, StringComparison.OrdinalIgnoreCase);

        var healedDirectory = Program.ExtractPayload(fixture.ZipBytes);
        Assert.NotEqual(canonicalDirectory, healedDirectory);
        Assert.StartsWith(canonicalDirectory + "-", healedDirectory, StringComparison.OrdinalIgnoreCase);
        Assert.True(PayloadManifest.TryValidateDirectory(healedDirectory, fixture.PayloadHash, fixture.Manifest, out _));

        // While canonical stays exclusively locked, subsequent ExtractPayload reuses the verified fallback without throwing.
        var reusedDirectory = Program.ExtractPayload(fixture.ZipBytes);
        Assert.Equal(healedDirectory, reusedDirectory);
    }

    [Fact]
    public void PayloadManifest_RejectsMutablePathsCaseDuplicateFileCountMismatchAndForgedEntries()
    {
        const string zeroHash = "0000000000000000000000000000000000000000000000000000000000000000";

        var mutableRuntime = Encoding.UTF8.GetBytes($$"""
            {
              "schemaVersion": 1,
              "format": "apfs-access-payload-manifest",
              "algorithm": "SHA256",
              "fileCount": 1,
              "files": [
                { "relativePath": "runtime/temp.txt", "length": 1, "sha256": "{{zeroHash}}" }
              ]
            }
            """);
        Assert.Throws<InvalidDataException>(() => PayloadManifest.Parse(mutableRuntime));

        var caseDuplicate = Encoding.UTF8.GetBytes($$"""
            {
              "schemaVersion": 1,
              "format": "apfs-access-payload-manifest",
              "algorithm": "SHA256",
              "fileCount": 2,
              "files": [
                { "relativePath": "App.exe", "length": 1, "sha256": "{{zeroHash}}" },
                { "relativePath": "app.exe", "length": 1, "sha256": "{{zeroHash}}" }
              ]
            }
            """);
        Assert.Throws<InvalidDataException>(() => PayloadManifest.Parse(caseDuplicate));

        var countMismatch = Encoding.UTF8.GetBytes($$"""
            {
              "schemaVersion": 1,
              "format": "apfs-access-payload-manifest",
              "algorithm": "SHA256",
              "fileCount": 2,
              "files": [
                { "relativePath": "App.exe", "length": 1, "sha256": "{{zeroHash}}" }
              ]
            }
            """);
        Assert.Throws<InvalidDataException>(() => PayloadManifest.Parse(countMismatch));

        var staging = Path.Combine(_tempRoot, "forged-marker-staging");
        Directory.CreateDirectory(staging);
        using var zipMemory = new MemoryStream();
        using (var archive = new ZipArchive(zipMemory, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry(PayloadManifest.MarkerFileName);
            using var writer = new StreamWriter(entry.Open());
            writer.Write("forged");
        }

        zipMemory.Position = 0;
        using var readArchive = new ZipArchive(zipMemory, ZipArchiveMode.Read);
        Assert.Throws<InvalidDataException>(() => PayloadManifest.ExtractZipSafely(readArchive, staging));
    }

    [Fact]
    public void PackagingScripts_UseCleanBundlePathsAndEmitManifest()
    {
        var repoRoot = FindRepositoryRoot();
        var batContents = File.ReadAllText(Path.Combine(repoRoot, "Run_APFS_Access.bat"));
        var publishContents = File.ReadAllText(Path.Combine(repoRoot, "build", "publish.ps1"));

        Assert.DoesNotContain("payload-B0303AF9FA179265", batContents, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(".apfsaccess-portable", batContents, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(@"artifacts\publish\click-run", batContents, StringComparison.OrdinalIgnoreCase);

        Assert.Contains(".payload-manifest.json", publishContents, StringComparison.Ordinal);
        Assert.Contains("apfs-access-payload-manifest", publishContents, StringComparison.Ordinal);
        Assert.Contains("Write-PayloadManifest", publishContents, StringComparison.Ordinal);
    }

    private string CreatePortableRoot()
    {
        var root = Path.Combine(_tempRoot, "portable-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Environment.SetEnvironmentVariable("APFSACCESS_PORTABLE_ROOT", root);
        return root;
    }

    private static PayloadFixture CreatePayloadFixture()
    {
        var files = CreateDefaultPayloadFiles();
        var manifestBytes = BuildManifestBytes(files);
        var zipBytes = BuildZipBytes(files, manifestBytes);
        var payloadHash = Convert.ToHexString(SHA256.HashData(zipBytes))[..16];
        var manifest = PayloadManifest.Parse(manifestBytes);
        return new PayloadFixture(zipBytes, payloadHash, manifest, files);
    }

    private static Dictionary<string, byte[]> CreateDefaultPayloadFiles()
        => new(StringComparer.OrdinalIgnoreCase)
        {
            ["ApfsAccess.Tray.exe"] = Encoding.UTF8.GetBytes("tray-exe-v107"),
            ["ApfsAccess.Service.exe"] = Encoding.UTF8.GetBytes("service-exe-v107"),
            ["ApfsAccess.Cli.exe"] = Encoding.UTF8.GetBytes("cli-exe-v107"),
            ["ApfsAccess.FsHost.exe"] = Encoding.UTF8.GetBytes("fshost-exe-v107-clean"),
            ["ApfsObserver.exe"] = Encoding.UTF8.GetBytes("observer-exe-v107-clean"),
            ["native-helper.dll"] = Encoding.UTF8.GetBytes("native-helper-dll-v107"),
            ["appsettings.json"] = Encoding.UTF8.GetBytes("{\"Service\":{\"EnableNativeWrite\":true}}"),
            ["assets/icons/tray_idle.ico"] = [0x00, 0x00, 0x01, 0x00, 0x01, 0x00],
        };

    private static byte[] BuildManifestBytes(IReadOnlyDictionary<string, byte[]> files)
    {
        var entries = files
            .OrderBy(static kv => kv.Key, StringComparer.Ordinal)
            .Select(static kv => new
            {
                relativePath = kv.Key.Replace('\\', '/'),
                length = (long)kv.Value.Length,
                sha256 = Convert.ToHexString(SHA256.HashData(kv.Value)),
            })
            .ToArray();

        var manifest = new
        {
            schemaVersion = 1,
            format = PayloadManifest.ExpectedFormat,
            generatedUtc = DateTime.UtcNow.ToString("o"),
            algorithm = PayloadManifest.ExpectedAlgorithm,
            configuration = "Release",
            runtime = "win-x64",
            fileCount = entries.Length,
            files = entries,
        };

        return JsonSerializer.SerializeToUtf8Bytes(manifest, new JsonSerializerOptions { WriteIndented = true });
    }

    private static byte[] BuildZipBytes(IReadOnlyDictionary<string, byte[]> files, byte[]? manifestBytes)
    {
        using var memory = new MemoryStream();
        using (var archive = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (relativePath, content) in files)
            {
                var entry = archive.CreateEntry(relativePath.Replace('\\', '/'));
                using var stream = entry.Open();
                stream.Write(content, 0, content.Length);
            }

            if (manifestBytes is not null)
            {
                var manifestEntry = archive.CreateEntry(PayloadManifest.ManifestFileName);
                using var stream = manifestEntry.Open();
                stream.Write(manifestBytes, 0, manifestBytes.Length);
            }
        }

        return memory.ToArray();
    }

    private static string FindRepositoryRoot([CallerFilePath] string sourceFile = "")
    {
        var dir = new DirectoryInfo(Path.GetDirectoryName(sourceFile)!);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "APFSAccess.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not find repository root.");
    }

    private sealed record PayloadFixture(
        byte[] ZipBytes,
        string PayloadHash,
        PayloadManifest Manifest,
        IReadOnlyDictionary<string, byte[]> Files);
}
