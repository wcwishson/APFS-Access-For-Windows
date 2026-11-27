using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ApfsAccess.Backend.Native;
using Microsoft.Win32.SafeHandles;

namespace ApfsAccess.Shell.Tests;

/// <summary>
/// Supervises an isolated WinFsp mount of a disposable .apfs.img via ApfsAccess.FsHost.exe
/// with APFSACCESS_PERF_COUNTERS=1 enabled and guaranteed cleanup/unmount on disposal.
/// </summary>
public sealed class WinFspMountController : IAsyncDisposable, IDisposable
{
    private readonly Process _process;
    private readonly SafeJobHandle _job;
    private readonly FileStream _lifetimeLease;
    private readonly string _lifetimeFilePath;
    private readonly StringBuilder _stdoutBuffer = new();
    private readonly StringBuilder _stderrBuffer = new();
    private readonly object _outputSync = new();
    private bool _disposed;

    private WinFspMountController(
        string fsHostPath,
        string fsHostSha256,
        long fsHostBytes,
        string observerPath,
        DisposableApfsImageBuilder.CreatedImage image,
        string runRoot,
        string mountRoot,
        string statusFilePath,
        string callbackTelemetryPath,
        string shutdownTelemetryPath,
        string journalRoot,
        string spoolRoot,
        Process process,
        SafeJobHandle job,
        FileStream lifetimeLease,
        string lifetimeFilePath,
        double mountStartupMs)
    {
        FsHostPath = fsHostPath;
        FsHostSha256 = fsHostSha256;
        FsHostBytes = fsHostBytes;
        ObserverPath = observerPath;
        Image = image;
        RunRoot = runRoot;
        MountRoot = mountRoot;
        StatusFilePath = statusFilePath;
        CallbackTelemetryPath = callbackTelemetryPath;
        ShutdownTelemetryPath = shutdownTelemetryPath;
        JournalRoot = journalRoot;
        SpoolRoot = spoolRoot;
        _process = process;
        _job = job;
        _lifetimeLease = lifetimeLease;
        _lifetimeFilePath = lifetimeFilePath;
        MountStartupMs = mountStartupMs;

        _process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            lock (_outputSync) _stdoutBuffer.AppendLine(e.Data);
        };
        _process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            lock (_outputSync) _stderrBuffer.AppendLine(e.Data);
        };
        _process.BeginOutputReadLine();
        _process.BeginErrorReadLine();
    }

    public string FsHostPath { get; }
    public string FsHostSha256 { get; }
    public long FsHostBytes { get; }
    public string ObserverPath { get; }
    public DisposableApfsImageBuilder.CreatedImage Image { get; }
    public string RunRoot { get; }
    public string MountRoot { get; }
    public string StatusFilePath { get; }
    public string CallbackTelemetryPath { get; }
    public string ShutdownTelemetryPath { get; }
    public string JournalRoot { get; }
    public string SpoolRoot { get; }
    public double MountStartupMs { get; private set; }
    public int HostPid => _process.Id;
    public UnmountReport? LastUnmountReport { get; private set; }

    public sealed record MountOptions(
        string? FsHostPath = null,
        string? ObserverPath = null,
        string? ScratchRoot = null,
        int ImageSizeMiB = 64,
        bool CaseSensitive = false,
        string VolumeName = "APFS Shell Test",
        bool EnablePerfCounters = true,
        bool EnableMoveTrace = false,
        int StartupTimeoutMs = 30_000,
        char? PreferredDriveLetter = null,
        bool UseDirectoryMount = false,
        bool SingleVolumeMode = false,
        bool DeferFreshFileCohort = false);

    public sealed record UnmountReport(
        bool CleanUnmount,
        bool ForcedKill,
        int? ExitCode,
        double DrainElapsedMs,
        bool MountPointRemoved,
        string? Error,
        string Stdout,
        string Stderr,
        JsonElement? FinalStatus,
        JsonElement? FinalCallbackTelemetry,
        JsonElement? FinalShutdownTelemetry);

    public sealed record DurableDrainResult(
        bool Reached,
        double ElapsedMs,
        ulong? WalAcceptedSequence,
        ulong? WalApfsDurableSequence,
        ulong? WalCleanupSequence,
        ulong? DirtyTransactionCount,
        string? FailureReason);

    public static string ResolveFsHostPath(string? explicitPath = null)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(explicitPath)) candidates.Add(explicitPath);
        if (Environment.GetEnvironmentVariable("APFSACCESS_SHELL_FSHOST_PATH") is { Length: > 0 } envPath)
        {
            candidates.Add(envPath);
        }

        // Prefer freshly built isolated swarm/reliability binaries if present, then repo artifacts.
        candidates.Add(@"D:\ApfsAccessScratch\swarm-fshost-build\Release\ApfsAccess.FsHost.exe");
        candidates.Add(@"D:\Codex\APFS Access\tmp\consumer-reliability\native-host\Release\ApfsAccess.FsHost.exe");
        foreach (var root in EnumerateSearchRoots())
        {
            candidates.Add(Path.Combine(root, "tmp", "consumer-reliability", "native-host", "Release", "ApfsAccess.FsHost.exe"));
            candidates.Add(Path.Combine(root, "artifacts", "native", "Release", "ApfsAccess.FsHost.exe"));
            candidates.Add(Path.Combine(root, "artifacts", "publish", "click-run", "ApfsAccess.FsHost.exe"));
        }
        candidates.Add(@"D:\Codex\APFS Access\artifacts\native\Release\ApfsAccess.FsHost.exe");

        foreach (var candidate in candidates.Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(
            "Unable to locate ApfsAccess.FsHost.exe. Provide --fshost or set APFSACCESS_SHELL_FSHOST_PATH.");
    }

    public static string ResolveObserverPath(string? explicitPath = null)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(explicitPath)) candidates.Add(explicitPath);
        if (Environment.GetEnvironmentVariable("APFSACCESS_SHELL_OBSERVER_PATH") is { Length: > 0 } envPath)
        {
            candidates.Add(envPath);
        }

        candidates.Add(@"D:\ApfsAccessScratch\swarm-fshost-build\ApfsAccess.ApfsRwEngine\Release\ApfsObserver.exe");
        candidates.Add(@"D:\ApfsAccessScratch\swarm-mount-build\Release\ApfsObserver.exe");
        foreach (var root in EnumerateSearchRoots())
        {
            candidates.Add(Path.Combine(root, "artifacts", "native", "Release", "ApfsObserver.exe"));
            candidates.Add(Path.Combine(root, "build", "ApfsAccess.ApfsRwEngine", "Release", "ApfsObserver.exe"));
        }
        candidates.Add(@"D:\Codex\APFS Access\artifacts\native\Release\ApfsObserver.exe");

        foreach (var candidate in candidates.Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(
            "Unable to locate ApfsObserver.exe. Provide --observer or set APFSACCESS_SHELL_OBSERVER_PATH.");
    }

    public static async Task<WinFspMountController> MountFreshDisposableImageAsync(
        MountOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new MountOptions();
        var fsHostPath = ResolveFsHostPath(options.FsHostPath);
        var observerPath = ResolveObserverPath(options.ObserverPath);

        var baseScratch = string.IsNullOrWhiteSpace(options.ScratchRoot)
            ? DisposableApfsImageBuilder.DefaultScratchRoot
            : Path.GetFullPath(options.ScratchRoot);
        var runRoot = Path.Combine(baseScratch, $"run-{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid():N}"[..32]);
        var imageDir = Path.Combine(runRoot, "image");
        var signalsDir = Path.Combine(runRoot, "signals");
        var statusDir = Path.Combine(runRoot, "status");
        var spoolDir = Path.Combine(runRoot, "spool");
        var runtimeDir = Path.Combine(runRoot, "runtime");
        var tempDir = Path.Combine(runRoot, "temp");
        var journalDir = Path.Combine(runRoot, "journals");
        var manifestDir = Path.Combine(runRoot, "manifests");
        var controlDir = Path.Combine(runRoot, "control");
        foreach (var dir in new[] { imageDir, signalsDir, statusDir, spoolDir, runtimeDir, tempDir, journalDir, manifestDir, controlDir })
        {
            Directory.CreateDirectory(dir);
        }

        var imagePath = Path.Combine(imageDir, "disposable-shell-test.apfs.img");
        var createdImage = DisposableApfsImageBuilder.CreateAppleFormatImage(
            imagePath,
            sizeMiB: options.ImageSizeMiB,
            volumeName: options.VolumeName,
            caseSensitive: options.CaseSensitive,
            allowedRoot: runRoot);

        string mountRoot;
        string tokenTag;
        if (options.UseDirectoryMount)
        {
            mountRoot = Path.Combine(runRoot, "mnt");
            if (Directory.Exists(mountRoot)) Directory.Delete(mountRoot, recursive: true);
            tokenTag = "dir";
        }
        else
        {
            var driveLetter = SelectUnusedDriveLetter(options.PreferredDriveLetter);
            mountRoot = $"{driveLetter}:\\";
            tokenTag = driveLetter.ToString();
        }

        var recoveryIdentity = BuildRecoveryIdentity(createdImage, "rw");
        var manifest = ContainerManifestWriter.WriteManifest(
            createdImage.ContainerUuidHex,
            createdImage.ImagePath,
            (ulong)createdImage.PartitionOffsetBytes,
            [
                new ContainerManifestVolume(
                    createdImage.VolumeObjectId,
                    createdImage.ContainerUuidHex,
                    createdImage.VolumeName,
                    mountRoot,
                    RequestedWrite: true,
                    RecoveryIdentity: recoveryIdentity,
                    InitiallyActive: true),
            ],
            manifestDir);

        var lifetimePath = Path.Combine(signalsDir, $"host_{tokenTag}_{Guid.NewGuid():N}.alive");
        var gatePath = Path.Combine(signalsDir, $"gate_{tokenTag}_{Guid.NewGuid():N}.gate");
        var gateToken = Guid.NewGuid().ToString("N");
        var statusPath = Path.Combine(statusDir, $"host_{tokenTag}.status.json");
        var controlPath = Path.Combine(controlDir, $"host_{tokenTag}.control");
        var controlToken = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
        var callbackPath = options.SingleVolumeMode
            ? $"{statusPath}.callback.json"
            : $"{statusPath}.volume-{createdImage.VolumeObjectId}.callback.json";
        var shutdownPath = options.SingleVolumeMode
            ? $"{statusPath}.shutdown.json"
            : $"{statusPath}.volume-{createdImage.VolumeObjectId}.shutdown.json";

        var lifetimeLease = new FileStream(
            lifetimePath,
            FileMode.CreateNew,
            FileAccess.ReadWrite,
            FileShare.ReadWrite | FileShare.Delete,
            4096,
            FileOptions.DeleteOnClose);
        FileStream? ownedLease = lifetimeLease;
        SafeJobHandle? job = null;
        Process? process = null;

        try
        {
            lifetimeLease.Write("alive"u8);
            lifetimeLease.Flush();
            await File.WriteAllTextAsync(gatePath, gateToken, new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);

            var fsHostBytes = new FileInfo(fsHostPath).Length;
            string fsHostSha256;
            using (var hostRead = File.OpenRead(fsHostPath))
            {
                fsHostSha256 = Convert.ToHexStringLower(SHA256.HashData(hostRead));
            }

            var psi = new ProcessStartInfo
            {
                FileName = fsHostPath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(fsHostPath) ?? Environment.CurrentDirectory,
            };
            psi.Environment["TEMP"] = tempDir;
            psi.Environment["TMP"] = tempDir;
            psi.Environment["APFSACCESS_SPOOL_ROOT"] = spoolDir;
            psi.Environment["APFSACCESS_RUNTIME_ROOT"] = runtimeDir;
            psi.Environment["APFSACCESS_PERF_COUNTERS"] = options.EnablePerfCounters ? "1" : "0";
            psi.Environment["APFSACCESS_ENABLE_GROUPED_DEFERRED_ACCEPTANCE"] = "1";
            if (options.DeferFreshFileCohort)
            {
                psi.Environment["APFSACCESS_DEFER_FRESH_FILE_COHORT"] = "1";
            }
            if (options.EnableMoveTrace)
            {
                psi.Environment["APFSACCESS_TRACE_MOVES"] = "1";
            }

            var argList = new List<string>();
            if (options.SingleVolumeMode)
            {
                argList.AddRange(
                [
                    "--device", createdImage.ImagePath,
                    "--device-offset", createdImage.PartitionOffsetBytes.ToString(CultureInfo.InvariantCulture),
                    "--volume", createdImage.VolumeName,
                    "--volume-oid", createdImage.VolumeObjectId.ToString(CultureInfo.InvariantCulture),
                    "--recovery-identity", recoveryIdentity,
                    "--mount", mountRoot,
                ]);
            }
            else
            {
                argList.AddRange(
                [
                    "--container-manifest", manifest.ManifestPath,
                    "--container-manifest-sha256", manifest.ManifestSha256,
                    "--container-control-file", controlPath,
                    "--container-control-token", controlToken,
                ]);
            }

            argList.AddRange(
            [
                "--management-journal-directory", journalDir,
                "--readwrite",
                "--write-safety-level", "Conservative",
                "--write-backend", "Native",
                "--write-commit-timeout", "15",
                "--write-max-dirty-transactions", "4096",
                "--write-recovery-policy", "FailClosed",
                "--write-crash-replay-mode", "ReplayIfSafe",
                "--write-require-canonical-commit", "true",
                "--write-integrity-check-on-mount", "true",
                "--allow-legacy-scaffold-for-fixtures", "false",
                "--write-disallow-scaffold-commit-on-non-fixture", "true",
                "--write-reject-scaffold-replay-blob-on-non-fixture", "true",
                "--write-require-canonical-replay-candidate-on-non-fixture", "true",
                "--lifetime-file", lifetimePath,
                "--parent-pid", Environment.ProcessId.ToString(CultureInfo.InvariantCulture),
                "--startup-gate-file", gatePath,
                "--startup-gate-token", gateToken,
                "--status-file", statusPath,
            ]);

            foreach (var arg in argList)
            {
                psi.ArgumentList.Add(arg);
            }

            var startupWatch = Stopwatch.StartNew();
            job = CreateKillOnCloseJob();
            process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start ApfsAccess.FsHost.exe.");
            if (!AssignProcessToJobObject(job, process.SafeHandle))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "AssignProcessToJobObject failed.");
            }

            var controller = new WinFspMountController(
                fsHostPath,
                fsHostSha256,
                fsHostBytes,
                observerPath,
                createdImage,
                runRoot,
                mountRoot,
                statusPath,
                callbackPath,
                shutdownPath,
                journalDir,
                spoolDir,
                process,
                job,
                lifetimeLease,
                lifetimePath,
                0);
            ownedLease = null;
            job = null;
            process = null;

            try
            {
                await controller.WaitUntilMountedReadyAsync(options.StartupTimeoutMs, cancellationToken).ConfigureAwait(false);
                startupWatch.Stop();
                controller.MountStartupMs = Math.Round(startupWatch.Elapsed.TotalMilliseconds, 3);
                return controller;
            }
            catch
            {
                await controller.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            if (ownedLease is not null) ownedLease.Dispose();
            if (process is not null)
            {
                try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
                process.Dispose();
            }
            job?.Dispose();
        }
    }

    private async Task WaitUntilMountedReadyAsync(int timeoutMs, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(Math.Max(1000, timeoutMs));
        string? lastFailure = null;
        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_process.HasExited)
            {
                var (stdout, stderr) = ReadOutputs();
                throw new InvalidOperationException(
                    $"ApfsAccess.FsHost.exe exited prematurely with code {_process.ExitCode}. Stdout: {stdout}\nStderr: {stderr}");
            }

            if (TryReadJsonShared(StatusFilePath, out var status))
            {
                if (IsContainerMountReady(status, Image.VolumeObjectId, MountRoot, out var reason))
                {
                    if (Directory.Exists(MountRoot))
                    {
                        return;
                    }
                    lastFailure = $"Status ready, waiting for {MountRoot} visibility";
                }
                else
                {
                    lastFailure = reason;
                }
            }

            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }

        var (outText, errText) = ReadOutputs();
        throw new TimeoutException(
            $"Timed out after {timeoutMs} ms waiting for WinFsp mount {MountRoot} (last state: {lastFailure ?? "no status file"}). Stderr: {errText}\nStdout: {outText}");
    }

    public async Task<DurableDrainResult> WaitForDurableDrainAsync(
        int timeoutMs = 15_000,
        CancellationToken cancellationToken = default)
    {
        var watch = Stopwatch.StartNew();
        var deadline = DateTime.UtcNow.AddMilliseconds(Math.Max(500, timeoutMs));
        ulong? accepted = null, durable = null, cleanup = null, dirty = null;
        string? reason = null;

        while (DateTime.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_process.HasExited)
            {
                return new DurableDrainResult(false, Math.Round(watch.Elapsed.TotalMilliseconds, 3),
                    accepted, durable, cleanup, dirty, $"FsHost exited early ({_process.ExitCode})");
            }

            if (TryReadJsonShared(StatusFilePath, out var root) &&
                TrySelectVolumeElement(root, Image.VolumeObjectId, out var vol))
            {
                accepted = GetOptionalUInt64(vol, "walAcceptedSequence");
                durable = GetOptionalUInt64(vol, "walApfsDurableSequence");
                cleanup = GetOptionalUInt64(vol, "walCleanupSequence");
                dirty = GetOptionalUInt64(vol, "dirtyTransactionCount");
                var inFlight = GetOptionalUInt64(vol, "inFlightMutationCallbacks") ?? 0;
                var spoolDirty = GetOptionalUInt64(vol, "payloadSpoolDirtyRangeCount") ?? 0;
                var deferredInFlight = vol.TryGetProperty("deferredCommitInFlight", out var dci) && dci.GetBoolean();
                var walValid = !vol.TryGetProperty("walRecoveryStateValid", out var wrv) || wrv.GetBoolean();
                var spoolRecovery = vol.TryGetProperty("payloadSpoolRecoveryRequired", out var psr) && psr.GetBoolean();

                if (walValid && !spoolRecovery && !deferredInFlight &&
                    (dirty ?? 0) == 0 && inFlight == 0 && spoolDirty == 0 &&
                    accepted.HasValue && durable.HasValue && cleanup.HasValue &&
                    accepted.Value == durable.Value && durable.Value == cleanup.Value)
                {
                    return new DurableDrainResult(true, Math.Round(watch.Elapsed.TotalMilliseconds, 3),
                        accepted, durable, cleanup, dirty, null);
                }

                reason = $"dirty={dirty}, inFlight={inFlight}, spoolDirty={spoolDirty}, wal={accepted}/{durable}/{cleanup}";
            }

            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }

        return new DurableDrainResult(false, Math.Round(watch.Elapsed.TotalMilliseconds, 3),
            accepted, durable, cleanup, dirty, reason ?? "timeout");
    }

    public JsonElement? ReadStatusJson()
        => TryReadJsonShared(StatusFilePath, out var doc) ? doc : null;

    public JsonElement? ReadCallbackTelemetryJson()
        => TryReadJsonShared(CallbackTelemetryPath, out var doc) ? doc : null;

    public JsonElement? ReadShutdownTelemetryJson()
        => TryReadJsonShared(ShutdownTelemetryPath, out var doc) ? doc : null;

    public async Task<UnmountReport> UnmountAsync(int timeoutMs = 30_000)
    {
        if (LastUnmountReport is not null)
        {
            return LastUnmountReport;
        }

        var watch = Stopwatch.StartNew();
        var forcedKill = false;
        string? error = null;

        try
        {
            _lifetimeLease.Dispose();
            try
            {
                if (File.Exists(_lifetimeFilePath))
                {
                    File.Delete(_lifetimeFilePath);
                }
            }
            catch
            {
            }

            using var cts = new CancellationTokenSource(Math.Max(1000, timeoutMs));
            try
            {
                await _process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                forcedKill = true;
                error = $"Graceful WinFsp unmount timed out after {timeoutMs} ms; terminating job object.";
                try { TerminateJobObject(_job, 0xE1); } catch { }
                try { _process.Kill(entireProcessTree: true); } catch { }
                await _process.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }

            // Wait briefly for Windows drive letter namespace notification to settle.
            var mountDisappearDeadline = DateTime.UtcNow.AddSeconds(5);
            while (Directory.Exists(MountRoot) && DateTime.UtcNow < mountDisappearDeadline)
            {
                await Task.Delay(50).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            error = ex.ToString();
        }
        finally
        {
            watch.Stop();
        }

        var mountRemoved = !Directory.Exists(MountRoot);
        var exitCode = _process.HasExited ? _process.ExitCode : (int?)null;
        var clean = !forcedKill && mountRemoved && exitCode == 0;
        var (stdout, stderr) = ReadOutputs();

        LastUnmountReport = new UnmountReport(
            clean,
            forcedKill,
            exitCode,
            Math.Round(watch.Elapsed.TotalMilliseconds, 3),
            mountRemoved,
            error,
            stdout,
            stderr,
            ReadStatusJson(),
            ReadCallbackTelemetryJson(),
            ReadShutdownTelemetryJson());
        return LastUnmountReport;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            await UnmountAsync().ConfigureAwait(false);
        }
        finally
        {
            _process.Dispose();
            _job.Dispose();
        }
    }

    public void Dispose()
    {
        DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    private (string Stdout, string Stderr) ReadOutputs()
    {
        lock (_outputSync)
        {
            return (_stdoutBuffer.ToString(), _stderrBuffer.ToString());
        }
    }

    private static bool IsContainerMountReady(JsonElement root, ulong volumeOid, string mountRoot, out string reason)
    {
        reason = "not-ready";
        if ((root.TryGetProperty("recoveryRequired", out var rr) && rr.GetBoolean()) ||
            (root.TryGetProperty("recoveryActive", out var ra) && ra.GetBoolean()))
        {
            reason = "recoveryRequired=true";
            return false;
        }
        if (!root.TryGetProperty("volumes", out _))
        {
            var singleReady = root.TryGetProperty("mountReady", out var mr) && mr.GetBoolean();
            var readiness = root.TryGetProperty("nativeWriteReadiness", out var nwr) ? nwr.GetString() : null;
            if (!singleReady || !string.Equals(readiness, "CommitReady", StringComparison.OrdinalIgnoreCase))
            {
                reason = $"mountReady={singleReady}, nativeWriteReadiness={readiness}";
                return false;
            }
            reason = "ready";
            return true;
        }
        if (!TrySelectVolumeElement(root, volumeOid, out var vol))
        {
            reason = $"volume {volumeOid} missing from status";
            return false;
        }

        var mounted = vol.TryGetProperty("mounted", out var m) && m.GetBoolean();
        var ready = vol.TryGetProperty("ready", out var r) && r.GetBoolean();
        var writable = vol.TryGetProperty("writable", out var w) && w.GetBoolean();
        var actualMount = vol.TryGetProperty("mountPoint", out var mp) ? mp.GetString() : null;
        if (!mounted || !ready || !writable)
        {
            reason = $"mounted={mounted}, ready={ready}, writable={writable}";
            return false;
        }
        if (!string.Equals(actualMount?.TrimEnd('\\'), mountRoot.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            reason = $"mountPoint='{actualMount}' expected='{mountRoot}'";
            return false;
        }
        reason = "ready";
        return true;
    }

    private static bool TrySelectVolumeElement(JsonElement root, ulong volumeOid, out JsonElement volume)
    {
        volume = default;
        if (!root.TryGetProperty("volumes", out var volumes) || volumes.ValueKind != JsonValueKind.Array)
        {
            if (root.TryGetProperty("walAcceptedSequence", out _))
            {
                volume = root;
                return true;
            }
            return false;
        }

        foreach (var item in volumes.EnumerateArray())
        {
            if (item.TryGetProperty("objectId", out var oidEl))
            {
                ulong oid = 0;
                if ((oidEl.ValueKind == JsonValueKind.Number && oidEl.TryGetUInt64(out oid)) ||
                    (oidEl.ValueKind == JsonValueKind.String && ulong.TryParse(oidEl.GetString(), out oid)))
                {
                    if (oid == volumeOid)
                    {
                        volume = item;
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static ulong? GetOptionalUInt64(JsonElement el, string name)
        => el.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.Number && prop.TryGetUInt64(out var v)
            ? v
            : null;

    private static bool TryReadJsonShared(string path, out JsonElement root)
    {
        root = default;
        if (!File.Exists(path)) return false;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var doc = JsonDocument.Parse(stream);
            root = doc.RootElement.Clone();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string BuildRecoveryIdentity(DisposableApfsImageBuilder.CreatedImage image, string tag = "rw")
    {
        var digest = SHA256.HashData(
            Encoding.UTF8.GetBytes($"apfs-shell-test:{tag}:{image.ContainerUuidHex}:{image.VolumeObjectId}:{image.Sha256}"));
        return "apfs-recovery-v1-" +
            Convert.ToBase64String(digest).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static char SelectUnusedDriveLetter(char? preferred)
    {
        var used = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        if (preferred.HasValue)
        {
            var p = char.ToUpperInvariant(preferred.Value);
            if (!used.Contains(p) && !IsDosDevicePresent($"{p}:")) return p;
        }

        for (var ch = 'M'; ch <= 'Z'; ch++)
        {
            if (!used.Contains(ch) && !IsDosDevicePresent($"{ch}:")) return ch;
        }
        for (var ch = 'E'; ch <= 'L'; ch++)
        {
            if (!used.Contains(ch) && !IsDosDevicePresent($"{ch}:")) return ch;
        }
        throw new InvalidOperationException("No free Windows drive letter is available for WinFsp mount.");
    }

    private static bool IsDosDevicePresent(string deviceName)
    {
        var buffer = new char[512];
        return QueryDosDeviceW(deviceName, buffer, (uint)buffer.Length) != 0;
    }

    private static IEnumerable<string> EnumerateSearchRoots()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 10 && dir is not null; i++)
        {
            yield return dir.FullName;
            dir = dir.Parent;
        }
        var cwd = new DirectoryInfo(Environment.CurrentDirectory);
        for (var i = 0; i < 6 && cwd is not null; i++)
        {
            yield return cwd.FullName;
            cwd = cwd.Parent;
        }
    }

    private static SafeJobHandle CreateKillOnCloseJob()
    {
        var handle = CreateJobObjectW(IntPtr.Zero, null);
        if (handle == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateJobObjectW failed.");
        }
        var job = new SafeJobHandle(handle);
        var info = new JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new JobObjectBasicLimitInformation
            {
                LimitFlags = 0x2000u, // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            },
        };
        if (!SetInformationJobObject(job, 9u, ref info, (uint)Marshal.SizeOf<JobObjectExtendedLimitInformation>()))
        {
            job.Dispose();
            throw new Win32Exception(Marshal.GetLastWin32Error(), "SetInformationJobObject failed.");
        }
        return job;
    }

    private sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeJobHandle(IntPtr handle) : base(ownsHandle: true) => SetHandle(handle);
        protected override bool ReleaseHandle() => CloseHandle(handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        public JobObjectBasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        SafeJobHandle hJob,
        uint infoClass,
        ref JobObjectExtendedLimitInformation lpInfo,
        uint cbInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(SafeJobHandle hJob, SafeProcessHandle hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateJobObject(SafeJobHandle hJob, uint uExitCode);

    [DllImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);
}
