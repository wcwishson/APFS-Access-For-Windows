using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace ApfsAccess.Shell.Tests;

/// <summary>
/// Orchestrates repeatable real Windows Explorer / Shell COM (IFileOperation) acceptance
/// and performance baseline runs on disposable .apfs.img mounts via WinFsp.
/// </summary>
public static class ConsumerShellMatrixRunner
{
    public enum RunMode
    {
        ComplaintBaseline,
        FullMatrix,
        All,
    }

    public sealed record StepResult(
        string Name,
        bool Passed,
        double VisibleElapsedMs,
        double? DurableDrainElapsedMs,
        int? ComHResult,
        bool AnyOperationsAborted,
        long BytesTransferred,
        string? Sha256Expected,
        string? Sha256Actual,
        string? Error,
        IReadOnlyDictionary<string, double>? PerfDeltas = null,
        object? Detail = null);

    public sealed record PerfSummary(
        IReadOnlyDictionary<string, CallbackStat> Callbacks,
        IReadOnlyDictionary<string, CallbackStat> Stages,
        IReadOnlyDictionary<string, CommitOriginStat> CommitOrigins,
        IReadOnlyDictionary<string, double> SpoolAndWalCounters,
        IReadOnlyList<LatencySpanRecord> TopLatencySpans,
        ulong LatencyDroppedBegins,
        ulong LatencyCompleted);

    public sealed record CallbackStat(ulong Count, double TotalMs, double MaxMs);

    public sealed record CommitOriginStat(ulong Attempts, ulong Committed, ulong NothingToCommit, ulong Failed, double TotalMs);

    public sealed record LatencySpanRecord(string Name, ulong ThreadId, double DurationMs, ulong[] Args);

    public sealed record MatrixRunReport(
        string Mode,
        DateTime StartedUtc,
        DateTime CompletedUtc,
        bool Passed,
        string FsHostPath,
        string FsHostSha256,
        long FsHostBytes,
        string ObserverPath,
        DisposableApfsImageBuilder.CreatedImage Image,
        string MountRoot,
        double MountStartupMs,
        IReadOnlyList<StepResult> Steps,
        PerfSummary? PerformanceSummary,
        WinFspMountController.UnmountReport? Unmount,
        DisposableApfsImageBuilder.ObserverCatalogSummary? PostUnmountCatalogCheck,
        bool RemountHashCheckPassed,
        string? FatalError);

    public static async Task<MatrixRunReport> ExecuteAsync(
        RunMode mode,
        WinFspMountController.MountOptions? mountOptions = null,
        CancellationToken cancellationToken = default)
    {
        mountOptions ??= new WinFspMountController.MountOptions();
        var startedUtc = DateTime.UtcNow;
        var steps = new List<StepResult>();
        WinFspMountController? controller = null;
        WinFspMountController.UnmountReport? unmountReport = null;
        DisposableApfsImageBuilder.ObserverCatalogSummary? postCatalog = null;
        PerfSummary? perfSummary = null;
        var remountVerified = false;
        string? fatalError = null;
        var survivingExpectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        string fsHostPath = string.Empty;
        string fsHostSha256 = string.Empty;
        long fsHostBytes = 0;
        string observerPath = string.Empty;
        DisposableApfsImageBuilder.CreatedImage? image = null;
        string mountRoot = string.Empty;
        double mountStartupMs = 0;

        try
        {
            fsHostPath = WinFspMountController.ResolveFsHostPath(mountOptions?.FsHostPath);
            observerPath = WinFspMountController.ResolveObserverPath(mountOptions?.ObserverPath);
            fsHostBytes = new FileInfo(fsHostPath).Length;
            using (var hs = File.OpenRead(fsHostPath))
            {
                fsHostSha256 = Convert.ToHexStringLower(SHA256.HashData(hs));
            }

            controller = await WinFspMountController.MountFreshDisposableImageAsync(mountOptions, cancellationToken)
                .ConfigureAwait(false);
            image = controller.Image;
            mountRoot = controller.MountRoot;
            mountStartupMs = controller.MountStartupMs;

            var localScratch = Path.Combine(controller.RunRoot, "host-downloads");
            var localSource = Path.Combine(controller.RunRoot, "host-source");
            Directory.CreateDirectory(localScratch);
            Directory.CreateDirectory(localSource);

            var initialPerfSnapshot = controller.ReadStatusJson();
            var initialCallbackSnapshot = controller.ReadCallbackTelemetryJson();

            if (mode is RunMode.ComplaintBaseline or RunMode.All)
            {
                await RunComplaintBaselineStepsAsync(
                    controller,
                    mountRoot,
                    localSource,
                    localScratch,
                    steps,
                    survivingExpectedHashes,
                    cancellationToken).ConfigureAwait(false);
            }

            if (mode is RunMode.FullMatrix or RunMode.All)
            {
                await RunExtendedMatrixStepsAsync(
                    controller,
                    mountRoot,
                    localSource,
                    localScratch,
                    steps,
                    survivingExpectedHashes,
                    cancellationToken).ConfigureAwait(false);
            }

            var finalDrain = await controller.WaitForDurableDrainAsync(20_000, cancellationToken).ConfigureAwait(false);
            steps.Add(new StepResult(
                "final-durable-drain",
                finalDrain.Reached,
                finalDrain.ElapsedMs,
                finalDrain.ElapsedMs,
                null,
                false,
                0,
                null,
                null,
                finalDrain.Reached ? null : $"Durable drain did not converge: {finalDrain.FailureReason}",
                null,
                finalDrain));

            var finalStatusSnapshot = controller.ReadStatusJson();
            var finalCallbackSnapshot = controller.ReadCallbackTelemetryJson();

            unmountReport = await controller.UnmountAsync(30_000).ConfigureAwait(false);
            perfSummary = ExtractPerfSummary(
                initialPerfSnapshot,
                finalStatusSnapshot,
                unmountReport.FinalStatus,
                unmountReport.FinalCallbackTelemetry ?? finalCallbackSnapshot);
            await controller.DisposeAsync().ConfigureAwait(false);
            controller = null;

            postCatalog = DisposableApfsImageBuilder.VerifyWithObserver(observerPath, image.ImagePath);

            // Remount the exact mutated image in a fresh FsHost instance to verify persisted hashes.
            remountVerified = await VerifySurvivingHashesOnFreshRemountAsync(
                fsHostPath,
                image,
                Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(image.ImagePath)!)!, "remount"),
                survivingExpectedHashes,
                mountOptions?.UseDirectoryMount == true,
                cancellationToken,
                steps).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            fatalError = ex.ToString();
        }
        finally
        {
            if (controller is not null)
            {
                try
                {
                    unmountReport ??= await controller.UnmountAsync(30_000).ConfigureAwait(false);
                }
                catch
                {
                }
                await controller.DisposeAsync().ConfigureAwait(false);
            }
        }

        var passed =
            string.IsNullOrEmpty(fatalError) &&
            steps.Count > 0 &&
            steps.All(s => s.Passed) &&
            unmountReport is { CleanUnmount: true, MountPointRemoved: true } &&
            postCatalog is { Ok: true, CapabilityDecision: "Writable" } &&
            remountVerified;

        return new MatrixRunReport(
            mode.ToString(),
            startedUtc,
            DateTime.UtcNow,
            passed,
            fsHostPath,
            fsHostSha256,
            fsHostBytes,
            observerPath,
            image ?? new DisposableApfsImageBuilder.CreatedImage("", 0, 0, 0, "", "", 0, "", false, 0, 0, 0, ""),
            mountRoot,
            mountStartupMs,
            steps,
            perfSummary,
            unmountReport,
            postCatalog,
            remountVerified,
            fatalError);
    }

    private static async Task RunComplaintBaselineStepsAsync(
        WinFspMountController controller,
        string mount,
        string localSource,
        string localScratch,
        List<StepResult> steps,
        Dictionary<string, string> survivingExpectedHashes,
        CancellationToken cancellationToken)
    {
        // Pre-seed a canary file directly via Win32 write before Shell ops so remount verifies unrelated preservation.
        var canaryRelative = Path.Combine("canary", "canary-preserve.bin");
        var canaryApfsPath = Path.Combine(mount, canaryRelative);
        Directory.CreateDirectory(Path.GetDirectoryName(canaryApfsPath)!);
        var canarySource = Path.Combine(localSource, "canary-preserve.bin");
        var canaryHash = CreateDeterministicFile(canarySource, 32 * 1024, seed: 11);
        File.Copy(canarySource, canaryApfsPath, overwrite: true);
        survivingExpectedHashes[canaryRelative] = canaryHash;

        // 1. Create folder via IFileOperation (exact Explorer New Folder flow)
        var before = CaptureTelemetry(controller);
        var mkdirRes = ShellFileOperationHarness.NewDirectory(mount, "New folder");
        var mkdirDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        var after = CaptureTelemetry(controller);
        var newFolderPath = Path.Combine(mount, "New folder");
        steps.Add(new StepResult(
            "baseline-new-folder",
            mkdirRes.Succeeded && Directory.Exists(newFolderPath),
            mkdirRes.ElapsedMs,
            mkdirDrain.ElapsedMs,
            mkdirRes.PerformHResult,
            mkdirRes.AnyOperationsAborted,
            0,
            null,
            null,
            mkdirRes.ErrorMessage ?? (Directory.Exists(newFolderPath) ? null : "New folder missing after NewItem"),
            ComputeStatusDelta(before, after)));

        // 2. Copy in 2 x 50 KB files via IFileOperation.CopyItems (exact consumer complaint scenario)
        var small50kA = Path.Combine(localSource, "photo-a-50kb.bin");
        var small50kB = Path.Combine(localSource, "photo-b-50kb.bin");
        var hash50kA = CreateDeterministicFile(small50kA, 50 * 1024, seed: 21);
        var hash50kB = CreateDeterministicFile(small50kB, 50 * 1024, seed: 22);

        before = CaptureTelemetry(controller);
        var copy2Res = ShellFileOperationHarness.CopyItems([small50kA, small50kB], newFolderPath);
        var copy2Drain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        after = CaptureTelemetry(controller);

        var dest50kA = Path.Combine(newFolderPath, "photo-a-50kb.bin");
        var dest50kB = Path.Combine(newFolderPath, "photo-b-50kb.bin");
        var actual50kA = File.Exists(dest50kA) ? ComputeSha256(dest50kA) : null;
        var actual50kB = File.Exists(dest50kB) ? ComputeSha256(dest50kB) : null;
        var copy2Ok = copy2Res.Succeeded && actual50kA == hash50kA && actual50kB == hash50kB;
        steps.Add(new StepResult(
            "baseline-copy-in-2x50kb",
            copy2Ok,
            copy2Res.ElapsedMs,
            copy2Drain.ElapsedMs,
            copy2Res.PerformHResult,
            copy2Res.AnyOperationsAborted,
            100 * 1024,
            $"{hash50kA},{hash50kB}",
            $"{actual50kA},{actual50kB}",
            copy2Res.ErrorMessage ?? (copy2Ok ? null : "2x50KB copy-in hash or existence mismatch"),
            ComputeStatusDelta(before, after)));

        // 3. Copy in 10 MiB file + copy out verification
        var largeSrc = Path.Combine(localSource, "video-10mb.bin");
        var largeHash = CreateDeterministicFile(largeSrc, 10 * 1024 * 1024, seed: 33);
        before = CaptureTelemetry(controller);
        var copyLargeIn = ShellFileOperationHarness.CopyItems([largeSrc], newFolderPath);
        var copyLargeDrain = await controller.WaitForDurableDrainAsync(20_000, cancellationToken).ConfigureAwait(false);
        after = CaptureTelemetry(controller);
        var largeApfsPath = Path.Combine(newFolderPath, "video-10mb.bin");
        var actualLargeInHash = File.Exists(largeApfsPath) ? ComputeSha256(largeApfsPath) : null;
        steps.Add(new StepResult(
            "baseline-copy-in-10mb",
            copyLargeIn.Succeeded && actualLargeInHash == largeHash,
            copyLargeIn.ElapsedMs,
            copyLargeDrain.ElapsedMs,
            copyLargeIn.PerformHResult,
            copyLargeIn.AnyOperationsAborted,
            10 * 1024 * 1024,
            largeHash,
            actualLargeInHash,
            copyLargeIn.ErrorMessage ?? (actualLargeInHash == largeHash ? null : "10MB copy-in hash mismatch"),
            ComputeStatusDelta(before, after)));

        var copyOutDir = Path.Combine(localScratch, "copy-out");
        Directory.CreateDirectory(copyOutDir);
        before = CaptureTelemetry(controller);
        var copyOut = ShellFileOperationHarness.CopyItems([largeApfsPath, dest50kA], copyOutDir);
        after = CaptureTelemetry(controller);
        var copyOutLargeHash = File.Exists(Path.Combine(copyOutDir, "video-10mb.bin"))
            ? ComputeSha256(Path.Combine(copyOutDir, "video-10mb.bin"))
            : null;
        var copyOutSmallHash = File.Exists(Path.Combine(copyOutDir, "photo-a-50kb.bin"))
            ? ComputeSha256(Path.Combine(copyOutDir, "photo-a-50kb.bin"))
            : null;
        steps.Add(new StepResult(
            "baseline-copy-out-10mb-and-50kb",
            copyOut.Succeeded && copyOutLargeHash == largeHash && copyOutSmallHash == hash50kA,
            copyOut.ElapsedMs,
            null,
            copyOut.PerformHResult,
            copyOut.AnyOperationsAborted,
            10 * 1024 * 1024 + 50 * 1024,
            $"{largeHash},{hash50kA}",
            $"{copyOutLargeHash},{copyOutSmallHash}",
            copyOut.ErrorMessage,
            ComputeStatusDelta(before, after)));

        // Keep large file for remount check after rename/move below.

        // 4. Rename file inside drive
        before = CaptureTelemetry(controller);
        var renameRes = ShellFileOperationHarness.RenameItem(dest50kA, "renamed-50kb.bin");
        var renameDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        after = CaptureTelemetry(controller);
        var renamedPath = Path.Combine(newFolderPath, "renamed-50kb.bin");
        var renameOk = renameRes.Succeeded && !File.Exists(dest50kA) && File.Exists(renamedPath) && ComputeSha256(renamedPath) == hash50kA;
        steps.Add(new StepResult(
            "baseline-rename-file",
            renameOk,
            renameRes.ElapsedMs,
            renameDrain.ElapsedMs,
            renameRes.PerformHResult,
            renameRes.AnyOperationsAborted,
            50 * 1024,
            hash50kA,
            File.Exists(renamedPath) ? ComputeSha256(renamedPath) : null,
            renameRes.ErrorMessage ?? (renameOk ? null : "Rename failed"),
            ComputeStatusDelta(before, after)));

        // 5. Same-volume move (cut/paste within drive)
        var targetSubfolderRes = ShellFileOperationHarness.NewDirectory(mount, "MovedHere");
        var movedHereDir = Path.Combine(mount, "MovedHere");
        before = CaptureTelemetry(controller);
        var sameVolMove = ShellFileOperationHarness.MoveItems([renamedPath, largeApfsPath], movedHereDir);
        var sameVolDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        after = CaptureTelemetry(controller);
        var movedSmall = Path.Combine(movedHereDir, "renamed-50kb.bin");
        var movedLarge = Path.Combine(movedHereDir, "video-10mb.bin");
        var sameVolOk = targetSubfolderRes.Succeeded && sameVolMove.Succeeded &&
                        !File.Exists(renamedPath) && !File.Exists(largeApfsPath) &&
                        File.Exists(movedSmall) && File.Exists(movedLarge) &&
                        ComputeSha256(movedSmall) == hash50kA &&
                        ComputeSha256(movedLarge) == largeHash;
        if (sameVolOk)
        {
            survivingExpectedHashes[Path.Combine("MovedHere", "renamed-50kb.bin")] = hash50kA;
            survivingExpectedHashes[Path.Combine("MovedHere", "video-10mb.bin")] = largeHash;
        }
        steps.Add(new StepResult(
            "baseline-same-volume-move",
            sameVolOk,
            sameVolMove.ElapsedMs,
            sameVolDrain.ElapsedMs,
            sameVolMove.PerformHResult,
            sameVolMove.AnyOperationsAborted,
            10 * 1024 * 1024 + 50 * 1024,
            $"{hash50kA},{largeHash}",
            $"{(File.Exists(movedSmall) ? ComputeSha256(movedSmall) : null)},{(File.Exists(movedLarge) ? ComputeSha256(movedLarge) : null)}",
            sameVolMove.ErrorMessage ?? (sameVolOk ? null : "Same-volume move verification failed"),
            ComputeStatusDelta(before, after)));

        // 6. Cross-volume move: drive:\gg\ 2 files -> local NTFS scratch dir simulating Downloads!
        var ggDirRes = ShellFileOperationHarness.NewDirectory(mount, "gg");
        var ggDir = Path.Combine(mount, "gg");
        var ggSrc1 = Path.Combine(localSource, "gg-one.bin");
        var ggSrc2 = Path.Combine(localSource, "gg-two.bin");
        var ggHash1 = CreateDeterministicFile(ggSrc1, 50 * 1024, seed: 41);
        var ggHash2 = CreateDeterministicFile(ggSrc2, 64 * 1024, seed: 42);
        var ggCopyIn = ShellFileOperationHarness.CopyItems([ggSrc1, ggSrc2], ggDir);
        var ggApfs1 = Path.Combine(ggDir, "gg-one.bin");
        var ggApfs2 = Path.Combine(ggDir, "gg-two.bin");
        var downloadsDir = Path.Combine(localScratch, "Downloads");
        Directory.CreateDirectory(downloadsDir);

        before = CaptureTelemetry(controller);
        var crossMove = ShellFileOperationHarness.MoveItems([ggApfs1, ggApfs2], downloadsDir);
        var crossDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        after = CaptureTelemetry(controller);
        var dl1 = Path.Combine(downloadsDir, "gg-one.bin");
        var dl2 = Path.Combine(downloadsDir, "gg-two.bin");
        var actualDl1 = File.Exists(dl1) ? ComputeSha256(dl1) : null;
        var actualDl2 = File.Exists(dl2) ? ComputeSha256(dl2) : null;
        var crossOk = ggDirRes.Succeeded && ggCopyIn.Succeeded && crossMove.Succeeded &&
                      !File.Exists(ggApfs1) && !File.Exists(ggApfs2) &&
                      actualDl1 == ggHash1 && actualDl2 == ggHash2;
        steps.Add(new StepResult(
            "baseline-cross-volume-move-gg-to-downloads",
            crossOk,
            crossMove.ElapsedMs,
            crossDrain.ElapsedMs,
            crossMove.PerformHResult,
            crossMove.AnyOperationsAborted,
            (50 + 64) * 1024,
            $"{ggHash1},{ggHash2}",
            $"{actualDl1},{actualDl2}",
            crossMove.ErrorMessage ?? (crossOk ? null : "Cross-volume move source removal or hash check failed"),
            ComputeStatusDelta(before, after)));

        // 7. Soft delete to real Windows Recycle Bin + inspect real $I/$R + SHQueryRecycleBinW + Restore + Empty!
        // SAFETY: Only run Recycle Bin COM/SHEmptyRecycleBinW when mountRoot is an actual drive root (X:\).
        // On a WinFsp directory mount under D:\, Windows routes soft-deletes and SHEmptyRecycleBinW to D:\$Recycle.Bin!
        var recycleSourceFile = dest50kB;
        if (!IsDriveRootMount(mount))
        {
            const string driveRequiredMsg =
                "Skipped Recycle Bin steps on directory mount to protect host D:\\$Recycle.Bin; requires drive-letter mount (M:\\), currently blocked unelevated by FsHost BuildWinFspMountPoint 0xc0000022.";
            steps.Add(new StepResult("baseline-soft-delete-to-recycle-bin", false, 0, null, null, false, 0, hash50kB, null, driveRequiredMsg));
            steps.Add(new StepResult("baseline-restore-from-recycle-bin", false, 0, null, null, false, 0, hash50kB, null, driveRequiredMsg));
            steps.Add(new StepResult("baseline-empty-recycle-bin", false, 0, null, null, false, 0, null, null, driveRequiredMsg));
        }
        else
        {
            before = CaptureTelemetry(controller);
            var softDel = ShellFileOperationHarness.SoftDeleteToRecycleBin(recycleSourceFile, suppressDialogs: false);
            var softDelDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
            after = CaptureTelemetry(controller);

            var rbQueryAfterDelete = ShellFileOperationHarness.QueryRecycleBin(mount);
            var rbEntries = ShellFileOperationHarness.InspectVolumeRecycleBinEntries(mount);
            var mountVolGuid = TryGetMountManagerVolumeGuid(mount, out var volGuidErr);
            var matchingEntry = rbEntries.FirstOrDefault(e =>
                string.Equals(e.OriginalPath, recycleSourceFile, StringComparison.OrdinalIgnoreCase));
            var softDelOk = softDel.Succeeded &&
                            !File.Exists(recycleSourceFile) &&
                            rbQueryAfterDelete.HResult >= 0 &&
                            rbQueryAfterDelete.ItemCount >= 1 &&
                            rbQueryAfterDelete.TotalSizeBytes >= 50 * 1024 &&
                            matchingEntry is { HeaderVersion: 2, PayloadExists: true } &&
                            matchingEntry.PayloadActualSizeBytes == 50 * 1024 &&
                            ComputeSha256(matchingEntry.PayloadFilePath) == hash50kB;
            var rbDiagSuffix = mountVolGuid is null
                ? $", MountMgrVolGuid=none (Win32={volGuidErr}; session-drive lacks \\\\?\\Volume{{...}}\\, elevated Admin required for MountMgr Recycle Bin)"
                : $", MountMgrVolGuid={mountVolGuid}";
            steps.Add(new StepResult(
                "baseline-soft-delete-to-recycle-bin",
                softDelOk,
                softDel.ElapsedMs,
                softDelDrain.ElapsedMs,
                softDel.PerformHResult,
                softDel.AnyOperationsAborted,
                50 * 1024,
                hash50kB,
                matchingEntry?.PayloadExists == true ? ComputeSha256(matchingEntry.PayloadFilePath) : null,
                softDel.ErrorMessage ?? (softDelOk ? null : $"Real Recycle Bin verification failed (QueryHR=0x{rbQueryAfterDelete.HResult:X8}, Items={rbQueryAfterDelete.ItemCount}, Matching$I={matchingEntry is not null}{rbDiagSuffix})"),
                ComputeStatusDelta(before, after),
                new { rbQueryAfterDelete, mountVolGuid, volGuidErr, matchingEntry }));

            // 8. Restore recycled item via real Shell Restore (IContextMenu 'undelete')
            var restoreRes = ShellFileOperationHarness.RestoreFromRecycleBin(mount, recycleSourceFile);
            var restoreDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
            var restoredHash = File.Exists(recycleSourceFile) ? ComputeSha256(recycleSourceFile) : null;
            var restoreOk = restoreRes.Succeeded && restoredHash == hash50kB;
            if (restoreOk)
            {
                survivingExpectedHashes[Path.Combine("New folder", "photo-b-50kb.bin")] = hash50kB;
            }
            steps.Add(new StepResult(
                "baseline-restore-from-recycle-bin",
                restoreOk,
                restoreRes.ElapsedMs,
                restoreDrain.ElapsedMs,
                restoreRes.PerformHResult,
                restoreRes.AnyOperationsAborted,
                50 * 1024,
                hash50kB,
                restoredHash,
                restoreRes.ErrorMessage ?? (restoreOk ? null : "Shell Recycle Bin restore failed"),
                null));

            // 9. Soft-delete a second throwaway file then EmptyRecycleBin via SHEmptyRecycleBinW
            var trashSrc = Path.Combine(localSource, "trash-for-empty.bin");
            CreateDeterministicFile(trashSrc, 16 * 1024, seed: 51);
            var trashCopy = ShellFileOperationHarness.CopyItems([trashSrc], ggDir);
            var trashApfs = Path.Combine(ggDir, "trash-for-empty.bin");
            var trashSoftDel = ShellFileOperationHarness.SoftDeleteToRecycleBin(trashApfs, suppressDialogs: false);
            var emptyWatch = Stopwatch.StartNew();
            var emptyHr = ShellFileOperationHarness.EmptyRecycleBin(mount);
            emptyWatch.Stop();
            var emptyDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
            var rbAfterEmpty = ShellFileOperationHarness.QueryRecycleBin(mount);
            var entriesAfterEmpty = ShellFileOperationHarness.InspectVolumeRecycleBinEntries(mount);
            var emptyOk = trashCopy.Succeeded && trashSoftDel.Succeeded && emptyHr >= 0 &&
                          rbAfterEmpty.HResult >= 0 && rbAfterEmpty.ItemCount == 0 && entriesAfterEmpty.Count == 0;
            steps.Add(new StepResult(
                "baseline-empty-recycle-bin",
                emptyOk,
                Math.Round(emptyWatch.Elapsed.TotalMilliseconds, 3),
                emptyDrain.ElapsedMs,
                emptyHr,
                false,
                16 * 1024,
                null,
                null,
                emptyOk ? null : $"EmptyRecycleBin failed (emptyHR=0x{emptyHr:X8}, remaining={rbAfterEmpty.ItemCount}, entries={entriesAfterEmpty.Count})",
                null));
        }

        // 10. Permanent Shift+Delete via IFileOperation (no FOF_ALLOWUNDO)
        var permSrc = Path.Combine(localSource, "shift-delete.bin");
        CreateDeterministicFile(permSrc, 24 * 1024, seed: 61);
        var permCopy = ShellFileOperationHarness.CopyItems([permSrc], ggDir);
        var permApfs = Path.Combine(ggDir, "shift-delete.bin");
        before = CaptureTelemetry(controller);
        var permDel = ShellFileOperationHarness.PermanentDelete(permApfs);
        var permDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        after = CaptureTelemetry(controller);
        var rbCountOk = !IsDriveRootMount(mount) || ShellFileOperationHarness.QueryRecycleBin(mount).ItemCount == 0;
        var permOk = permCopy.Succeeded && permDel.Succeeded && !File.Exists(permApfs) && rbCountOk;
        steps.Add(new StepResult(
            "baseline-permanent-shift-delete",
            permOk,
            permDel.ElapsedMs,
            permDrain.ElapsedMs,
            permDel.PerformHResult,
            permDel.AnyOperationsAborted,
            24 * 1024,
            null,
            null,
            permDel.ErrorMessage ?? (permOk ? null : "Permanent delete failed or unexpectedly recycled item"),
            ComputeStatusDelta(before, after)));
    }

    private static async Task RunExtendedMatrixStepsAsync(
        WinFspMountController controller,
        string mount,
        string localSource,
        string localScratch,
        List<StepResult> steps,
        Dictionary<string, string> survivingExpectedHashes,
        CancellationToken cancellationToken)
    {
        // Edge sizes (0B, 1B, 4095B, 4096B, 4097B) + Unicode/Spaces + NewFile via Shell
        var matrixDirRes = ShellFileOperationHarness.NewDirectory(mount, "MatrixEdge");
        var matrixDir = Path.Combine(mount, "MatrixEdge");
        var edgeSpecs = new (string Name, int Size, int Seed)[]
        {
            ("zero.bin", 0, 100),
            ("one-byte.dat", 1, 101),
            ("edge-4095.bin", 4095, 102),
            ("edge-4096.bin", 4096, 103),
            ("edge-4097.bin", 4097, 104),
            ("notes with spaces.txt", 1536, 105),
            ("中文-文件-\U0001F680.bin", 8192, 106),
        };
        var sourceFiles = new List<string>();
        var expectedHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;
        foreach (var (name, size, seed) in edgeSpecs)
        {
            var src = Path.Combine(localSource, name);
            var h = CreateDeterministicFile(src, size, seed);
            sourceFiles.Add(src);
            expectedHashes[name] = h;
            totalBytes += size;
        }

        var edgeCopy = ShellFileOperationHarness.CopyItems(sourceFiles, matrixDir);
        var edgeDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        var edgeHashesMatch = edgeCopy.Succeeded && edgeSpecs.All(spec =>
        {
            var p = Path.Combine(matrixDir, spec.Name);
            return File.Exists(p) && ComputeSha256(p) == expectedHashes[spec.Name];
        });
        if (edgeHashesMatch)
        {
            foreach (var spec in edgeSpecs)
            {
                survivingExpectedHashes[Path.Combine("MatrixEdge", spec.Name)] = expectedHashes[spec.Name];
            }
        }
        steps.Add(new StepResult(
            "matrix-edge-sizes-and-unicode",
            matrixDirRes.Succeeded && edgeHashesMatch,
            edgeCopy.ElapsedMs,
            edgeDrain.ElapsedMs,
            edgeCopy.PerformHResult,
            edgeCopy.AnyOperationsAborted,
            totalBytes,
            null,
            null,
            edgeCopy.ErrorMessage ?? (edgeHashesMatch ? null : "Edge/Unicode file hash mismatch")));

        // Overwrite replace via Shell IFileOperation.CopyItems
        var overwriteSrc = Path.Combine(localSource, "edge-4097.bin");
        var newOverwriteHash = CreateDeterministicFile(overwriteSrc, 6000, seed: 202);
        var overwriteRes = ShellFileOperationHarness.CopyItems([overwriteSrc], matrixDir, overwrite: true);
        var overwriteDrain = await controller.WaitForDurableDrainAsync(15_000, cancellationToken).ConfigureAwait(false);
        var overwriteApfs = Path.Combine(matrixDir, "edge-4097.bin");
        var actualOverwriteHash = File.Exists(overwriteApfs) ? ComputeSha256(overwriteApfs) : null;
        if (overwriteRes.Succeeded && actualOverwriteHash == newOverwriteHash)
        {
            survivingExpectedHashes[Path.Combine("MatrixEdge", "edge-4097.bin")] = newOverwriteHash;
        }
        steps.Add(new StepResult(
            "matrix-overwrite-replace",
            overwriteRes.Succeeded && actualOverwriteHash == newOverwriteHash,
            overwriteRes.ElapsedMs,
            overwriteDrain.ElapsedMs,
            overwriteRes.PerformHResult,
            overwriteRes.AnyOperationsAborted,
            6000,
            newOverwriteHash,
            actualOverwriteHash,
            overwriteRes.ErrorMessage,
            null));

        // Shell NewItem file creation + Notepad-style save/replace + Case-only rename
        var newFileRes = ShellFileOperationHarness.NewFile(matrixDir, "created-by-shell.txt");
        var newFilePath = Path.Combine(matrixDir, "created-by-shell.txt");
        var caseRenameTarget = "Created-By-Shell.txt";
        var caseRenameRes = ShellFileOperationHarness.RenameItem(newFilePath, caseRenameTarget);
        var caseRenamedPath = Path.Combine(matrixDir, caseRenameTarget);
        var exactEntryPresent = Directory.EnumerateFileSystemEntries(matrixDir)
            .Select(Path.GetFileName)
            .Any(name => string.Equals(name, caseRenameTarget, StringComparison.Ordinal));
        if (newFileRes.Succeeded && caseRenameRes.Succeeded && exactEntryPresent)
        {
            survivingExpectedHashes[Path.Combine("MatrixEdge", caseRenameTarget)] = ComputeSha256(caseRenamedPath);
        }
        steps.Add(new StepResult(
            "matrix-shell-newfile-and-case-only-rename",
            newFileRes.Succeeded && caseRenameRes.Succeeded && exactEntryPresent,
            newFileRes.ElapsedMs + caseRenameRes.ElapsedMs,
            null,
            caseRenameRes.PerformHResult,
            caseRenameRes.AnyOperationsAborted,
            0,
            null,
            null,
            caseRenameRes.ErrorMessage ?? (exactEntryPresent ? null : "Case-only renamed entry not observed with exact casing"),
            null));

        // Task 1 regression check: deleting the last child of a directory must NOT cause
        // opening/closing that empty parent directory with DELETE access (without delete disposition)
        // to delete the parent directory!
        var task1Watch = Stopwatch.StartNew();
        var parentDir = Path.Combine(mount, "Task1EmptyParentGuard");
        Directory.CreateDirectory(parentDir);
        var childFile = Path.Combine(parentDir, "only-child.bin");
        File.WriteAllBytes(childFile, new byte[4096]);
        var delChild = ShellFileOperationHarness.PermanentDelete(childFile);
        var survivedDeleteAccessOpen = false;
        if (delChild.Succeeded && !File.Exists(childFile) && Directory.Exists(parentDir))
        {
            // Open directory with DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, do NOT set delete disposition, close handle.
            using (var hDir = CreateFileW(
                       parentDir,
                       0x00010000u | 0x00000080u | 0x00100000u, // DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
                       FileShare.ReadWrite | FileShare.Delete,
                       IntPtr.Zero,
                       FileMode.Open,
                       0x02000000u, // FILE_FLAG_BACKUP_SEMANTICS
                       IntPtr.Zero))
            {
                if (hDir.IsInvalid)
                {
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Failed to open parent dir with DELETE access.");
                }
            }
            survivedDeleteAccessOpen = Directory.Exists(parentDir);
        }
        var explicitDirDelete = survivedDeleteAccessOpen
            ? ShellFileOperationHarness.PermanentDelete(parentDir)
            : new ShellFileOperationHarness.ShellOpResult(false, -1, -1, false, 0, false, [], [], "Parent disappeared before explicit delete");
        task1Watch.Stop();
        var task1Ok = delChild.Succeeded && survivedDeleteAccessOpen && explicitDirDelete.Succeeded && !Directory.Exists(parentDir);
        steps.Add(new StepResult(
            "matrix-empty-parent-delete-access-guard",
            task1Ok,
            Math.Round(task1Watch.Elapsed.TotalMilliseconds, 3),
            null,
            explicitDirDelete.PerformHResult,
            explicitDirDelete.AnyOperationsAborted,
            0,
            null,
            null,
            task1Ok ? null : (survivedDeleteAccessOpen ? explicitDirDelete.ErrorMessage : "TASK 1 BUG REPRODUCED: empty parent disappeared on DELETE-access open/close without delete disposition!"),
            null));
    }

    private static async Task<bool> VerifySurvivingHashesOnFreshRemountAsync(
        string fsHostPath,
        DisposableApfsImageBuilder.CreatedImage existingImage,
        string remountScratchRoot,
        IReadOnlyDictionary<string, string> expectedRelativeHashes,
        bool useDirectoryMount,
        CancellationToken cancellationToken,
        List<StepResult> steps)
    {
        if (expectedRelativeHashes.Count == 0)
        {
            return true;
        }

        // Remount the exact mutated image read-only via WinFsp using a fresh run dir without recreating the image.
        Directory.CreateDirectory(remountScratchRoot);
        var signalsDir = Path.Combine(remountScratchRoot, "signals");
        var statusDir = Path.Combine(remountScratchRoot, "status");
        var spoolDir = Path.Combine(remountScratchRoot, "spool");
        var runtimeDir = Path.Combine(remountScratchRoot, "runtime");
        var tempDir = Path.Combine(remountScratchRoot, "temp");
        var manifestDir = Path.Combine(remountScratchRoot, "manifests");
        var controlDir = Path.Combine(remountScratchRoot, "control");
        foreach (var dir in new[] { signalsDir, statusDir, spoolDir, runtimeDir, tempDir, manifestDir, controlDir })
        {
            Directory.CreateDirectory(dir);
        }

        string mountRoot;
        string tokenTag;
        if (useDirectoryMount)
        {
            mountRoot = Path.Combine(remountScratchRoot, "mnt");
            if (Directory.Exists(mountRoot)) Directory.Delete(mountRoot, recursive: true);
            tokenTag = "dir";
        }
        else
        {
            var letter = WinFspMountController.SelectUnusedDriveLetter(null);
            mountRoot = $"{letter}:\\";
            tokenTag = letter.ToString();
        }
        var recoveryIdentity = WinFspMountController.BuildRecoveryIdentity(existingImage, "remount");
        var manifest = ApfsAccess.Backend.Native.ContainerManifestWriter.WriteManifest(
            existingImage.ContainerUuidHex,
            existingImage.ImagePath,
            (ulong)existingImage.PartitionOffsetBytes,
            [
                new ApfsAccess.Backend.Native.ContainerManifestVolume(
                    existingImage.VolumeObjectId,
                    existingImage.ContainerUuidHex,
                    existingImage.VolumeName,
                    mountRoot,
                    RequestedWrite: false,
                    RecoveryIdentity: recoveryIdentity,
                    InitiallyActive: true),
            ],
            manifestDir);

        var lifetimePath = Path.Combine(signalsDir, $"remount_{tokenTag}.alive");
        var gatePath = Path.Combine(signalsDir, $"remount_{tokenTag}.gate");
        var gateToken = Guid.NewGuid().ToString("N");
        var statusPath = Path.Combine(statusDir, $"remount_{tokenTag}.status.json");
        var controlPath = Path.Combine(controlDir, $"remount_{tokenTag}.control");
        var controlToken = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");

        using var lease = new FileStream(lifetimePath, FileMode.CreateNew, FileAccess.ReadWrite,
            FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.DeleteOnClose);
        lease.Write("alive"u8);
        lease.Flush();
        await File.WriteAllTextAsync(gatePath, gateToken, cancellationToken).ConfigureAwait(false);

        var psi = new ProcessStartInfo
        {
            FileName = fsHostPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(fsHostPath) ?? Environment.CurrentDirectory,
        };
        psi.Environment["TEMP"] = tempDir;
        psi.Environment["TMP"] = tempDir;
        psi.Environment["APFSACCESS_SPOOL_ROOT"] = spoolDir;
        psi.Environment["APFSACCESS_RUNTIME_ROOT"] = runtimeDir;
        foreach (var arg in new[]
        {
            "--container-manifest", manifest.ManifestPath,
            "--container-manifest-sha256", manifest.ManifestSha256,
            "--container-control-file", controlPath,
            "--container-control-token", controlToken,
            "--readonly",
            "--lifetime-file", lifetimePath,
            "--parent-pid", Environment.ProcessId.ToString(),
            "--startup-gate-file", gatePath,
            "--startup-gate-token", gateToken,
            "--status-file", statusPath,
        })
        {
            psi.ArgumentList.Add(arg);
        }

        var watch = Stopwatch.StartNew();
        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start remount FsHost.");
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (DateTime.UtcNow < deadline && !Directory.Exists(mountRoot))
            {
                if (process.HasExited)
                {
                    steps.Add(new StepResult("remount-verify-hashes", false, watch.Elapsed.TotalMilliseconds, null, null, false, 0, null, null, $"Remount FsHost exited ({process.ExitCode})"));
                    return false;
                }
                await Task.Delay(50, cancellationToken).ConfigureAwait(false);
            }

            if (!Directory.Exists(mountRoot))
            {
                steps.Add(new StepResult("remount-verify-hashes", false, watch.Elapsed.TotalMilliseconds, null, null, false, 0, null, null, "Remount drive did not appear."));
                return false;
            }

            var mismatches = new List<string>();
            foreach (var (rel, expectedHash) in expectedRelativeHashes)
            {
                var full = Path.Combine(mountRoot, rel);
                if (!File.Exists(full))
                {
                    mismatches.Add($"missing:{rel}");
                    continue;
                }
                var actual = ComputeSha256(full);
                if (!string.Equals(actual, expectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    mismatches.Add($"hash:{rel}:{expectedHash}->{actual}");
                }
            }

            watch.Stop();
            var ok = mismatches.Count == 0;
            steps.Add(new StepResult(
                "remount-verify-hashes",
                ok,
                Math.Round(watch.Elapsed.TotalMilliseconds, 3),
                null,
                null,
                false,
                0,
                null,
                null,
                ok ? null : string.Join("; ", mismatches)));
            return ok;
        }
        finally
        {
            lease.Dispose();
            try
            {
                if (!process.WaitForExit(15_000))
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(5_000);
                }
            }
            catch
            {
            }
        }
    }

    private static string CreateDeterministicFile(string path, int bytesLength, int seed)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var buffer = new byte[Math.Min(bytesLength, 65536)];
        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
        {
            var remaining = bytesLength;
            var pos = 0;
            while (remaining > 0)
            {
                var chunk = Math.Min(buffer.Length, remaining);
                for (var i = 0; i < chunk; i++)
                {
                    buffer[i] = (byte)((seed * 31 + pos + i) & 0xFF);
                }
                fs.Write(buffer, 0, chunk);
                remaining -= chunk;
                pos += chunk;
            }
            fs.Flush(true);
        }
        return ComputeSha256(path);
    }

    public static string ComputeSha256(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexStringLower(SHA256.HashData(stream));
    }

    private sealed record TelemetrySample(JsonElement? Status, JsonElement? Callback);

    private static TelemetrySample CaptureTelemetry(WinFspMountController controller)
        => new(controller.ReadStatusJson(), controller.ReadCallbackTelemetryJson());

    private static bool IsDriveRootMount(string mount)
        => mount.Length is 2 or 3 &&
           char.IsLetter(mount[0]) &&
           mount[1] == ':' &&
           (mount.Length == 2 || mount[2] == '\\' || mount[2] == '/');

    private static IReadOnlyDictionary<string, double>? ComputeStatusDelta(TelemetrySample before, TelemetrySample after)
    {
        var bMap = FlattenCounters(before);
        var aMap = FlattenCounters(after);
        var delta = new SortedDictionary<string, double>(StringComparer.Ordinal);
        foreach (var (key, val) in aMap)
        {
            if (bMap.TryGetValue(key, out var prev))
            {
                var diff = Math.Round(val - prev, 3);
                if (Math.Abs(diff) > 0.0001)
                {
                    delta[key] = diff;
                }
            }
            else if (Math.Abs(val) > 0.0001)
            {
                delta[key] = Math.Round(val, 3);
            }
        }
        return delta;
    }

    private static Dictionary<string, double> FlattenCounters(TelemetrySample sample)
    {
        var map = new Dictionary<string, double>(StringComparer.Ordinal);
        if (sample.Status is { } status)
        {
            if (status.TryGetProperty("commitDiagnostics", out var cd) && cd.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in cd.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.Number)
                    {
                        map[$"commit.{prop.Name}"] = prop.Value.GetDouble();
                    }
                }
            }
            JsonElement? volEl = null;
            if (status.TryGetProperty("volumes", out var vols) &&
                vols.ValueKind == JsonValueKind.Array &&
                vols.GetArrayLength() > 0)
            {
                volEl = vols[0];
            }
            else if (status.TryGetProperty("walAcceptedSequence", out _))
            {
                volEl = status;
            }

            if (volEl is { } vol)
            {
                foreach (var scalar in new[]
                {
                    "walDurableAppendCount", "walDurableAppendMicroseconds",
                    "payloadSpoolPayloadOnlyFlushCount", "payloadSpoolPayloadOnlyFlushMicroseconds",
                    "payloadSpoolDurableFlushCount", "payloadSpoolDurableFlushMicroseconds",
                    "payloadSpoolSyncCount", "payloadSpoolSyncMicroseconds",
                    "deferredCloseCommitCount", "walAcceptedSequence", "walApfsDurableSequence", "walCleanupSequence",
                })
                {
                    if (vol.TryGetProperty(scalar, out var el) && el.ValueKind == JsonValueKind.Number)
                    {
                        map[scalar] = el.GetDouble();
                    }
                }
                if (vol.TryGetProperty("performance", out var perf) && perf.ValueKind == JsonValueKind.Object)
                {
                    ExtractNestedPerfGroups(perf, map);
                }
                ExtractNestedPerfGroups(vol, map);
            }
        }

        if (sample.Callback is { } cb)
        {
            if (cb.TryGetProperty("callbackDispatcherSaturationCount", out var sat) && sat.ValueKind == JsonValueKind.Number)
            {
                map["callbackDispatcherSaturationCount"] = sat.GetDouble();
            }
            if (cb.TryGetProperty("performance", out var cbPerf) && cbPerf.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in cbPerf.EnumerateObject())
                {
                    if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                    if (prop.Value.TryGetProperty("count", out var cEl) && cEl.ValueKind == JsonValueKind.Number)
                    {
                        map[$"cb.{prop.Name}.count"] = cEl.GetDouble();
                    }
                    if (prop.Value.TryGetProperty("totalUs", out var uEl) && uEl.ValueKind == JsonValueKind.Number)
                    {
                        map[$"cb.{prop.Name}.totalMs"] = Math.Round(uEl.GetDouble() / 1000.0, 3);
                    }
                }
            }
        }

        return map;
    }

    private static void ExtractNestedPerfGroups(JsonElement perf, Dictionary<string, double> map)
    {
        foreach (var groupName in new[] { "callbacks", "stages", "commitOrigins" })
        {
            if (!perf.TryGetProperty(groupName, out var grp) || grp.ValueKind != JsonValueKind.Object) continue;
            foreach (var prop in grp.EnumerateObject())
            {
                if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                foreach (var leaf in prop.Value.EnumerateObject())
                {
                    if (leaf.Value.ValueKind == JsonValueKind.Number &&
                        leaf.Name is "count" or "totalMs" or "totalUs" or "attempts" or "committed" or "nothingToCommit" or "failed")
                    {
                        map[$"{groupName}.{prop.Name}.{leaf.Name}"] = leaf.Value.GetDouble();
                    }
                }
            }
        }
    }

    private static PerfSummary? ExtractPerfSummary(
        JsonElement? initialStatus,
        JsonElement? preUnmountStatus,
        JsonElement? postUnmountStatus,
        JsonElement? callbackJson)
    {
        var callbacks = new SortedDictionary<string, CallbackStat>(StringComparer.Ordinal);
        var stages = new SortedDictionary<string, CallbackStat>(StringComparer.Ordinal);
        var origins = new SortedDictionary<string, CommitOriginStat>(StringComparer.Ordinal);
        var spoolAndWal = new SortedDictionary<string, double>(StringComparer.Ordinal);

        var diagStatus = postUnmountStatus ?? preUnmountStatus;
        if (diagStatus is { } ds &&
            ds.TryGetProperty("commitDiagnostics", out var cd) &&
            cd.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in cd.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Number)
                {
                    spoolAndWal[$"commitDiagnostics.{prop.Name}"] = prop.Value.GetDouble();
                }
            }
        }

        var volStatus = preUnmountStatus ?? postUnmountStatus;
        if (volStatus is { } status)
        {
            JsonElement? volEl = null;
            if (status.TryGetProperty("volumes", out var vols) &&
                vols.ValueKind == JsonValueKind.Array &&
                vols.GetArrayLength() > 0)
            {
                volEl = vols[0];
            }
            else if (status.TryGetProperty("walAcceptedSequence", out _))
            {
                volEl = status;
            }

            if (volEl is { } vol)
            {
                foreach (var name in new[]
                {
                    "deferredCloseCommitCount", "groupedAcceptanceBatchCount", "groupedAcceptanceRolloverCount",
                    "payloadSpoolAppendDirectCount", "payloadSpoolAppendMergedCount",
                    "payloadSpoolPayloadOnlyFlushCount", "payloadSpoolPayloadOnlyFlushMicroseconds",
                    "payloadSpoolDurableFlushCount", "payloadSpoolDurableFlushMicroseconds",
                    "payloadSpoolSyncCount", "payloadSpoolSyncMicroseconds",
                    "walDurableAppendCount", "walDurableAppendMicroseconds",
                    "walAcceptedSequence", "walApfsDurableSequence", "walCleanupSequence",
                })
                {
                    if (vol.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.Number)
                    {
                        spoolAndWal[name] = el.GetDouble();
                    }
                }

                static double ReadMs(JsonElement obj, string msName, string usName)
                    => obj.TryGetProperty(msName, out var msEl) && msEl.ValueKind == JsonValueKind.Number
                        ? msEl.GetDouble()
                        : (obj.TryGetProperty(usName, out var usEl) && usEl.ValueKind == JsonValueKind.Number
                            ? usEl.GetDouble() / 1000.0
                            : 0);

                void ExtractStagesAndOrigins(JsonElement container)
                {
                    if (container.TryGetProperty("stages", out var stEl) && stEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in stEl.EnumerateObject())
                        {
                            var c = prop.Value.TryGetProperty("count", out var ce) ? ce.GetUInt64() : 0;
                            if (c == 0) continue;
                            stages[prop.Name] = new CallbackStat(
                                c,
                                Math.Round(ReadMs(prop.Value, "totalMs", "totalUs"), 3),
                                Math.Round(ReadMs(prop.Value, "maxMs", "maxUs"), 3));
                        }
                    }

                    if (container.TryGetProperty("commitOrigins", out var coEl) && coEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in coEl.EnumerateObject())
                        {
                            var attempts = prop.Value.TryGetProperty("attempts", out var ae) ? ae.GetUInt64() : 0;
                            if (attempts == 0) continue;
                            origins[prop.Name] = new CommitOriginStat(
                                attempts,
                                prop.Value.TryGetProperty("committed", out var ce) ? ce.GetUInt64() : 0,
                                prop.Value.TryGetProperty("nothingToCommit", out var ne) ? ne.GetUInt64() : 0,
                                prop.Value.TryGetProperty("failed", out var fe) ? fe.GetUInt64() : 0,
                                Math.Round(ReadMs(prop.Value, "totalMs", "totalUs"), 3));
                        }
                    }
                }

                if (vol.TryGetProperty("performance", out var perf) && perf.ValueKind == JsonValueKind.Object)
                {
                    if (perf.TryGetProperty("callbacks", out var cbEl) && cbEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in cbEl.EnumerateObject())
                        {
                            var c = prop.Value.TryGetProperty("count", out var ce) ? ce.GetUInt64() : 0;
                            if (c == 0) continue;
                            callbacks[prop.Name] = new CallbackStat(
                                c,
                                Math.Round(ReadMs(prop.Value, "totalMs", "totalUs"), 3),
                                Math.Round(ReadMs(prop.Value, "maxMs", "maxUs"), 3));
                        }
                    }
                    else
                    {
                        // WriteContainerStatusFile writes flat callback entries directly inside volumes[0].performance.
                        foreach (var prop in perf.EnumerateObject())
                        {
                            if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                            var c = prop.Value.TryGetProperty("count", out var ce) ? ce.GetUInt64() : 0;
                            if (c == 0) continue;
                            callbacks[prop.Name] = new CallbackStat(
                                c,
                                Math.Round(ReadMs(prop.Value, "totalMs", "totalUs"), 3),
                                Math.Round(ReadMs(prop.Value, "maxMs", "maxUs"), 3));
                        }
                    }

                    ExtractStagesAndOrigins(perf);
                }

                // WriteContainerStatusFile writes stages and commitOrigins as direct children of volumes[0].
                ExtractStagesAndOrigins(vol);
            }
        }

        if (callbackJson is { } cbRoot)
        {
            if (cbRoot.TryGetProperty("callbackDispatcherSaturationCount", out var sat) && sat.ValueKind == JsonValueKind.Number)
            {
                spoolAndWal["callbackDispatcherSaturationCount"] = sat.GetDouble();
            }
            if (cbRoot.TryGetProperty("performance", out var cbPerf) && cbPerf.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in cbPerf.EnumerateObject())
                {
                    if (prop.Value.ValueKind != JsonValueKind.Object) continue;
                    var c = prop.Value.TryGetProperty("count", out var ce) ? ce.GetUInt64() : 0;
                    if (c == 0) continue;
                    var totalUs = prop.Value.TryGetProperty("totalUs", out var ue) ? ue.GetDouble() : 0;
                    var maxUs = prop.Value.TryGetProperty("maxUs", out var me) ? me.GetDouble() : 0;
                    callbacks[prop.Name] = new CallbackStat(c, Math.Round(totalUs / 1000.0, 3), Math.Round(maxUs / 1000.0, 3));
                }
            }
        }

        var topSpans = new List<LatencySpanRecord>();
        ulong droppedBegins = 0, completed = 0;
        if (callbackJson is not null &&
            callbackJson.Value.TryGetProperty("latency", out var lat) &&
            lat.ValueKind == JsonValueKind.Object)
        {
            droppedBegins = lat.TryGetProperty("droppedBegins", out var db) ? db.GetUInt64() : 0;
            completed = lat.TryGetProperty("completed", out var comp) ? comp.GetUInt64() : 0;
            if (lat.TryGetProperty("history", out var hist) && hist.ValueKind == JsonValueKind.Array)
            {
                foreach (var evt in hist.EnumerateArray())
                {
                    var start = evt.TryGetProperty("startUs", out var s) ? s.GetUInt64() : 0;
                    var end = evt.TryGetProperty("endUs", out var e) ? e.GetUInt64() : 0;
                    if (end < start) continue;
                    var args = evt.TryGetProperty("args", out var aEl) && aEl.ValueKind == JsonValueKind.Array
                        ? aEl.EnumerateArray().Select(x => x.GetUInt64()).ToArray()
                        : [];
                    topSpans.Add(new LatencySpanRecord(
                        evt.TryGetProperty("name", out var n) ? (n.GetString() ?? "") : "",
                        evt.TryGetProperty("thread", out var t) ? t.GetUInt64() : 0,
                        Math.Round((end - start) / 1000.0, 3),
                        args));
                }
            }
        }

        return new PerfSummary(
            callbacks,
            stages,
            origins,
            spoolAndWal,
            topSpans.OrderByDescending(s => s.DurationMs).Take(25).ToArray(),
            droppedBegins,
            completed);
    }

    public static string SerializeReport(MatrixRunReport report)
        => JsonSerializer.Serialize(report, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        });

    private static string? TryGetMountManagerVolumeGuid(string mountRoot, out int lastError)
    {
        var sb = new System.Text.StringBuilder(256);
        if (GetVolumeNameForVolumeMountPointW(mountRoot.EndsWith('\\') ? mountRoot : mountRoot + "\\", sb, sb.Capacity))
        {
            lastError = 0;
            return sb.ToString();
        }
        lastError = Marshal.GetLastWin32Error();
        return null;
    }

    [DllImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(
        string lpszVolumeMountPoint,
        System.Text.StringBuilder lpszVolumeName,
        int cchBufferLength);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        FileShare dwShareMode,
        IntPtr lpSecurityAttributes,
        FileMode dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);
}
