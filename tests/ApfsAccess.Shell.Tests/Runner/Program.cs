using ApfsAccess.Shell.Tests;

var mode = ConsumerShellMatrixRunner.RunMode.All;
string? fsHostPath = null;
string? observerPath = null;
string? scratchRoot = null;
string? outputJson = null;
var imageSizeMiB = 64;
var caseSensitive = false;
var enableMoveTrace = false;
var useDirectoryMount = false;
var singleVolume = false;
var deferFreshFileCohort = false;

for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--mode" when i + 1 < args.Length:
            mode = args[++i].ToLowerInvariant() switch
            {
                "baseline" or "perf" => ConsumerShellMatrixRunner.RunMode.ComplaintBaseline,
                "matrix" => ConsumerShellMatrixRunner.RunMode.FullMatrix,
                "all" => ConsumerShellMatrixRunner.RunMode.All,
                var other => throw new ArgumentException($"Unknown --mode '{other}'."),
            };
            break;
        case "--fshost" when i + 1 < args.Length:
            fsHostPath = args[++i];
            break;
        case "--observer" when i + 1 < args.Length:
            observerPath = args[++i];
            break;
        case "--scratch-root" when i + 1 < args.Length:
            scratchRoot = args[++i];
            break;
        case "--output" when i + 1 < args.Length:
            outputJson = args[++i];
            break;
        case "--size-mib" when i + 1 < args.Length:
            imageSizeMiB = int.Parse(args[++i]);
            break;
        case "--case-sensitive":
            caseSensitive = true;
            break;
        case "--trace-moves":
            enableMoveTrace = true;
            break;
        case "--directory-mount":
            useDirectoryMount = true;
            break;
        case "--single-volume":
            singleVolume = true;
            break;
        case "--defer-fresh-file-cohort":
            deferFreshFileCohort = true;
            break;
        default:
            throw new ArgumentException($"Unknown argument: {args[i]}");
    }
}

var report = await ConsumerShellMatrixRunner.ExecuteAsync(
    mode,
    new WinFspMountController.MountOptions(
        FsHostPath: fsHostPath,
        ObserverPath: observerPath,
        ScratchRoot: scratchRoot,
        ImageSizeMiB: imageSizeMiB,
        CaseSensitive: caseSensitive,
        EnablePerfCounters: true,
        EnableMoveTrace: enableMoveTrace,
        UseDirectoryMount: useDirectoryMount,
        SingleVolumeMode: singleVolume,
        DeferFreshFileCohort: deferFreshFileCohort));

var json = ConsumerShellMatrixRunner.SerializeReport(report);
if (!string.IsNullOrWhiteSpace(outputJson))
{
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outputJson))!);
    await File.WriteAllTextAsync(outputJson, json);
}

Console.WriteLine(json);
return report.Passed ? 0 : 1;
