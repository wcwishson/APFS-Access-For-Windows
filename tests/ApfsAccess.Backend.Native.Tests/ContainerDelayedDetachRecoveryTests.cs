using System.Collections.Concurrent;
using System.Diagnostics;
using System.Reflection;
using System.Text.Json.Nodes;
using ApfsAccess.Core;

namespace ApfsAccess.Backend.Native.Tests;

public sealed partial class ContainerSessionRoutingTests
{
    [Fact]
    public async Task Eject_SucceedsAfterDelayedStatusFlushAndReapsDrainedPoisonedGroup()
    {
        using var temp = DTempDirectory.Create("detach-delayed-flush-recovery");
        var launched = new List<string[]>();
        var visibility = new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        var backend = await CreateProbedBackendAsync(
            temp,
            ObserverEvidenceJson.BuildSingleContainer(
                ContainerHexA,
                [new ObserverEvidenceJson.VolumeJson("Data", 101),
                 new ObserverEvidenceJson.VolumeJson("Archive", 102)],
                devicePath: Path.Combine(temp.Path, "fixture.apfs.img")),
            launched,
            visibility);

        var planned = BuildPlanned(backend, ["R", "S"], MountAccessMode.ReadOnly);
        backend.StartContainerGroupOwner(new NativeApfsBackend.ContainerMountPlan(ContainerHexA, planned));
        visibility["R:\\"] = true;
        visibility["S:\\"] = true;
        var ownerPid = GetContainerOwnerPid(backend, ContainerHexA);
        var statusPath = GetContainerStatusPath(backend, ContainerHexA);

        Task? delayedFlushTask = null;
        var detachResponse = RespondToNextControlRequestAsync(
            launched[0],
            "detach",
            102,
            visibility,
            "S:\\",
            ownerPid,
            configureStatus: status =>
            {
                // Initial status write on control completion still reflects mounted=true (stale flush).
                var target = status["volumes"]!.AsArray().Single(r => r!["objectId"]!.GetValue<ulong>() == 102)!.AsObject();
                target["mounted"] = true;
                target["ready"] = true;
            },
            beforeResponse: () =>
            {
                // Write the clean detached status 180ms later (within the settle budget).
                delayedFlushTask = Task.Run(async () =>
                {
                    await Task.Delay(180);
                    var node = JsonNode.Parse(File.ReadAllText(statusPath))!;
                    var target = node["volumes"]!.AsArray().Single(v => v!["objectId"]!.GetValue<ulong>() == 102)!.AsObject();
                    target["mounted"] = false;
                    target["ready"] = false;
                    target["writable"] = false;
                    target["recoveryActive"] = false;
                    target["writeDegraded"] = false;
                    target["recoveryReason"] = "";
                    target["dirtyTransactionCount"] = 0;
                    target["inFlightMutationCallbacks"] = 0;
                    target["shutdownDrainActive"] = false;
                    var acc = target["walAcceptedSequence"]?.GetValue<ulong>() ?? 0UL;
                    target["walApfsDurableSequence"] = acc;
                    target["walCleanupSequence"] = acc;
                    File.WriteAllText(statusPath, node.ToJsonString());
                });
            });

        var result = await backend.UnmountAsync("S:\\", CancellationToken.None);
        await detachResponse;
        if (delayedFlushTask is not null) await delayedFlushTask;

        Assert.True(result.Success, result.Error);
        Assert.True(result.ContainerMemberDetached);

        // Verify a poisoned group whose process exited and namespaces cleared is reaped cleanly.
        var group = GetContainerGroup(backend, ContainerHexA);
        typeof(NativeApfsBackend).GetMethod("PoisonContainerGroup_NoLock", BindingFlags.NonPublic | BindingFlags.Instance)!
            .Invoke(backend, [group, "Detach:ContainerMemberDetachUnproven"]);
        PublishTerminalContainerStatus(backend);
        visibility["R:\\"] = false;
        using (var owner = Process.GetProcessById(ownerPid))
        {
            owner.Kill(entireProcessTree: true);
            Assert.True(owner.WaitForExit(5_000));
        }

        Assert.True(
            SpinWait.SpinUntil(() =>
            {
                _ = backend.GetMountStateAsync(CancellationToken.None).GetAwaiter().GetResult();
                return GetContainerGroupCount(backend) == 0;
            }, TimeSpan.FromSeconds(10)),
            "Drained poisoned group was not reaped cleanly after owner exit and namespace removal.");
    }
}
