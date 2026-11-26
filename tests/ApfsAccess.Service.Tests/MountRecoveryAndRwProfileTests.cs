using ApfsAccess.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ApfsAccess.Service.Tests;

public sealed class MountRecoveryAndRwProfileTests
{
    private static VolumeInfo PhysicalDataVolume(string volumeId, string name) => new(
        VolumeId: volumeId,
        DeviceId: @"\\.\PhysicalDrive9",
        VolumeName: name,
        SupportsReadWrite: true,
        IsEncrypted: false,
        SupportsExplorerMount: true,
        SupportsNativeWrite: true,
        RecoveryIdentity: "rec-" + volumeId,
        CatalogVolumeId: volumeId,
        CatalogContainerUuid: "11111111111141118111111111111111",
        CatalogVolumeObjectId: 101,
        CatalogDecision: ApfsCapabilityDecision.Writable,
        CatalogReasons: [],
        CatalogAutoMountAllowed: true,
        CatalogVolumeUuid: "22222222222242228222222222222222");

    [Fact]
    public async Task UnmountMissingVolume_DropsPhantomMountWhenBackendNoLongerTracksItAndAllowsCleanRemount()
    {
        var vol = PhysicalDataVolume("apfs-vol:11111111111141118111111111111111:101", "Data");
        var backend = new RecoveryStubBackend(vol);
        var publisher = new RuntimeStatusPublisher();
        using var worker = new ApfsMountWorker(
            NullLogger<ApfsMountWorker>.Instance,
            backend,
            new FirstFreeMountPolicy(["R", "S"]),
            publisher,
            new OptionsStub(new ServiceHostOptions
            {
                AutoMountEnabled = true,
                EnableNativeWrite = true,
                WriteRolloutChannel = "Enabled",
                WriteBackendMode = "Native",
                NativeWritePromotionPolicy = "Production",
                NativeWriteAllowRawPhysicalDevices = true,
                ReadWriteMode = "RwWithRoFallback",
            }));

        // Initial auto-mount succeeds.
        await RunCycleAsync(worker);
        Assert.Single(backend.Mounts);
        Assert.Single(publisher.Latest.MountedVolumes!);

        // Simulate missing physical device where UnmountAsync returns false ("quarantined and contained")
        // AND backend already reaped the live group/mount (GetMountStateAsync returns empty).
        backend.SimulateDeviceMissingAndReapedOnUnmount = true;
        backend.DeviceConnected = false;

        for (var i = 0; i < 4; i++)
        {
            await RunCycleAsync(worker);
        }

        // Stale phantom mount must NOT remain in published state once backend no longer tracks it.
        Assert.Empty(publisher.Latest.MountedVolumes!);

        // Reconnect device cleanly and remount via EnsureMountedExactAsync (Fix/Mount path).
        backend.DeviceConnected = true;
        backend.SimulateDeviceMissingAndReapedOnUnmount = false;
        var remount = await worker.EnsureMountedExactAsync(vol.DeviceId, vol.VolumeId, null, CancellationToken.None);

        Assert.True(remount.Success, remount.Message);
        Assert.Single(backend.Mounts);
        Assert.Single(publisher.Latest.MountedVolumes!);
    }

    private static Task RunCycleAsync(ApfsMountWorker worker) => (Task)typeof(ApfsMountWorker)
        .GetMethod("RunCycleAsync", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
        .Invoke(worker, [CancellationToken.None])!;

    private sealed class OptionsStub(ServiceHostOptions options) : IOptionsMonitor<ServiceHostOptions>
    {
        public ServiceHostOptions CurrentValue { get; } = options;
        public ServiceHostOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<ServiceHostOptions, string?> listener) => null;
    }

    private sealed class RecoveryStubBackend(VolumeInfo volume) : IApfsBackend
    {
        public bool DeviceConnected { get; set; } = true;
        public bool SimulateDeviceMissingAndReapedOnUnmount { get; set; }
        public List<MountedVolumeState> Mounts { get; } = [];

        public Task<IReadOnlyList<DeviceInfo>> ProbeDevicesAsync(CancellationToken ct)
            => Task.FromResult<IReadOnlyList<DeviceInfo>>(DeviceConnected
                ? [new DeviceInfo(volume.DeviceId, "USB APFS", true)]
                : []);

        public Task<IReadOnlyList<VolumeInfo>> ProbeVolumesAsync(string deviceId, CancellationToken ct)
            => Task.FromResult<IReadOnlyList<VolumeInfo>>(DeviceConnected ? [volume] : []);

        public Task<IReadOnlyList<MountedVolumeState>> GetMountStateAsync(CancellationToken ct)
            => Task.FromResult<IReadOnlyList<MountedVolumeState>>(Mounts.ToArray());

        public Task<MountResult> MountAsync(MountRequest request, CancellationToken ct)
        {
            var point = $"{request.DriveLetter}:\\";
            Mounts.Add(new MountedVolumeState(
                volume.VolumeId,
                point,
                request.AccessMode,
                VolumeName: volume.VolumeName,
                DeviceId: volume.DeviceId,
                MountReady: true,
                WriteBackend: "Native",
                RecoveryIdentity: volume.RecoveryIdentity,
                CatalogVolumeId: volume.CatalogVolumeId,
                CatalogContainerUuid: volume.CatalogContainerUuid,
                CatalogVolumeObjectId: volume.CatalogVolumeObjectId,
                CatalogDecision: volume.CatalogDecision,
                CatalogReasons: volume.CatalogReasons,
                CatalogAutoMountAllowed: volume.CatalogAutoMountAllowed,
                CatalogVolumeUuid: volume.CatalogVolumeUuid));
            return Task.FromResult(new MountResult(true, point, null, request.AccessMode, WriteEnabled: true));
        }

        public Task<UnmountResult> UnmountAsync(string mountPoint, CancellationToken ct)
        {
            Mounts.RemoveAll(m => string.Equals(m.MountPoint, mountPoint, StringComparison.OrdinalIgnoreCase));
            if (SimulateDeviceMissingAndReapedOnUnmount)
            {
                return Task.FromResult(new UnmountResult(
                    false,
                    mountPoint,
                    "FsHost detach status did not prove the original owner; the shared owner was quarantined and contained."));
            }

            return Task.FromResult(new UnmountResult(true, mountPoint, null,
                MountRemoved: true, HostOwnershipReleased: true, PendingDurabilityCleared: true));
        }
    }
}
