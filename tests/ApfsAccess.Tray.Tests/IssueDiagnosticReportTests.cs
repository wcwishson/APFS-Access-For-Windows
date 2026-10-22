using ApfsAccess.Core;
using ApfsAccess.Ipc;
using ApfsAccess.Tray;

namespace ApfsAccess.Tray.Tests;

public sealed class IssueDiagnosticReportTests
{
    [Fact]
    public void GeneratesStructuredReportWithEnvironmentAndVolumes()
    {
        var vol = new VolumeInfo("apfs-vol:test:101", @"\\.\PhysicalDrive2", "Alpha",
            SupportsReadWrite: true, SupportsNativeWrite: true, NativeWriteReadiness: NativeWriteReadiness.CommitReady,
            RecoveryIdentity: "recovery-101", CatalogVolumeId: "apfs-vol:test:101",
            CatalogContainerUuid: "test-container-uuid", CatalogVolumeObjectId: 101,
            CatalogDecision: ApfsCapabilityDecision.Writable, CatalogReasons: [], CatalogAutoMountAllowed: true,
            CatalogVolumeUuid: "alpha-uuid");

        var mount = new MountedVolumeDisplay(vol.VolumeId, "E:", vol.VolumeName, vol.DeviceId, "Samsung FIT",
            MountAccessMode.ReadWrite, WriteEnabled: true, WriteBackend: "Native",
            CommitModel: NativeWriteCommitModel.CanonicalApfsCheckpoint,
            NativeWriteReadiness: NativeWriteReadiness.CommitReady,
            NativeWriteSafetyState: NativeWriteSafetyState.PilotReadWrite,
            NativeWriteValidationState: NativeWriteValidationState.HardwarePilotValidated, HostProcessId: 1234);

        var status = new StatusChangedPayload(RuntimeState.MountedRw, ["E:"], null, DateTime.UtcNow,
            [], true, [], MountedVolumes: [mount],
            ConnectedInventory: [new(new(vol.DeviceId, "Samsung FIT", true), [vol])]);

        var report = IssueDiagnosticReport.Generate(status, null, vol.VolumeId);

        Assert.NotNull(report);
        Assert.Contains("### Environment", report);
        Assert.Contains("**APFS Access Version**: 1.0.7", report);
        Assert.Contains("### Connected Devices & APFS Volumes", report);
        Assert.Contains("Samsung FIT", report);
        Assert.Contains("Alpha", report);
        Assert.Contains("`E:`", report);
        Assert.Contains("[Selected]", report);
        Assert.Contains("### Active Mounts", report);
        Assert.Contains("Host PID: 1234", report);
        Assert.Contains("Full Raw Status JSON", report);
    }

    [Fact]
    public void HandlesNullStatusGracefully()
    {
        var report = IssueDiagnosticReport.Generate(null);

        Assert.NotNull(report);
        Assert.Contains("### Environment", report);
        Assert.Contains("Disconnected / Unknown", report);
        Assert.Contains("No physical devices currently recognized", report);
        Assert.Contains("- No active APFS mounts.", report);
    }
}
