using System.Diagnostics;
using System.Reflection;
using ApfsAccess.Core;

namespace ApfsAccess.Backend.Native.Tests;

public sealed class DiscoveryAndDetachRecoveryTests
{
    private const BindingFlags PrivateInstance = BindingFlags.NonPublic | BindingFlags.Instance;

    [Fact]
    public void PhysicalDriveEnumerator_SupportsHighDriveNumbersAndDeduplicatesVariants()
    {
        Assert.True(Win32PhysicalDriveEnumerator.TryParsePhysicalDriveNumber("PhysicalDrive17", out var idx17));
        Assert.Equal(17, idx17);
        Assert.True(Win32PhysicalDriveEnumerator.TryParsePhysicalDriveNumber(@"\\?\PHYSICALDRIVE32", out var idx32));
        Assert.Equal(32, idx32);
        Assert.False(Win32PhysicalDriveEnumerator.TryParsePhysicalDriveNumber("PhysicalDrive", out _));
        Assert.False(Win32PhysicalDriveEnumerator.TryParsePhysicalDriveNumber("HarddiskVolume1", out _));

        var deduped = Win32PhysicalDriveEnumerator.DeduplicateAndSortPhysicalDrives(
        [
            @"\\.\PhysicalDrive17",
            @"\\?\PhysicalDrive2",
            @"\\.\PHYSICALDRIVE2",
            @"\\.\PhysicalDrive10",
            @"\\.\PhysicalDrive0",
        ]);

        Assert.Equal(
        [
            @"\\.\PhysicalDrive0",
            @"\\.\PhysicalDrive2",
            @"\\.\PhysicalDrive10",
            @"\\.\PhysicalDrive17",
        ], deduped);

        var merged = Win32PhysicalDriveEnumerator.MergeAndDeduplicateCandidates(
            [@"\\?\PhysicalDrive17", @"\\.\PhysicalDrive2"],
            [@"D:\images\disk.apfs", @"d:\images\disk.apfs"],
            [@"\\.\PhysicalDrive2", @"\\.\PhysicalDrive24"]);

        Assert.Equal(
        [
            @"\\.\PhysicalDrive17",
            @"\\.\PhysicalDrive2",
            @"D:\images\disk.apfs",
            @"\\.\PhysicalDrive24",
        ], merged);
    }

    [Fact]
    public void NativeApfsBackend_UsesInjectedEnumeratorBeyondDrive15()
    {
        var options = new ServiceHostOptions
        {
            BackendMode = "Native",
            NativeAutoDiscoverPhysicalDrives = true,
            NativeDeviceCandidates = [@"D:\apfs\test.img", @"\\?\PhysicalDrive18"],
        };

        using var backend = new NativeApfsBackend(
            options,
            lifecycleTestHooks: null,
            observerRunner: null,
            observerPathOverride: null,
            physicalWritePermissions: null,
            physicalDriveEnumerator: () => [@"\\.\PhysicalDrive0", @"\\.\PhysicalDrive18", @"\\.\PhysicalDrive27"]);

        var getCandidates = typeof(NativeApfsBackend).GetMethod("GetEffectiveDeviceCandidates", PrivateInstance)!;
        var candidates = Assert.IsAssignableFrom<IReadOnlyList<string>>(getCandidates.Invoke(backend, null));

        Assert.Contains(@"D:\apfs\test.img", candidates);
        Assert.Contains(@"\\.\PhysicalDrive0", candidates);
        Assert.Contains(@"\\.\PhysicalDrive18", candidates);
        Assert.Contains(@"\\.\PhysicalDrive27", candidates);
        Assert.Equal(1, candidates.Count(c => string.Equals(c, @"\\.\PhysicalDrive18", StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public void ProductionPolicyValidation_FailsClosedOnEncryptedSystemFusionOrUnsupportedWithoutShortcut()
    {
        var options = new ServiceHostOptions
        {
            BackendMode = "Native",
            EnableNativeWrite = true,
            WriteRolloutChannel = "Enabled",
            WriteBackendMode = "Native",
            NativeWriteAllowRawPhysicalDevices = true,
            NativeWriteHardwarePilotDeviceAllowList = [],
            NativeWritePromotionPolicy = "Production",
        };
        using var backend = new NativeApfsBackend(options);
        var evalMethod = typeof(NativeApfsBackend).GetMethod("GetValidationPolicyFailClosedReasonDetailed", PrivateInstance)!;
        var engineMethod = typeof(NativeApfsBackend).GetMethod("ResolveNativeWriteEngineState", PrivateInstance)!;

        Assert.Equal(NativeWriteEngineState.Transactional,
            (NativeWriteEngineState)engineMethod.Invoke(backend,
                [MountAccessMode.ReadWrite, "Native", NativeWriteReadiness.CommitReady, false])!);

        var dataVol = new VolumeInfo("apfs-vol:11111111111141118111111111111111:101", @"\\.\PhysicalDrive2", "Data",
            SupportsReadWrite: true, IsEncrypted: false, SupportsExplorerMount: true, SupportsNativeWrite: true,
            CatalogDecision: ApfsCapabilityDecision.Writable, CatalogReasons: [], CatalogAutoMountAllowed: true);
        Assert.Null(evalMethod.Invoke(backend, [MountAccessMode.ReadWrite, "Native",
            NativeWriteValidationState.CanonicalImageValidated, NativeWriteValidationState.CanonicalImageValidated, null, dataVol]));

        var systemVol = dataVol with
        {
            SupportsReadWrite = false,
            SupportsNativeWrite = false,
            CatalogDecision = ApfsCapabilityDecision.Readable,
            CatalogReasons = ["special-role:system"],
        };
        Assert.Equal("CatalogCapabilityBlocked", evalMethod.Invoke(backend, [MountAccessMode.ReadWrite, "Native",
            NativeWriteValidationState.CanonicalImageValidated, NativeWriteValidationState.CanonicalImageValidated, null, systemVol]));

        var encryptedVol = dataVol with
        {
            SupportsReadWrite = false,
            SupportsNativeWrite = false,
            IsEncrypted = true,
            CatalogDecision = ApfsCapabilityDecision.Locked,
        };
        Assert.Equal("CatalogCapabilityBlocked", evalMethod.Invoke(backend, [MountAccessMode.ReadWrite, "Native",
            NativeWriteValidationState.CanonicalImageValidated, NativeWriteValidationState.CanonicalImageValidated, null, encryptedVol]));

        var fusionVol = dataVol with
        {
            SupportsReadWrite = false,
            SupportsNativeWrite = false,
            WriteUnsupportedFeatures = ["FusionBacked"],
        };
        Assert.Equal("VolumeIncompatibility", evalMethod.Invoke(backend, [MountAccessMode.ReadWrite, "Native",
            NativeWriteValidationState.CanonicalImageValidated, NativeWriteValidationState.CanonicalImageValidated, null, fusionVol]));
    }

    [Fact]
    public void PropagateRuntimeScratchEnvironment_EnablesFreshFileCohortByDefaultUnlessDisabled()
    {
        var propagate = typeof(NativeApfsBackend).GetMethod(
            "PropagateRuntimeScratchEnvironment",
            BindingFlags.NonPublic | BindingFlags.Static)!;
        var prevDefer = Environment.GetEnvironmentVariable("APFSACCESS_DEFER_FRESH_FILE_COHORT");
        var prevDisable = Environment.GetEnvironmentVariable("APFSACCESS_DISABLE_FRESH_FILE_COHORT");
        try
        {
            Environment.SetEnvironmentVariable("APFSACCESS_DEFER_FRESH_FILE_COHORT", null);
            Environment.SetEnvironmentVariable("APFSACCESS_DISABLE_FRESH_FILE_COHORT", null);
            var defaultPsi = new ProcessStartInfo("cmd.exe");
            propagate.Invoke(null, [defaultPsi]);
            Assert.Equal("1", defaultPsi.Environment["APFSACCESS_DEFER_FRESH_FILE_COHORT"]);

            Environment.SetEnvironmentVariable("APFSACCESS_DISABLE_FRESH_FILE_COHORT", "1");
            var disabledPsi = new ProcessStartInfo("cmd.exe");
            propagate.Invoke(null, [disabledPsi]);
            Assert.False(disabledPsi.Environment.ContainsKey("APFSACCESS_DEFER_FRESH_FILE_COHORT"));

            Environment.SetEnvironmentVariable("APFSACCESS_DISABLE_FRESH_FILE_COHORT", null);
            Environment.SetEnvironmentVariable("APFSACCESS_DEFER_FRESH_FILE_COHORT", "0");
            var explicitZeroPsi = new ProcessStartInfo("cmd.exe");
            propagate.Invoke(null, [explicitZeroPsi]);
            Assert.Equal("0", explicitZeroPsi.Environment["APFSACCESS_DEFER_FRESH_FILE_COHORT"]);
        }
        finally
        {
            Environment.SetEnvironmentVariable("APFSACCESS_DEFER_FRESH_FILE_COHORT", prevDefer);
            Environment.SetEnvironmentVariable("APFSACCESS_DISABLE_FRESH_FILE_COHORT", prevDisable);
        }
    }
}
