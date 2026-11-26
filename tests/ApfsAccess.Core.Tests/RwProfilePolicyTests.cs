using ApfsAccess.Core;

namespace ApfsAccess.Core.Tests;

public sealed class RwProfilePolicyTests
{
    private static ServiceHostOptions ProductionOptions(bool allowRaw = true, string[]? hardwareAllowList = null) => new()
    {
        BackendMode = "Native",
        AutoMountEnabled = true,
        EnableNativeWrite = true,
        WriteRolloutChannel = "Enabled",
        WriteBackendMode = "Native",
        NativeWriteAllowRawPhysicalDevices = allowRaw,
        NativeWriteHardwarePilotDeviceAllowList = hardwareAllowList ?? [],
        NativeWritePromotionPolicy = "Production",
        ReadWriteMode = "RwWithRoFallback",
        NativeWriteRequireCanonicalCommit = true,
    };

    private static VolumeInfo StandardVolume(string id = "apfs-vol:11111111111141118111111111111111:101",
        string deviceId = @"D:\temp\standard.apfs.img", string name = "Data") => new(
        VolumeId: id,
        DeviceId: deviceId,
        VolumeName: name,
        SupportsReadWrite: true,
        IsEncrypted: false,
        SupportsExplorerMount: true,
        SupportsNativeWrite: true,
        RecoveryIdentity: "recovery-" + id,
        CatalogVolumeId: id,
        CatalogContainerUuid: "11111111111141118111111111111111",
        CatalogVolumeObjectId: 101,
        CatalogDecision: ApfsCapabilityDecision.Writable,
        CatalogReasons: [],
        CatalogAutoMountAllowed: true,
        CatalogVolumeUuid: "22222222222242228222222222222222");

    [Fact]
    public void ProductionPolicy_AdmitsStandardCaseSensitiveAndMultiVolumeDataVolumes()
    {
        var options = ProductionOptions();
        var standard = StandardVolume(deviceId: @"\\.\PhysicalDrive2");
        var caseSensitiveSibling = StandardVolume("apfs-vol:11111111111141118111111111111111:102", @"\\.\PhysicalDrive2", "WorkCaseSensitive") with
        {
            CatalogVolumeObjectId = 102,
            CatalogVolumeUuid = "33333333333343338333333333333333",
        };

        var d1 = RwProfilePolicy.Evaluate(options, standard);
        var d2 = RwProfilePolicy.Evaluate(options, caseSensitiveSibling);

        Assert.True(d1.ReadOnlyMountAvailable);
        Assert.True(d1.ReadWriteSupported);
        Assert.Null(d1.FixAction);
        Assert.Equal("ProductionRwSupported", d1.ProfileCode);
        Assert.True(d2.ReadOnlyMountAvailable);
        Assert.True(d2.ReadWriteSupported);
        Assert.Null(RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(options, standard));
        Assert.Null(RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(options, caseSensitiveSibling));
    }

    [Fact]
    public void RegisteredFusionPair_SupportsRwUnderProductionAndValidatedPolicies()
    {
        var options = ProductionOptions();
        var fusion = new FusionImageProfile(
            "11111111111141118111111111111111",
            "22222222222242228222222222222222",
            "33333333333343338333333333333333",
            101,
            10,
            [
                new FusionImageMemberProfile(@"D:\fusion\tier0.img", "main", "store-0", 0, 1024 * 1024),
                new FusionImageMemberProfile(@"D:\fusion\tier1.img", "tier2", "store-1", 0, 2 * 1024 * 1024),
            ]);
        var volume = StandardVolume() with
        {
            CatalogDecision = ApfsCapabilityDecision.Readable,
            CatalogReasons = ["registered-fusion-explicit-owner"],
            CatalogAutoMountAllowed = false,
            RegisteredFusion = fusion,
        };

        var decision = RwProfilePolicy.Evaluate(options, volume);

        Assert.True(decision.ReadOnlyMountAvailable);
        Assert.True(decision.ReadWriteSupported);
        Assert.Contains("Fusion", decision.PlainLanguageReason, StringComparison.OrdinalIgnoreCase);
        Assert.Null(RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(options, volume));
    }

    [Fact]
    public void PhysicalOrUnregisteredFusion_BlocksRwWithPlainLanguageAndOffersRo()
    {
        var options = ProductionOptions();
        var fusionVolume = StandardVolume(deviceId: @"\\.\PhysicalDrive4") with
        {
            SupportsReadWrite = false,
            SupportsNativeWrite = false,
            WriteUnsupportedFeatures = ["FusionBacked"],
            WriteIncompatibilities = ["Fusion-backed APFS containers are not supported in v1 native write mode."],
        };

        var decision = RwProfilePolicy.Evaluate(options, fusionVolume);

        Assert.True(decision.ReadOnlyMountAvailable);
        Assert.False(decision.ReadWriteSupported);
        Assert.Contains("Fusion", decision.PlainLanguageReason);
        Assert.Contains("Read-Only", decision.PlainLanguageReason, StringComparison.OrdinalIgnoreCase);
        Assert.False(string.IsNullOrWhiteSpace(decision.FixAction));
        Assert.Equal("VolumeIncompatibility", RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(options, fusionVolume));
    }

    [Theory]
    [InlineData(ApfsCapabilityDecision.Locked, true, null, false, "FileVault")]
    [InlineData(ApfsCapabilityDecision.Unsupported, false, "unknown-incompatible-bits", false, "newer or unsupported")]
    [InlineData(ApfsCapabilityDecision.Readable, false, "special-role:system", true, "macOS System volume")]
    [InlineData(ApfsCapabilityDecision.Readable, false, "special-role:backup", true, "Time Machine")]
    [InlineData(ApfsCapabilityDecision.Readable, false, "special-role:preboot", true, "macOS support volume")]
    [InlineData(ApfsCapabilityDecision.ReadOnlyFeature, false, "readonly-features", true, "read-only feature flags")]
    public void UnsupportedFormatsAndRoles_ExplainClearlyInPlainEnglishAndPreserveRoFallback(
        ApfsCapabilityDecision catalogDecision,
        bool isEncrypted,
        string? catalogReason,
        bool expectedRoAvailable,
        string expectedPhrase)
    {
        var options = ProductionOptions();
        var volume = StandardVolume(deviceId: @"\\.\PhysicalDrive2") with
        {
            SupportsReadWrite = false,
            SupportsNativeWrite = false,
            SupportsExplorerMount = !isEncrypted && catalogDecision != ApfsCapabilityDecision.Unsupported,
            IsEncrypted = isEncrypted,
            CatalogDecision = catalogDecision,
            CatalogReasons = catalogReason is null ? [] : [catalogReason],
            CatalogAutoMountAllowed = false,
        };

        var decision = RwProfilePolicy.Evaluate(options, volume);

        Assert.Equal(expectedRoAvailable, decision.ReadOnlyMountAvailable);
        Assert.False(decision.ReadWriteSupported);
        Assert.Contains(expectedPhrase, decision.PlainLanguageReason, StringComparison.OrdinalIgnoreCase);
        Assert.False(string.IsNullOrWhiteSpace(decision.FixAction));
        Assert.Equal("CatalogCapabilityBlocked", RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(options, volume));
    }

    [Fact]
    public void DisabledRawPhysicalAndHardwareAllowList_OfferPlainLanguageReasonAndRoFallback()
    {
        var rawBlockedOptions = ProductionOptions(allowRaw: false);
        var rawVolume = StandardVolume(deviceId: @"\\.\PhysicalDrive2");
        var blockedDecision = RwProfilePolicy.Evaluate(rawBlockedOptions, rawVolume);

        Assert.True(blockedDecision.ReadOnlyMountAvailable);
        Assert.False(blockedDecision.ReadWriteSupported);
        Assert.Contains("Read-Only", blockedDecision.PlainLanguageReason);
        Assert.Equal("RawPhysicalWriteBlocked", RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(rawBlockedOptions, rawVolume));

        var allowListBlockedOptions = ProductionOptions(allowRaw: true, hardwareAllowList: [@"\\.\PhysicalDrive9"]);
        var allowListDecision = RwProfilePolicy.Evaluate(allowListBlockedOptions, rawVolume);

        Assert.True(allowListDecision.ReadOnlyMountAvailable);
        Assert.False(allowListDecision.ReadWriteSupported);
        Assert.Contains("allow-list", allowListDecision.PlainLanguageReason);
        Assert.Equal("HardwarePilotAllowListBlocked", RwProfilePolicy.EvaluateProductionEligibilityFailClosedReason(allowListBlockedOptions, rawVolume));
    }
}
