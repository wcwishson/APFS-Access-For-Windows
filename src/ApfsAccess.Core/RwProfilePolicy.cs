namespace ApfsAccess.Core;

public sealed record RwProfileDecision(
    bool ReadOnlyMountAvailable,
    bool ReadWriteSupported,
    string PlainLanguageReason,
    string? FixAction,
    string ProfileCode = "Supported",
    string? RequiredValidationReasonCode = null);

public static class RwProfilePolicy
{
    public static ServiceHostOptions ProductionEvaluationDefaults { get; } = new()
    {
        EnableNativeWrite = true,
        WriteRolloutChannel = "Enabled",
        WriteBackendMode = "Native",
        NativeWritePromotionPolicy = "Production",
        NativeWriteAllowRawPhysicalDevices = true,
        ReadWriteMode = "RwWithRoFallback",
    };

    public static RwProfileDecision Evaluate(
        ServiceHostOptions options,
        VolumeInfo volume,
        NativeWriteValidationState effectiveValidationState = NativeWriteValidationState.HardwarePilotValidated,
        NativeWriteValidationEvidence? validationEvidence = null,
        DateTime? utcNow = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(volume);

        // 1. Registered writable Fusion image pairs have explicit dual-store write support.
        if (volume.RegisteredFusion is not null)
        {
            var normalizedForRegistered = volume with
            {
                CatalogDecision = ApfsCapabilityDecision.Writable,
                CatalogReasons = [],
                CatalogAutoMountAllowed = true,
            };
            return EvaluateGateAndPolicy(
                options,
                normalizedForRegistered,
                readOnlyAvailable: true,
                rwSupportedMessage: "This Fusion APFS image pair is ready for full Read & Write access.",
                effectiveValidationState,
                validationEvidence,
                utcNow);
        }

        // 2. Registered encrypted single-image profiles manage passkeys explicitly.
        if (volume.RegisteredImage is not null)
        {
            if (volume.RegisteredImage.Writable)
            {
                var normalizedForRegisteredImage = volume with
                {
                    CatalogDecision = ApfsCapabilityDecision.Writable,
                    IsEncrypted = false,
                    CatalogReasons = [],
                    CatalogAutoMountAllowed = true,
                };
                return EvaluateGateAndPolicy(
                    options,
                    normalizedForRegisteredImage,
                    readOnlyAvailable: true,
                    rwSupportedMessage: "This encrypted APFS image supports Read & Write access after unlocking.",
                    effectiveValidationState,
                    validationEvidence,
                    utcNow);
            }

            return new RwProfileDecision(
                ReadOnlyMountAvailable: true,
                ReadWriteSupported: false,
                PlainLanguageReason: "This encrypted APFS image is configured for Read-Only viewing.",
                FixAction: "Unlock the image to browse or copy files in Read-Only mode.",
                ProfileCode: "RegisteredEncryptedReadOnly");
        }

        // 3. Incompatible or unknown APFS format bits (must fail closed on both RO and RW).
        if (volume.CatalogDecision == ApfsCapabilityDecision.Unsupported)
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: false,
                ReadWriteSupported: false,
                PlainLanguageReason: "This APFS volume uses newer or unsupported Apple format features that this version cannot safely read or modify.",
                FixAction: "Check for an APFS Access update or open the drive on macOS.",
                ProfileCode: "UnsupportedApfsFormat");
        }

        // 4. FileVault / password / hardware-encrypted raw physical volumes or un-registered locked volumes.
        if (volume.IsEncrypted || volume.CatalogDecision == ApfsCapabilityDecision.Locked)
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: false,
                ReadWriteSupported: false,
                PlainLanguageReason: "This APFS volume is encrypted (FileVault or password-protected), so it cannot be opened or modified in Windows Explorer.",
                FixAction: "Turn off FileVault on macOS or select an unencrypted APFS data volume.",
                ProfileCode: "EncryptedLocked");
        }

        // 5. Special macOS volume roles (System, Preboot, Recovery, VM, Backup, etc.).
        var specialRole = ExtractSpecialRole(volume.CatalogReasons);
        if (specialRole is not null || HasFeature(volume, "SealedSystemVolume") || HasFeature(volume, "RolePrebootRecoveryVm"))
        {
            var isBackup = string.Equals(specialRole, "backup", StringComparison.OrdinalIgnoreCase);
            if (isBackup && BackupImageMountPolicy.CanRequest(options, volume))
            {
                return EvaluateGateAndPolicy(
                    options,
                    volume,
                    readOnlyAvailable: true,
                    rwSupportedMessage: "This APFS backup image is eligible for Read & Write access.",
                    effectiveValidationState,
                    validationEvidence,
                    utcNow);
            }

            if (isBackup)
            {
                return new RwProfileDecision(
                    ReadOnlyMountAvailable: volume.SupportsExplorerMount,
                    ReadWriteSupported: false,
                    PlainLanguageReason: "This is a Time Machine or macOS Backup volume, so it opens Read-Only to keep your backups safe.",
                    FixAction: "Mount in Read-Only mode to browse or copy backup files.",
                    ProfileCode: "BackupRoleReadOnly");
            }

            if (string.Equals(specialRole, "system", StringComparison.OrdinalIgnoreCase) ||
                HasFeature(volume, "SealedSystemVolume"))
            {
                return new RwProfileDecision(
                    ReadOnlyMountAvailable: volume.SupportsExplorerMount,
                    ReadWriteSupported: false,
                    PlainLanguageReason: "This is a macOS System volume, so it opens Read-Only to protect macOS system files and keep your Mac bootable.",
                    FixAction: "Mount Read-Only to view files, or select the macOS Data volume for Read & Write access.",
                    ProfileCode: "SystemRoleReadOnly");
            }

            return new RwProfileDecision(
                ReadOnlyMountAvailable: volume.SupportsExplorerMount,
                ReadWriteSupported: false,
                PlainLanguageReason: "This is an internal macOS support volume, so it opens Read-Only to protect your macOS startup files.",
                FixAction: "Mount Read-Only to view files, or select an APFS Data volume for Read & Write access.",
                ProfileCode: "SpecialRoleReadOnly");
        }

        // 6. Fusion-backed physical or un-registered Fusion containers cannot be directly mutated on raw disks.
        if (HasFeature(volume, "FusionBacked"))
        {
            var roAvailable = volume.SupportsExplorerMount &&
                volume.CatalogDecision is not ApfsCapabilityDecision.Unsupported and not ApfsCapabilityDecision.Locked;
            return new RwProfileDecision(
                ReadOnlyMountAvailable: roAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "This Fusion container spans separate SSD and hard-drive stores, so it opens in Read-Only mode to keep both tiers in sync.",
                FixAction: roAvailable
                    ? "Open in Read-Only mode to copy files, or register both Fusion image files for Read & Write."
                    : "Register both Fusion image stores as a pair to inspect or modify this Fusion container.",
                ProfileCode: "FusionReadOnly");
        }

        // 7. Snapshot/clone semantic restrictions or read-only APFS feature bits.
        if (HasFeature(volume, "SnapshotOrClone"))
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: volume.SupportsExplorerMount,
                ReadWriteSupported: false,
                PlainLanguageReason: "This APFS volume uses snapshots or cloned files that can only be opened safely in Read-Only mode.",
                FixAction: "Mount in Read-Only mode to view or copy files.",
                ProfileCode: "SnapshotOrCloneReadOnly");
        }

        if (volume.CatalogDecision == ApfsCapabilityDecision.ReadOnlyFeature || HasFeature(volume, "VolumeReadOnly"))
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: volume.SupportsExplorerMount,
                ReadWriteSupported: false,
                PlainLanguageReason: "This APFS volume has read-only feature flags enabled, so files can be opened for reading but not changed.",
                FixAction: "Mount in Read-Only mode to copy files off the volume.",
                ProfileCode: "ReadOnlyFeature");
        }

        return EvaluateGateAndPolicy(
            options,
            volume,
            readOnlyAvailable: volume.SupportsExplorerMount,
            rwSupportedMessage: "This APFS volume is ready for full Read & Write access.",
            effectiveValidationState,
            validationEvidence,
            utcNow);
    }

    public static NativeWriteValidationState ResolveRequiredValidationState(string? promotionPolicy)
    {
        var normalized = promotionPolicy?.Trim();
        if (string.Equals(normalized, "Stable", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteValidationState.Stable;
        }

        if (string.Equals(normalized, "PilotHardware", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteValidationState.HardwarePilotValidated;
        }

        if (string.Equals(normalized, "Production", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteValidationState.CanonicalImageValidated;
        }

        return NativeWriteValidationState.CanonicalImageValidated;
    }

    public static NativeWriteEngineState ResolveEngineState(
        ServiceHostOptions options,
        MountAccessMode accessMode,
        string writeBackend,
        NativeWriteReadiness readiness,
        bool recoveryActive)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (accessMode != MountAccessMode.ReadWrite ||
            !string.Equals(writeBackend, "Native", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteEngineState.Scaffold;
        }

        if (recoveryActive || readiness is NativeWriteReadiness.Degraded or NativeWriteReadiness.RecoveryMode)
        {
            return NativeWriteEngineState.Transactional;
        }

        var promotionPolicy = (options.NativeWritePromotionPolicy ?? string.Empty).Trim();
        if (string.Equals(promotionPolicy, "Production", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteEngineState.Transactional;
        }

        if (string.Equals(promotionPolicy, "Stable", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteEngineState.Stable;
        }

        if (string.Equals(promotionPolicy, "PilotHardware", StringComparison.OrdinalIgnoreCase))
        {
            return NativeWriteEngineState.HardwareValidated;
        }

        return readiness switch
        {
            NativeWriteReadiness.CommitReady => NativeWriteEngineState.Transactional,
            NativeWriteReadiness.MutationReady => NativeWriteEngineState.Transactional,
            _ => NativeWriteEngineState.Scaffold,
        };
    }

    public static NativeWriteValidationState ClampValidationCeiling(
        ServiceHostOptions options,
        NativeWriteValidationState effective,
        bool meetsHardwareThresholds,
        bool meetsCrossOsThresholds,
        bool meetsStablePowerLossThresholds)
    {
        ArgumentNullException.ThrowIfNull(options);
        var promotionPolicy = (options.NativeWritePromotionPolicy ?? string.Empty).Trim();
        NativeWriteValidationState ceiling;
        if (string.Equals(promotionPolicy, "Production", StringComparison.OrdinalIgnoreCase))
        {
            ceiling = NativeWriteValidationState.HardwarePilotValidated;
        }
        else if (string.Equals(promotionPolicy, "ScaffoldOnly", StringComparison.OrdinalIgnoreCase))
        {
            ceiling = NativeWriteValidationState.CanonicalImageValidated;
        }
        else if (string.Equals(promotionPolicy, "PilotHardware", StringComparison.OrdinalIgnoreCase))
        {
            ceiling = meetsHardwareThresholds
                ? NativeWriteValidationState.HardwarePilotValidated
                : NativeWriteValidationState.CanonicalImageValidated;
        }
        else if (string.Equals(promotionPolicy, "Stable", StringComparison.OrdinalIgnoreCase))
        {
            if (!meetsHardwareThresholds)
            {
                ceiling = NativeWriteValidationState.CanonicalImageValidated;
            }
            else if (!meetsCrossOsThresholds)
            {
                ceiling = NativeWriteValidationState.HardwarePilotValidated;
            }
            else
            {
                ceiling = meetsStablePowerLossThresholds
                    ? NativeWriteValidationState.Stable
                    : NativeWriteValidationState.CrossOsValidated;
            }
        }
        else
        {
            ceiling = NativeWriteValidationState.CanonicalImageValidated;
        }

        return (NativeWriteValidationState)Math.Min((int)effective, (int)ceiling);
    }

    public static string? EvaluateProductionEligibilityFailClosedReason(
        ServiceHostOptions options,
        VolumeInfo volume)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(volume);

        if (volume.RegisteredFusion is not null || volume.RegisteredImage is { Writable: true })
        {
            return null;
        }

        if (volume.CatalogDecision == ApfsCapabilityDecision.Unsupported ||
            volume.IsEncrypted ||
            volume.CatalogDecision == ApfsCapabilityDecision.Locked)
        {
            return "CatalogCapabilityBlocked";
        }

        var decision = Evaluate(options, volume);
        if (decision.ReadWriteSupported)
        {
            return null;
        }

        return decision.ProfileCode switch
        {
            "RawPhysicalDisabled" => "RawPhysicalWriteBlocked",
            "HardwarePilotAllowListBlocked" => "HardwarePilotAllowListBlocked",
            "ReadOnlyAttribute" or "SourceAdmissionBlocked" => "NativeSourceAdmissionBlocked",
            "UnsupportedFeatures" or "FusionReadOnly" or "SnapshotOrCloneReadOnly" => "VolumeIncompatibility",
            "ReadOnlyFeature" or "SystemRoleReadOnly" or "BackupRoleReadOnly" or "SpecialRoleReadOnly" => "CatalogCapabilityBlocked",
            _ => decision.RequiredValidationReasonCode ?? decision.ProfileCode,
        };
    }

    private static RwProfileDecision EvaluateGateAndPolicy(
        ServiceHostOptions options,
        VolumeInfo volume,
        bool readOnlyAvailable,
        string rwSupportedMessage,
        NativeWriteValidationState effectiveValidationState,
        NativeWriteValidationEvidence? validationEvidence,
        DateTime? utcNow)
    {
        var gate = WriteGatePolicy.EvaluateForVolume(options, volume);
        if (!gate.AllowWrite)
        {
            return MapBlockedGateToPlainDecision(volume, gate, readOnlyAvailable);
        }

        var promotionPolicy = (options.NativeWritePromotionPolicy ?? string.Empty).Trim();
        if (string.Equals(promotionPolicy, "Production", StringComparison.OrdinalIgnoreCase))
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: true,
                PlainLanguageReason: rwSupportedMessage,
                FixAction: null,
                ProfileCode: "ProductionRwSupported");
        }

        var requiredState = ResolveRequiredValidationState(promotionPolicy);
        var evidenceReason = EvaluateEvidenceThresholdReason(
            options,
            requiredState,
            effectiveValidationState,
            validationEvidence,
            volume,
            utcNow ?? DateTime.UtcNow);
        if (evidenceReason is not null)
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "Write safety verification evidence for this drive profile is incomplete, so it opens safely in Read-Only mode.",
                FixAction: "Mount in Read-Only mode, or run with complete validation evidence.",
                ProfileCode: "ValidationEvidenceBlocked",
                RequiredValidationReasonCode: evidenceReason);
        }

        return new RwProfileDecision(
            ReadOnlyMountAvailable: readOnlyAvailable,
            ReadWriteSupported: true,
            PlainLanguageReason: rwSupportedMessage,
            FixAction: null,
            ProfileCode: "ValidatedRwSupported");
    }

    private static RwProfileDecision MapBlockedGateToPlainDecision(
        VolumeInfo volume,
        WriteGateDecision gate,
        bool readOnlyAvailable)
    {
        return gate.GateState switch
        {
            "Disabled" or "RolloutBlocked" => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "Writing is turned off in APFS Access settings, so drives open in safe Read-Only mode.",
                FixAction: "Turn on Read & Write support in settings to enable file edits.",
                ProfileCode: gate.GateState),
            "RawPhysicalWriteBlocked" => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "Writing directly to physical USB or external drives is disabled in settings, so this drive opens Read-Only.",
                FixAction: "Enable physical-drive Read & Write support in settings or mount Read-Only.",
                ProfileCode: "RawPhysicalDisabled"),
            "HardwarePilotAllowListBlocked" => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "This physical drive is not on the configured hardware write allow-list, so it opens safely Read-Only.",
                FixAction: "Add this drive to the hardware allow-list or clear the allow-list to allow Read & Write.",
                ProfileCode: "HardwarePilotAllowListBlocked"),
            "PromotionPolicyBlocked" => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "The current safety profile limits physical drives to Read-Only access.",
                FixAction: "Switch the write safety profile to Production or mount in Read-Only mode.",
                ProfileCode: "PromotionPolicyBlocked"),
            "NativeSourceAdmissionBlocked" => MapSourceAdmissionReason(volume, gate.Reason, readOnlyAvailable),
            "VolumeIncompatibility" => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "This APFS volume uses features that are currently opened Read-Only to protect your files.",
                FixAction: "Mount in Read-Only mode to view or copy files.",
                ProfileCode: "UnsupportedFeatures"),
            "CatalogCapabilityBlocked" => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "This APFS volume cannot be modified directly, so it opens safely in Read-Only mode.",
                FixAction: "Mount in Read-Only mode to view or copy files.",
                ProfileCode: "CatalogCapabilityBlocked"),
            _ => new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: string.IsNullOrWhiteSpace(gate.Reason)
                    ? "Write access is unavailable for this volume, so it will open in Read-Only mode."
                    : gate.Reason!,
                FixAction: readOnlyAvailable ? "Mount in Read-Only mode to browse files." : "Inspect the drive connection and retry.",
                ProfileCode: gate.GateState),
        };
    }

    private static RwProfileDecision MapSourceAdmissionReason(
        VolumeInfo volume,
        string? gateReason,
        bool readOnlyAvailable)
    {
        if (!string.IsNullOrWhiteSpace(gateReason) &&
            gateReason.Contains("read only", StringComparison.OrdinalIgnoreCase))
        {
            return new RwProfileDecision(
                ReadOnlyMountAvailable: readOnlyAvailable,
                ReadWriteSupported: false,
                PlainLanguageReason: "The APFS image file has Windows's Read-Only attribute checked, so editing is blocked.",
                FixAction: "Uncheck Read-Only in the file's Windows Properties or mount in Read-Only mode.",
                ProfileCode: "ReadOnlyAttribute");
        }

        return new RwProfileDecision(
            ReadOnlyMountAvailable: readOnlyAvailable,
            ReadWriteSupported: false,
            PlainLanguageReason: IsRawPhysicalDevice(volume.DeviceId)
                ? "Windows could not verify direct physical write access for this drive yet, so it opens Read-Only."
                : "This APFS image file cannot be opened for writing directly, so it opens Read-Only.",
            FixAction: "Mount in Read-Only mode, or ensure the drive is connected locally and not read-only.",
            ProfileCode: "SourceAdmissionBlocked");
    }

    private static string? EvaluateEvidenceThresholdReason(
        ServiceHostOptions options,
        NativeWriteValidationState requiredValidationState,
        NativeWriteValidationState effectiveValidationState,
        NativeWriteValidationEvidence? validationEvidence,
        VolumeInfo volume,
        DateTime utcNow)
    {
        var evidence = validationEvidence ?? new NativeWriteValidationEvidence();
        if (requiredValidationState >= NativeWriteValidationState.HardwarePilotValidated &&
            IsRawPhysicalDevice(volume.DeviceId))
        {
            var maxEvidenceAgeDays = Math.Max(0, options.NativeWriteValidationEvidenceMaxAgeDays);
            if (maxEvidenceAgeDays > 0 &&
                (!evidence.LastValidatedUtc.HasValue ||
                 utcNow - evidence.LastValidatedUtc.Value.ToUniversalTime() > TimeSpan.FromDays(maxEvidenceAgeDays)))
            {
                return requiredValidationState >= NativeWriteValidationState.Stable
                    ? "ValidationStableEvidenceStale"
                    : "ValidationHardwarePilotEvidenceStale";
            }
        }

        if (requiredValidationState >= NativeWriteValidationState.HardwarePilotValidated)
        {
            if (options.NativeWriteCrashFaultMatrixRequired &&
                evidence.CrashFaultPasses < Math.Max(0, options.NativeWriteMinCrashFaultPasses))
            {
                return "ValidationCrashFaultEvidenceInsufficient";
            }

            if (evidence.CrashStageMatrixPasses < Math.Max(0, options.NativeWriteMinCrashStageMatrixPasses))
            {
                return "ValidationCrashStageMatrixEvidenceInsufficient";
            }

            if (evidence.HardwarePilotPasses < Math.Max(0, options.NativeWriteMinHardwarePilotPasses))
            {
                return "ValidationHardwarePilotEvidenceInsufficient";
            }

            if (evidence.HotUnplugPasses < Math.Max(0, options.NativeWriteMinHotUnplugPasses))
            {
                return "ValidationHotUnplugEvidenceInsufficient";
            }
        }

        if (requiredValidationState >= NativeWriteValidationState.Stable)
        {
            if (options.NativeWriteCrossOsValidationRequired &&
                evidence.MacOsValidationPasses < Math.Max(0, options.NativeWriteMinMacOsValidationPasses))
            {
                return "ValidationCrossOsEvidenceInsufficient";
            }

            if (evidence.MacOsConsistencyPasses < Math.Max(0, options.NativeWriteMinMacOsConsistencyPasses))
            {
                return "ValidationMacOsConsistencyEvidenceInsufficient";
            }

            if (options.NativeWriteRequireMacOsValidationForStable &&
                evidence.MacOsValidationPasses < Math.Max(0, options.NativeWriteMinMacOsValidationPasses))
            {
                return "ValidationMacOsEvidenceInsufficient";
            }

            if (options.NativeWriteStableRequiresPowerLossPass &&
                evidence.PowerLossReplayPasses < Math.Max(0, options.NativeWriteMinPowerLossReplayPasses))
            {
                return "ValidationPowerLossReplayEvidenceInsufficient";
            }

            if (options.NativeWriteStableRequiresPowerLossPass &&
                !evidence.PowerLossPassVerified)
            {
                return "ValidationPowerLossEvidenceInsufficient";
            }
        }

        if (requiredValidationState == NativeWriteValidationState.CanonicalImageValidated &&
            effectiveValidationState < NativeWriteValidationState.CanonicalImageValidated)
        {
            return "ValidationCanonicalEvidenceInsufficient";
        }

        return effectiveValidationState < requiredValidationState
            ? "ValidationEvidenceInsufficient"
            : null;
    }

    private static string? ExtractSpecialRole(IReadOnlyList<string>? reasons)
    {
        if (reasons is null) return null;
        foreach (var reason in reasons)
        {
            if (reason.StartsWith("special-role:", StringComparison.OrdinalIgnoreCase))
            {
                return reason["special-role:".Length..];
            }
        }

        return null;
    }

    private static bool HasFeature(VolumeInfo volume, string featureName)
        => (volume.WriteUnsupportedFeatures?.Any(f => string.Equals(f, featureName, StringComparison.OrdinalIgnoreCase)) ?? false) ||
           (volume.WriteIncompatibilities?.Any(f => f.Contains(featureName, StringComparison.OrdinalIgnoreCase)) ?? false);

    private static bool IsRawPhysicalDevice(string? deviceId)
        => !string.IsNullOrWhiteSpace(deviceId) &&
           (deviceId.StartsWith(@"\\.\PhysicalDrive", StringComparison.OrdinalIgnoreCase) ||
            deviceId.StartsWith(@"\\?\PhysicalDrive", StringComparison.OrdinalIgnoreCase));
}
