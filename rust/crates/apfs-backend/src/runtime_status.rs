//! Names and derived values of the write state of a mounted volume.

use apfs_model::models::{
    MountAccessMode, NativeWriteReadiness, NativeWriteSafetyState,
};
use apfs_model::net::{eq_ignore_case, is_null_or_white_space, trim};
use apfs_model::recovery_reasons;

use crate::error::Result;

const DISABLED: &str = "Disabled";
const NATIVE: &str = "Native";
const OVERLAY: &str = "Overlay";

// ---------------------------------------------------------------------------------------------
// Defaults and fail-closed status
// ---------------------------------------------------------------------------------------------

pub fn is_write_backend_mode(configured: Option<&str>, target: &str) -> bool {
    match configured {
        Some(value) if !is_null_or_white_space(Some(value)) => eq_ignore_case(trim(value), target),
        _ => false,
    }
}

// ---------------------------------------------------------------------------------------------
// Normalization helpers
// ---------------------------------------------------------------------------------------------

fn normalize_recovery_reason(value: Option<&str>) -> Option<String> {
    recovery_reasons::normalize(value)
}

pub fn normalize_write_backend_name(value: Option<&str>) -> &'static str {
    let normalized = value.map(trim);
    if normalized.is_some_and(|v| eq_ignore_case(v, NATIVE)) {
        NATIVE
    } else if normalized.is_some_and(|v| eq_ignore_case(v, OVERLAY)) {
        OVERLAY
    } else {
        DISABLED
    }
}

fn normalize_token(value: Option<&str>) -> Option<String> {
    match value {
        Some(v) if !is_null_or_white_space(Some(v)) => Some(trim(v).to_string()),
        _ => None,
    }
}

pub fn derive_safety_state(
    access_mode: MountAccessMode,
    write_backend: &str,
    readiness: NativeWriteReadiness,
    recovery_active: bool,
    fallback: NativeWriteSafetyState,
) -> NativeWriteSafetyState {
    if access_mode != MountAccessMode::ReadWrite || eq_ignore_case(write_backend, DISABLED) {
        return NativeWriteSafetyState::ReadOnlyFallback;
    }
    if recovery_active || matches!(readiness, NativeWriteReadiness::Degraded | NativeWriteReadiness::RecoveryMode) {
        return NativeWriteSafetyState::RecoveryBlocked;
    }
    if fallback == NativeWriteSafetyState::StableReadWrite {
        return NativeWriteSafetyState::StableReadWrite;
    }
    NativeWriteSafetyState::PilotReadWrite
}

pub fn derive_last_recovery_action(recovery_reason: Option<&str>, explicit_action: Option<&str>) -> Option<String> {
    if let Some(explicit) = normalize_token(explicit_action) {
        return Some(explicit);
    }
    let action = match normalize_recovery_reason(recovery_reason).as_deref()? {
        "CommitTimedOut" => "DowngradedAfterCommitTimeout",
        "CommitNotWritable" => "DowngradedAfterNotWritable",
        "CommitModelNotCanonical" => "DowngradedAfterCommitModelMismatch",
        "FixtureLegacyFallbackActive" => "DowngradedAfterFixtureFallback",
        "FixtureCompatibilityPathActive" => "DowngradedAfterFixtureCompatibilityPath",
        "ScaffoldCommitBlobActive" => "DowngradedAfterScaffoldCommitBlob",
        "CommitNotReady" => "DowngradedAfterNotReady",
        "CommitAllocationFailed" => "DowngradedAfterAllocationFailure",
        "CommitInvariantFailed" => "DowngradedAfterInvariantFailure",
        "CommitPersistOrFlushFailed"
        | "CommitInterruptedBeforeObjectMapPersist"
        | "CommitObjectMapPersistFailed"
        | "CommitObjectMapRoundTripFailed"
        | "CommitInterruptedBeforeSpacemanPersist"
        | "CommitSpacemanPersistFailed"
        | "CommitSpacemanRoundTripFailed"
        | "CommitInterruptedBeforeInodePersist"
        | "CommitInodePersistFailed"
        | "CommitInodeRoundTripFailed"
        | "CommitInterruptedBeforeBtreePersist"
        | "CommitBtreePersistFailed"
        | "CommitBtreeRoundTripFailed"
        | "CommitInterruptedBeforeReplayPersist"
        | "CommitReplayPersistFailed"
        | "CommitInterruptedBeforeReplayRoundTripVerify"
        | "CommitReplayRoundTripFailed" => "DowngradedAfterPersistFailure",
        "CommitInterruptedBeforeCheckpointSwitch"
        | "CommitInterruptedBeforeCheckpointRoundTripVerify"
        | "CommitInterruptedBeforeCheckpointFlush" => "DowngradedAfterCheckpointInterruption",
        "CommitCheckpointWriteFailed" | "CommitCheckpointRoundTripFailed" => "DowngradedAfterCheckpointWriteFailure",
        "CommitCheckpointFlushFailed" => "DowngradedAfterCheckpointFlushFailure",
        "NativeWriteBootstrapFailed"
        | "ContainerStateLoadFailed"
        | "ObjectMapLoadFailed"
        | "SpacemanStateLoadFailed"
        | "VolumeStateLoadFailed"
        | "PersistentStateLoadFailed"
        | "RootStateInvalid" => "BootstrapFailClosed",
        "IntegrityCheckFailedOnMount" => "BootstrapIntegrityBlocked",
        "IntegrityMissingAllocationMap" => "BootstrapIntegrityMissingAllocationMap",
        "PersistentStateAheadOfSuperblock"
        | "PersistentStateBehindSuperblock"
        | "RecoveryLoadVolumeStateFailed"
        | "RecoveryPersistentStateLoadFailed"
        | "ReplayIntegrityCheckFailed"
        | "ReplayMetadataStateMissing"
        | "ReplayCanonicalCandidateMissing"
        | "ReplayCheckpointPendingWindow"
        | "ReplayCheckpointNotPendingWindow"
        | "ReplayXidWindowInvalid"
        | "ReplayCommitBlobInvalid"
        | "ReplayCommitBlobReadFailed"
        | "ReplayInterruptedBeforeCheckpointSwitch"
        | "ReplayCheckpointWriteFailed"
        | "ReplayInterruptedBeforeCheckpointFlush"
        | "ReplayCheckpointFlushFailed" => "ReplaySkippedFailClosed",
        "RecoveryMarkerDirty" => "RecoveryMarkerDetected",
        "RecoveryRequired" => "RecoveryRequiredBlock",
        "DirtyTransactionLimitExceeded" => "DowngradedAfterDirtyTransactionLimit",
        "NativeMutationStagingFailed" => "DowngradedAfterMutationStagingFailure",
        "CanonicalPathNotActive" => "DowngradedAfterCanonicalPathProofMissing",
        "CanonicalStateNotLoaded"
        | "CanonicalVolumeStateLoadFailed"
        | "CanonicalObjectMapStateInvalid"
        | "CanonicalSpacemanStateInvalid"
        | "CanonicalVolumeTreeStateInvalid"
        | "NativeWriteNotReady"
        | "WriteDeviceNotAllowed"
        | "CommitPathNotReady"
        | "CanonicalCommitNotReady" => "DowngradedAfterCanonicalGateFailure",
        "ValidationEvidenceInsufficient" => "DowngradedAfterValidationEvidenceGate",
        "ValidationCrashFaultEvidenceInsufficient" => "DowngradedAfterValidationCrashFaultGate",
        "ValidationCrashStageMatrixEvidenceInsufficient" => "DowngradedAfterValidationCrashMatrixGate",
        "ValidationHardwarePilotEvidenceInsufficient" => "DowngradedAfterValidationHardwarePilotGate",
        "ValidationHotUnplugEvidenceInsufficient" => "DowngradedAfterValidationHotUnplugGate",
        "ValidationCrossOsEvidenceInsufficient" => "DowngradedAfterValidationCrossOsGate",
        "ValidationMacOsEvidenceInsufficient" => "DowngradedAfterValidationMacOsGate",
        "ValidationMacOsConsistencyEvidenceInsufficient" => "DowngradedAfterValidationMacOsConsistencyGate",
        "ValidationPowerLossReplayEvidenceInsufficient" => "DowngradedAfterValidationPowerLossReplayGate",
        "ValidationPowerLossEvidenceInsufficient" => "DowngradedAfterValidationPowerLossGate",
        "ValidationCanonicalEvidenceInsufficient" => "DowngradedAfterValidationCanonicalGate",
        "ValidationHardwarePilotEvidenceStale" => "DowngradedAfterValidationHardwarePilotStale",
        "ValidationStableEvidenceStale" => "DowngradedAfterValidationStableStale",
        "WriteGateBlocked" => "DowngradedAfterWriteGatePolicy",
        _ => return None,
    };
    Some(action.to_string())
}

/// `ReadAllTextSharedAsync(path)`: share read/write/delete, BOM-detecting UTF-8 decode.
pub fn read_all_text_shared(path: &str) -> Result<String> {
    let handle = apfs_win::dotnet::open_handle(path, apfs_win::dotnet::GENERIC_READ, 1 | 2 | 4, 0)?;
    let mut file = std::fs::File::from(handle);
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes)?;
    Ok(crate::dotnet::decode_text_detecting_bom(&bytes))
}
