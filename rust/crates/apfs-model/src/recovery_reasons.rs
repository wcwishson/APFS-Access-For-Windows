//! Why a volume needs recovery.

use apfs_win::ordinal::lower;
use crate::net::{eq_ignore_case, index_of_ignore_case, is_letter_or_digit, is_null_or_white_space};

const ALIASES: &[(&str, &str)] = &[
    ("committimedout", "CommitTimedOut"),
    ("commitnotwritable", "CommitNotWritable"),
    ("commitmodelnotcanonical", "CommitModelNotCanonical"),
    ("fixturelegacyfallbackactive", "FixtureLegacyFallbackActive"),
    ("fixturecompatibilitypathactive", "FixtureCompatibilityPathActive"),
    ("scaffoldcommitblobactive", "ScaffoldCommitBlobActive"),
    ("commitnotready", "CommitNotReady"),
    ("commitallocationfailed", "CommitAllocationFailed"),
    ("commitinvariantfailed", "CommitInvariantFailed"),
    ("commitpersistorflushfailed", "CommitPersistOrFlushFailed"),
    ("commitinterruptedbeforeobjectmappersist", "CommitInterruptedBeforeObjectMapPersist"),
    ("commitobjectmappersistfailed", "CommitObjectMapPersistFailed"),
    ("commitobjectmaproundtripfailed", "CommitObjectMapRoundTripFailed"),
    ("commitinterruptedbeforespacemanpersist", "CommitInterruptedBeforeSpacemanPersist"),
    ("commitspacemanpersistfailed", "CommitSpacemanPersistFailed"),
    ("commitspacemanroundtripfailed", "CommitSpacemanRoundTripFailed"),
    ("commitinterruptedbeforeinodepersist", "CommitInterruptedBeforeInodePersist"),
    ("commitinodepersistfailed", "CommitInodePersistFailed"),
    ("commitinoderoundtripfailed", "CommitInodeRoundTripFailed"),
    ("commitinterruptedbeforebtreepersist", "CommitInterruptedBeforeBtreePersist"),
    ("commitbtreepersistfailed", "CommitBtreePersistFailed"),
    ("commitbtreeroundtripfailed", "CommitBtreeRoundTripFailed"),
    ("commitinterruptedbeforereplaypersist", "CommitInterruptedBeforeReplayPersist"),
    ("commitreplaypersistfailed", "CommitReplayPersistFailed"),
    ("commitinterruptedbeforereplayroundtripverify", "CommitInterruptedBeforeReplayRoundTripVerify"),
    ("commitreplayroundtripfailed", "CommitReplayRoundTripFailed"),
    ("commitinterruptedbeforecheckpointswitch", "CommitInterruptedBeforeCheckpointSwitch"),
    ("commitcheckpointwritefailed", "CommitCheckpointWriteFailed"),
    ("commitinterruptedbeforecheckpointroundtripverify", "CommitInterruptedBeforeCheckpointRoundTripVerify"),
    ("commitcheckpointroundtripfailed", "CommitCheckpointRoundTripFailed"),
    ("commitinterruptedbeforecheckpointflush", "CommitInterruptedBeforeCheckpointFlush"),
    ("commitcheckpointflushfailed", "CommitCheckpointFlushFailed"),
    ("nativewritebootstrapfailed", "NativeWriteBootstrapFailed"),
    ("containerstateloadfailed", "ContainerStateLoadFailed"),
    ("objectmaploadfailed", "ObjectMapLoadFailed"),
    ("spacemanstateloadfailed", "SpacemanStateLoadFailed"),
    ("volumestateloadfailed", "VolumeStateLoadFailed"),
    ("persistentstateloadfailed", "PersistentStateLoadFailed"),
    ("rootstateinvalid", "RootStateInvalid"),
    ("integritycheckfailedonmount", "IntegrityCheckFailedOnMount"),
    ("integritymissingallocationmap", "IntegrityMissingAllocationMap"),
    ("missingallocation", "IntegrityMissingAllocationMap"),
    ("missingallocationmap", "IntegrityMissingAllocationMap"),
    ("persistentstateaheadofsuperblock", "PersistentStateAheadOfSuperblock"),
    ("persistentstatebehindsuperblock", "PersistentStateBehindSuperblock"),
    ("recoveryloadvolumestatefailed", "RecoveryLoadVolumeStateFailed"),
    ("recoverypersistentstateloadfailed", "RecoveryPersistentStateLoadFailed"),
    ("replayintegritycheckfailed", "ReplayIntegrityCheckFailed"),
    ("replaymetadatastatemissing", "ReplayMetadataStateMissing"),
    ("replaycanonicalcandidatemissing", "ReplayCanonicalCandidateMissing"),
    ("replaycheckpointpendingwindow", "ReplayCheckpointPendingWindow"),
    ("replaycheckpointnotpendingwindow", "ReplayCheckpointNotPendingWindow"),
    ("replayxidwindowinvalid", "ReplayXidWindowInvalid"),
    ("replaycommitblobinvalid", "ReplayCommitBlobInvalid"),
    ("replaycommitblobreadfailed", "ReplayCommitBlobReadFailed"),
    ("replayinterruptedbeforecheckpointswitch", "ReplayInterruptedBeforeCheckpointSwitch"),
    ("replaycheckpointwritefailed", "ReplayCheckpointWriteFailed"),
    ("replayinterruptedbeforecheckpointflush", "ReplayInterruptedBeforeCheckpointFlush"),
    ("replaycheckpointflushfailed", "ReplayCheckpointFlushFailed"),
    ("recoverymarkerdirty", "RecoveryMarkerDirty"),
    ("recoveryrequired", "RecoveryRequired"),
    ("dirtytransactionlimitexceeded", "DirtyTransactionLimitExceeded"),
    ("nativemutationstagingfailed", "NativeMutationStagingFailed"),
    ("canonicalpathnotactive", "CanonicalPathNotActive"),
    ("canonicalgatefailure", "CanonicalPathNotActive"),
    ("canonicalstatenotloaded", "CanonicalStateNotLoaded"),
    ("canonicalvolumestateloadfailed", "CanonicalVolumeStateLoadFailed"),
    ("canonicalobjectmapstateinvalid", "CanonicalObjectMapStateInvalid"),
    ("canonicalspacemanstateinvalid", "CanonicalSpacemanStateInvalid"),
    ("canonicalvolumetreestateinvalid", "CanonicalVolumeTreeStateInvalid"),
    ("nativewritenotready", "NativeWriteNotReady"),
    ("writedevicenotallowed", "WriteDeviceNotAllowed"),
    ("commitpathnotready", "CommitPathNotReady"),
    ("canonicalcommitnotready", "CanonicalCommitNotReady"),
    ("validationevidenceinsufficient", "ValidationEvidenceInsufficient"),
    ("validationcrashfaultevidenceinsufficient", "ValidationCrashFaultEvidenceInsufficient"),
    ("validationcrashstagematrixevidenceinsufficient", "ValidationCrashStageMatrixEvidenceInsufficient"),
    ("validationhardwarepilotevidenceinsufficient", "ValidationHardwarePilotEvidenceInsufficient"),
    ("validationhotunplugevidenceinsufficient", "ValidationHotUnplugEvidenceInsufficient"),
    ("validationcrossosevidenceinsufficient", "ValidationCrossOsEvidenceInsufficient"),
    ("validationmacosevidenceinsufficient", "ValidationMacOsEvidenceInsufficient"),
    ("validationmacosconsistencyevidenceinsufficient", "ValidationMacOsConsistencyEvidenceInsufficient"),
    ("validationpowerlossreplayevidenceinsufficient", "ValidationPowerLossReplayEvidenceInsufficient"),
    ("validationpowerlossevidenceinsufficient", "ValidationPowerLossEvidenceInsufficient"),
    ("validationcanonicalevidenceinsufficient", "ValidationCanonicalEvidenceInsufficient"),
    ("validationhardwarepilotevidencestale", "ValidationHardwarePilotEvidenceStale"),
    ("validationstableevidencestale", "ValidationStableEvidenceStale"),
    ("writegateblocked", "WriteGateBlocked"),
    ("writegatepolicyblocked", "WriteGateBlocked"),
];

const EXPLICIT_CANONICAL_GATE_REASONS: &[&str] = &[
    "CanonicalStateNotLoaded",
    "CanonicalVolumeStateLoadFailed",
    "CanonicalObjectMapStateInvalid",
    "CanonicalSpacemanStateInvalid",
    "CanonicalVolumeTreeStateInvalid",
    "NativeWriteNotReady",
    "WriteDeviceNotAllowed",
    "CommitPathNotReady",
    "CanonicalCommitNotReady",
    "FixtureCompatibilityPathActive",
    "ScaffoldCommitBlobActive",
];

const HIGH_PRIORITY_REPLAY_REASONS: &[&str] = &[
    "IntegrityMissingAllocationMap",
    "ReplayCheckpointPendingWindow",
    "ReplayCheckpointNotPendingWindow",
    "ReplayCanonicalCandidateMissing",
];

pub fn get_priority(recovery_reason: Option<&str>) -> i32 {
    let Some(normalized) = normalize(recovery_reason) else {
        return i32::MAX;
    };
    if EXPLICIT_CANONICAL_GATE_REASONS.iter().any(|r| eq_ignore_case(r, &normalized)) {
        return 0;
    }
    if HIGH_PRIORITY_REPLAY_REASONS.iter().any(|r| eq_ignore_case(r, &normalized)) {
        return 1;
    }
    match normalized.as_str() {
        "CanonicalPathNotActive" => 2,
        "WriteGateBlocked" => 3,
        _ => 4,
    }
}

/// `TryExtractReasonToken`: the `[letters/digits/_/-]` run after the first `reason=`.
pub fn try_extract_reason_token(warning: Option<&str>) -> Option<String> {
    let warning = warning?;
    if is_null_or_white_space(Some(warning)) {
        return None;
    }
    let chars: Vec<char> = warning.chars().collect();
    let marker_index = index_of_ignore_case(warning, "reason=")?;
    let start = marker_index + "reason=".len();
    let mut end = start;
    while end < chars.len() && (is_letter_or_digit(chars[end]) || chars[end] == '_' || chars[end] == '-') {
        end += 1;
    }
    if end <= start {
        return None;
    }
    Some(chars[start..end].iter().collect())
}

pub fn normalize(recovery_reason: Option<&str>) -> Option<String> {
    let reason = recovery_reason?;
    if is_null_or_white_space(Some(reason)) {
        return None;
    }
    let trimmed = crate::net::trim(reason);
    let token: String = trimmed.chars().filter(|c| is_letter_or_digit(*c)).map(lower).collect();
    Some(
        ALIASES
            .iter()
            .find(|(alias, _)| *alias == token)
            .map(|(_, canonical)| canonical.to_string())
            .unwrap_or_else(|| trimmed.to_string()),
    )
}
