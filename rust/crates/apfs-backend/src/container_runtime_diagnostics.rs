//! Projects container child status onto mounted rows.
//! Runtime labels never mint hardware or macOS acceptance evidence.

use apfs_model::models::{
    MountedVolumeState, NativeWriteCommitModel, NativeWriteEngineState, NativeWriteReadiness, NativeWriteValidationState,
};

use crate::apfs_container_status::ContainerVolumeStatus;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContainerRuntimeDiagnostics {
    pub commit_model: NativeWriteCommitModel,
    pub readiness: NativeWriteReadiness,
    pub engine_state: NativeWriteEngineState,
    pub validation_state: NativeWriteValidationState,
}

impl ContainerRuntimeDiagnostics {
    /// `ApplyWatermarks(current, known, child)`: known child durability replaces the row's
    /// counters; without it the watermarks are unknown and a mutation is assumed pending.
    pub fn apply_watermarks(current: &MountedVolumeState, known: bool, child: Option<&ContainerVolumeStatus>) -> MountedVolumeState {
        let drain = if known { child.and_then(|c| c.drain) } else { None };
        let mut next = current.clone();
        next.runtime_watermarks_known = Some(drain.is_some());
        next.runtime_mutation_pending = drain.is_none_or(|d| d.pending);
        if let Some(drain) = drain {
            next.dirty_transaction_count = drain.dirty_transactions;
            next.in_flight_mutation_callbacks = drain.in_flight_callbacks;
            next.shutdown_drain_active = drain.shutdown_drain;
            next.wal_accepted_sequence = drain.accepted;
            next.wal_apfs_durable_sequence = drain.durable;
            next.wal_cleanup_sequence = drain.cleanup;
        }
        next
    }

    #[allow(clippy::too_many_arguments)]
    pub fn project(
        canonical_only: bool,
        known: bool,
        lease_held: bool,
        ready: bool,
        writable: bool,
        recovery: bool,
        degraded: bool,
        checkpoint_xid: u64,
    ) -> Self {
        let proven = canonical_only && known && lease_held && ready && checkpoint_xid != 0;
        let readiness = if !known || !lease_held || !ready {
            NativeWriteReadiness::Unavailable
        } else if recovery {
            NativeWriteReadiness::RecoveryMode
        } else if degraded {
            NativeWriteReadiness::Degraded
        } else if proven && writable {
            NativeWriteReadiness::CommitReady
        } else {
            NativeWriteReadiness::Unavailable
        };
        Self {
            commit_model: if canonical_only {
                NativeWriteCommitModel::CanonicalApfsCheckpoint
            } else {
                NativeWriteCommitModel::ScaffoldCheckpoint
            },
            readiness,
            engine_state: if proven && (writable || recovery || degraded) {
                NativeWriteEngineState::Transactional
            } else {
                NativeWriteEngineState::Scaffold
            },
            validation_state: if proven && writable && !recovery && !degraded {
                NativeWriteValidationState::CanonicalImageValidated
            } else {
                NativeWriteValidationState::Scaffold
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apfs_container_status::ContainerVolumeDrainStatus;
    use apfs_model::models::MountAccessMode;

    #[test]
    fn projection_never_claims_more_than_the_child_proves() {
        let ready = ContainerRuntimeDiagnostics::project(true, true, true, true, true, false, false, 7);
        assert_eq!(ready.readiness, NativeWriteReadiness::CommitReady);
        assert_eq!(ready.engine_state, NativeWriteEngineState::Transactional);
        assert_eq!(ready.validation_state, NativeWriteValidationState::CanonicalImageValidated);
        let no_checkpoint = ContainerRuntimeDiagnostics::project(true, true, true, true, true, false, false, 0);
        assert_eq!(no_checkpoint.readiness, NativeWriteReadiness::Unavailable);
        assert_eq!(no_checkpoint.engine_state, NativeWriteEngineState::Scaffold);
        let recovery = ContainerRuntimeDiagnostics::project(true, true, true, true, false, true, true, 7);
        assert_eq!(recovery.readiness, NativeWriteReadiness::RecoveryMode);
        assert_eq!(recovery.engine_state, NativeWriteEngineState::Transactional);
        assert_eq!(recovery.validation_state, NativeWriteValidationState::Scaffold);
        let degraded = ContainerRuntimeDiagnostics::project(false, true, true, true, true, false, true, 7);
        assert_eq!(degraded.readiness, NativeWriteReadiness::Degraded);
        assert_eq!(degraded.commit_model, NativeWriteCommitModel::ScaffoldCheckpoint);
        let unknown = ContainerRuntimeDiagnostics::project(true, false, true, true, true, true, false, 7);
        assert_eq!(unknown.readiness, NativeWriteReadiness::Unavailable);
    }

    #[test]
    fn watermarks_apply_only_from_known_children() {
        let mut row = MountedVolumeState::new("v", "R:\\", MountAccessMode::ReadWrite);
        row.dirty_transaction_count = 4;
        let child = ContainerVolumeStatus {
            drain: Some(ContainerVolumeDrainStatus {
                dirty_transactions: 1,
                in_flight_callbacks: 2,
                shutdown_drain: true,
                accepted: 9,
                durable: 8,
                cleanup: 7,
                pending: false,
            }),
            ..Default::default()
        };
        let applied = ContainerRuntimeDiagnostics::apply_watermarks(&row, true, Some(&child));
        assert_eq!(applied.runtime_watermarks_known, Some(true));
        assert!(!applied.runtime_mutation_pending);
        assert_eq!((applied.dirty_transaction_count, applied.in_flight_mutation_callbacks), (1, 2));
        assert_eq!((applied.wal_accepted_sequence, applied.wal_apfs_durable_sequence, applied.wal_cleanup_sequence), (9, 8, 7));
        let unknown = ContainerRuntimeDiagnostics::apply_watermarks(&row, false, Some(&child));
        assert_eq!(unknown.runtime_watermarks_known, Some(false));
        assert!(unknown.runtime_mutation_pending);
        assert_eq!(unknown.dirty_transaction_count, 4);
    }
}
