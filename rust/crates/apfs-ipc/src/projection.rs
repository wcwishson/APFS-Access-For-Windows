//! `MountedStatusProjection.FromMounts`: the per-volume status rows the tray shows.

use crate::messages::MountedVolumeDisplay;
use crate::text::{cmp_ignore_case, is_blank};
use apfs_model::models::{MountAccessMode, MountedVolumeState, RuntimeState};

/// `FromMounts(mounts)`: mounts with a mount point, ordered by mount point (OrdinalIgnoreCase,
/// stable).
pub fn from_mounts(mounts: &[MountedVolumeState]) -> Vec<MountedVolumeDisplay> {
    let mut rows: Vec<MountedVolumeDisplay> =
        mounts.iter().filter(|m| !is_blank(Some(&m.mount_point))).map(project).collect();
    rows.sort_by(|a, b| cmp_ignore_case(&a.mount_point, &b.mount_point));
    rows
}

fn nonblank(value: Option<&str>) -> Option<String> {
    (!is_blank(value)).then(|| value.unwrap_or_default().to_string())
}

fn project(m: &MountedVolumeState) -> MountedVolumeDisplay {
    let read_write = m.access_mode == MountAccessMode::ReadWrite;
    MountedVolumeDisplay {
        volume_id: m.volume_id.clone(),
        mount_point: m.mount_point.clone(),
        volume_name: nonblank(m.volume_name.as_deref())
            .or_else(|| volume_name_from_volume_id(&m.volume_id))
            .unwrap_or_else(|| "APFS".into()),
        device_id: nonblank(m.device_id.as_deref()).or_else(|| device_id_from_volume_id(&m.volume_id)).unwrap_or_default(),
        device_display_name: nonblank(m.device_display_name.as_deref())
            .or_else(|| device_id_from_volume_id(&m.volume_id))
            .unwrap_or_else(|| "APFS drive".into()),
        access_mode: m.access_mode.into(),
        recovery_identity: m.recovery_identity.clone(),
        state: if read_write { RuntimeState::MountedRw } else { RuntimeState::MountedRo }.into(),
        write_enabled: read_write,
        write_backend: m.write_backend.clone(),
        commit_model: m.commit_model.into(),
        native_write_readiness: m.native_write_readiness.into(),
        native_write_engine_state: m.native_write_engine_state.into(),
        native_write_validation_state: m.native_write_validation_state.into(),
        native_write_safety_state: m.native_write_safety_state.into(),
        recovery_active: m.recovery_active,
        recovery_reason: m.recovery_reason.clone(),
        last_recovery_action: m.last_recovery_action.clone(),
        last_commit_xid: m.last_commit_xid,
        write_incompatibilities: m.write_incompatibilities.clone(),
        write_unsupported_features: m.write_unsupported_features.clone(),
        dirty_transaction_count: m.dirty_transaction_count,
        shutdown_drain_active: m.shutdown_drain_active,
        in_flight_mutation_callbacks: m.in_flight_mutation_callbacks,
        native_write_validation_evidence: m.native_write_validation_evidence.clone(),
        native_write_diagnostics: m.native_write_diagnostics.clone(),
        mount_ready: m.mount_ready,
        host_process_id: m.host_process_id,
        wal_accepted_sequence: m.wal_accepted_sequence,
        wal_apfs_durable_sequence: m.wal_apfs_durable_sequence,
        wal_cleanup_sequence: m.wal_cleanup_sequence,
        pending_durability: m.runtime_mutation_pending
            || m.runtime_watermarks_known == Some(false)
            || m.wal_cleanup_sequence < m.wal_apfs_durable_sequence
            || m.wal_accepted_sequence > m.wal_apfs_durable_sequence
            || m.dirty_transaction_count > 0
            || m.shutdown_drain_active
            || m.in_flight_mutation_callbacks > 0,
        host_ownership_state: if m.host_process_id > 0 { "owned" } else { "unknown" }.into(),
        catalog_volume_id: m.catalog_volume_id.clone(),
        catalog_container_uuid: m.catalog_container_uuid.clone(),
        catalog_volume_object_id: m.catalog_volume_object_id,
        catalog_decision: m.catalog_decision.map(Into::into),
        catalog_reasons: m.catalog_reasons.clone(),
        catalog_auto_mount_allowed: m.catalog_auto_mount_allowed,
        drive_letter_preference: None,
        catalog_space: m.catalog_space.clone(),
        has_runtime_status: m.runtime_watermarks_known.unwrap_or(true),
        catalog_volume_uuid: m.catalog_volume_uuid.clone(),
        host_process_creation_time_file_time_utc: m.host_process_creation_time_file_time_utc,
        read_only_by_choice: false,
    }
}

/// The text after the last `|`, trimmed, when nonblank.
fn volume_name_from_volume_id(id: &str) -> Option<String> {
    if is_blank(Some(id)) {
        return None;
    }
    let i = id.rfind('|')?;
    if i >= id.len() - 1 {
        return None;
    }
    nonblank(Some(id[i + 1..].trim_matches(char::is_whitespace)))
}

/// The text before the first `|` (at index > 0), trimmed, when nonblank.
fn device_id_from_volume_id(id: &str) -> Option<String> {
    if is_blank(Some(id)) {
        return None;
    }
    let i = id.find('|')?;
    if i == 0 {
        return None;
    }
    nonblank(Some(id[..i].trim_matches(char::is_whitespace)))
}
