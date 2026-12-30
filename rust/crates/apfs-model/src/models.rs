//! Devices, volumes and mounts as the service reports them.
//!
//! Records serialize with their 1.0.7 property names in declaration order (System.Text.Json
//! defaults); wrap in [`crate::naming::CamelCase`] for camel-cased surfaces. Optional 1.0.7
//! constructor parameters keep their 1.0.7 default when the member is absent. Required
//! constructor parameters are required here: System.Text.Json would bind `default(T)` for a
//! missing member, which Core never relies on (fail-closed deviation).

use crate::capabilities::ApfsCapabilityDecision;
use crate::encrypted::{EncryptedImageProfile, EncryptedVolumeState};
use crate::topology::{ApfsSpaceAmount, ApfsTopologySnapshot, ApfsVolumeSpaceProjection};
use apfs_json::NetDateTime;
use serde::{Deserialize, Serialize};

net_enum! {
    pub enum MountAccessMode {
        ReadWrite = 0,
        ReadOnly = 1,
    }
}

net_enum! {
    pub enum RuntimeState {
        Starting = 0,
        Idle = 1,
        MountedRw = 2,
        MountedRo = 3,
        Error = 4,
        Stopping = 5,
    }
}

net_enum! {
    pub enum NativeWriteReadiness {
        Unavailable = 0,
        BootstrapReady = 1,
        MutationReady = 2,
        CommitReady = 3,
        RecoveryMode = 4,
        Degraded = 5,
    }
}

net_enum! {
    pub enum NativeWriteSafetyState {
        ReadOnlyFallback = 0,
        PilotReadWrite = 1,
        StableReadWrite = 2,
        RecoveryBlocked = 3,
    }
}

net_enum! {
    pub enum NativeWriteEngineState {
        Scaffold = 0,
        Transactional = 1,
        HardwareValidated = 2,
        Stable = 3,
    }
}

net_enum! {
    pub enum NativeWriteValidationState {
        Scaffold = 0,
        CanonicalImageValidated = 1,
        HardwarePilotValidated = 2,
        CrossOsValidated = 3,
        Stable = 4,
    }
}

net_enum! {
    pub enum NativeWriteCommitModel {
        ScaffoldCheckpoint = 0,
        CanonicalApfsCheckpoint = 1,
    }
}

fn default_true() -> bool {
    true
}
fn default_runtime_scope() -> String {
    "Runtime".to_string()
}
fn default_disabled() -> String {
    "Disabled".to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NativeWriteValidationEvidence {
    #[serde(default)]
    pub crash_fault_passes: i32,
    #[serde(default)]
    pub crash_stage_matrix_passes: i32,
    #[serde(default)]
    pub hardware_pilot_passes: i32,
    #[serde(default)]
    pub hot_unplug_passes: i32,
    #[serde(default)]
    pub mac_os_validation_passes: i32,
    #[serde(default)]
    pub mac_os_consistency_passes: i32,
    #[serde(default)]
    pub power_loss_replay_passes: i32,
    #[serde(default)]
    pub power_loss_pass_verified: bool,
    #[serde(default)]
    pub last_validated_utc: Option<NetDateTime>,
    #[serde(default)]
    pub last_validation_profile_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct NativeWriteDiagnostic {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub code: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub message: String,
    #[serde(default)]
    pub is_fail_closed: bool,
    #[serde(default = "default_runtime_scope")]
    pub scope: String,
    #[serde(default)]
    pub recovery_reason: Option<String>,
    #[serde(default)]
    pub recovery_action: Option<String>,
    #[serde(default)]
    pub validation_state: NativeWriteValidationState,
    #[serde(default)]
    pub required_validation_state: NativeWriteValidationState,
    #[serde(default)]
    pub validation_evidence: Option<NativeWriteValidationEvidence>,
    #[serde(default)]
    pub commit_stage: Option<String>,
    #[serde(default)]
    pub replay_stage: Option<String>,
    #[serde(default)]
    pub commit_blob_magic: Option<String>,
    #[serde(default)]
    pub canonical_path_active: Option<bool>,
    #[serde(default)]
    pub device_profile_id: Option<String>,
    #[serde(default)]
    pub validation_scenario: Option<String>,
    #[serde(default)]
    pub evidence_snapshot_id: Option<String>,
    #[serde(default)]
    pub replay_checkpoint_candidate_present: Option<bool>,
    #[serde(default)]
    pub replay_checkpoint_pending_window: Option<bool>,
}

impl NativeWriteDiagnostic {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        NativeWriteDiagnostic {
            code: code.into(),
            message: message.into(),
            is_fail_closed: false,
            scope: default_runtime_scope(),
            recovery_reason: None,
            recovery_action: None,
            validation_state: NativeWriteValidationState::Scaffold,
            required_validation_state: NativeWriteValidationState::Scaffold,
            validation_evidence: None,
            commit_stage: None,
            replay_stage: None,
            commit_blob_magic: None,
            canonical_path_active: None,
            device_profile_id: None,
            validation_scenario: None,
            evidence_snapshot_id: None,
            replay_checkpoint_candidate_present: None,
            replay_checkpoint_pending_window: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
pub struct DeviceInfo {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub device_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub display_name: String,
    #[serde(default)]
    pub is_connected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DeviceInventory {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub device: DeviceInfo,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volumes: Vec<VolumeInfo>,
    #[serde(default)]
    pub topology: Option<ApfsDiscoveryTopology>,
}

/// Published with the rows built by this observation, never fetched from a latest-value cache.
/// DiskIds are explicit observer source bindings; IDs in Snapshot retain their catalog spelling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApfsDiscoveryTopology {
    #[serde(default)]
    pub generation: i64,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub device_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub disk_ids: Vec<String>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub snapshot: ApfsTopologySnapshot,
}

/// A published JSON field whose feature is gone: written as null, ignored when read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct AlwaysNull;

impl<'de> serde::Deserialize<'de> for AlwaysNull {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        serde::de::IgnoredAny::deserialize(deserializer).map(|_| Self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VolumeInfo {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub device_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_name: String,
    #[serde(default)]
    pub supports_read_write: bool,
    #[serde(default)]
    pub is_encrypted: bool,
    #[serde(default = "default_true")]
    pub supports_explorer_mount: bool,
    #[serde(default)]
    pub native_volume_path: Option<String>,
    #[serde(default)]
    pub supports_native_write: bool,
    #[serde(default)]
    pub write_block_reason: Option<String>,
    #[serde(default)]
    pub write_incompatibilities: Option<Vec<String>>,
    #[serde(default)]
    pub write_unsupported_features: Option<Vec<String>>,
    #[serde(default)]
    pub native_write_readiness: NativeWriteReadiness,
    #[serde(default)]
    pub recovery_identity: Option<String>,
    #[serde(default)]
    pub catalog_volume_id: Option<String>,
    #[serde(default)]
    pub catalog_container_uuid: Option<String>,
    #[serde(default)]
    pub catalog_volume_object_id: Option<u64>,
    #[serde(default)]
    pub catalog_decision: Option<ApfsCapabilityDecision>,
    #[serde(default)]
    pub catalog_reasons: Option<Vec<String>>,
    #[serde(default)]
    pub catalog_auto_mount_allowed: Option<bool>,
    #[serde(default)]
    pub native_write_admission_block_reason: Option<String>,
    #[serde(default)]
    pub catalog_volume_uuid: Option<String>,
    #[serde(default)]
    pub drive_letter_preference: Option<DriveLetterPreference>,
    #[serde(default)]
    pub catalog_space: Option<ApfsVolumeSpaceObservation>,
    #[serde(default)]
    pub registered_image: Option<EncryptedImageProfile>,
    #[serde(default)]
    pub encryption_state: Option<EncryptedVolumeState>,
    #[serde(default)]
    pub backup_image_write: AlwaysNull,
}

impl VolumeInfo {
    /// The 1.0.7 positional constructor with every optional parameter at its default.
    pub fn new(
        volume_id: impl Into<String>,
        device_id: impl Into<String>,
        volume_name: impl Into<String>,
        supports_read_write: bool,
    ) -> Self {
        VolumeInfo {
            volume_id: volume_id.into(),
            device_id: device_id.into(),
            volume_name: volume_name.into(),
            supports_read_write,
            is_encrypted: false,
            supports_explorer_mount: true,
            native_volume_path: None,
            supports_native_write: false,
            write_block_reason: None,
            write_incompatibilities: None,
            write_unsupported_features: None,
            native_write_readiness: NativeWriteReadiness::Unavailable,
            recovery_identity: None,
            catalog_volume_id: None,
            catalog_container_uuid: None,
            catalog_volume_object_id: None,
            catalog_decision: None,
            catalog_reasons: None,
            catalog_auto_mount_allowed: None,
            native_write_admission_block_reason: None,
            catalog_volume_uuid: None,
            drive_letter_preference: None,
            catalog_space: None,
            registered_image: None,
            encryption_state: None,
            backup_image_write: AlwaysNull,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MountRequest {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_id: String,
    #[serde(default)]
    pub drive_letter: char,
    #[serde(default)]
    pub access_mode: MountAccessMode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MountResult {
    #[serde(default)]
    pub success: bool,
    pub mount_point: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub effective_access_mode: MountAccessMode,
    #[serde(default)]
    pub diagnostic_code: Option<String>,
    #[serde(default)]
    pub is_read_only: bool,
    #[serde(default)]
    pub write_enabled: bool,
    #[serde(default)]
    pub safety_gate_state: Option<String>,
    #[serde(default = "default_disabled")]
    pub write_backend: String,
    #[serde(default)]
    pub commit_model: NativeWriteCommitModel,
    #[serde(default)]
    pub native_write_readiness: NativeWriteReadiness,
    #[serde(default)]
    pub native_write_engine_state: NativeWriteEngineState,
    #[serde(default)]
    pub native_write_validation_state: NativeWriteValidationState,
    #[serde(default)]
    pub native_write_safety_state: NativeWriteSafetyState,
    #[serde(default)]
    pub write_incompatibilities: Option<Vec<String>>,
    #[serde(default)]
    pub write_unsupported_features: Option<Vec<String>>,
    #[serde(default)]
    pub last_recovery_action: Option<String>,
    #[serde(default)]
    pub dirty_transaction_count: i32,
    #[serde(default)]
    pub shutdown_drain_active: bool,
    #[serde(default)]
    pub in_flight_mutation_callbacks: i32,
    #[serde(default)]
    pub native_write_validation_evidence: Option<NativeWriteValidationEvidence>,
    #[serde(default)]
    pub native_write_diagnostics: Option<Vec<NativeWriteDiagnostic>>,
    #[serde(default)]
    pub mount_ready: bool,
    #[serde(default)]
    pub host_process_id: i32,
    #[serde(default)]
    pub wal_accepted_sequence: u64,
    #[serde(default)]
    pub wal_apfs_durable_sequence: u64,
    #[serde(default)]
    pub wal_cleanup_sequence: u64,
    #[serde(default)]
    pub recovery_active: bool,
    #[serde(default)]
    pub recovery_reason: Option<String>,
    #[serde(default)]
    pub last_commit_xid: Option<u64>,
}

impl MountResult {
    pub fn new(
        success: bool,
        mount_point: Option<String>,
        error: Option<String>,
        effective_access_mode: MountAccessMode,
    ) -> Self {
        MountResult {
            success,
            mount_point,
            error,
            effective_access_mode,
            diagnostic_code: None,
            is_read_only: false,
            write_enabled: false,
            safety_gate_state: None,
            write_backend: default_disabled(),
            commit_model: NativeWriteCommitModel::ScaffoldCheckpoint,
            native_write_readiness: NativeWriteReadiness::Unavailable,
            native_write_engine_state: NativeWriteEngineState::Scaffold,
            native_write_validation_state: NativeWriteValidationState::Scaffold,
            native_write_safety_state: NativeWriteSafetyState::ReadOnlyFallback,
            write_incompatibilities: None,
            write_unsupported_features: None,
            last_recovery_action: None,
            dirty_transaction_count: 0,
            shutdown_drain_active: false,
            in_flight_mutation_callbacks: 0,
            native_write_validation_evidence: None,
            native_write_diagnostics: None,
            mount_ready: false,
            host_process_id: 0,
            wal_accepted_sequence: 0,
            wal_apfs_durable_sequence: 0,
            wal_cleanup_sequence: 0,
            recovery_active: false,
            recovery_reason: None,
            last_commit_xid: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UnmountResult {
    #[serde(default)]
    pub success: bool,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub mount_point: String,
    pub error: Option<String>,
    #[serde(default)]
    pub mount_removed: bool,
    #[serde(default)]
    pub host_ownership_released: bool,
    #[serde(default)]
    pub pending_durability_cleared: bool,
    #[serde(default)]
    pub container_member_detached: bool,
}

impl UnmountResult {
    pub fn new(success: bool, mount_point: impl Into<String>, error: Option<String>) -> Self {
        UnmountResult {
            success,
            mount_point: mount_point.into(),
            error,
            mount_removed: false,
            host_ownership_released: false,
            pending_durability_cleared: false,
            container_member_detached: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MountedVolumeState {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub mount_point: String,
    #[serde(default)]
    pub access_mode: MountAccessMode,
    #[serde(default)]
    pub volume_name: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_display_name: Option<String>,
    #[serde(default = "default_disabled")]
    pub write_backend: String,
    #[serde(default)]
    pub commit_model: NativeWriteCommitModel,
    #[serde(default)]
    pub native_write_readiness: NativeWriteReadiness,
    #[serde(default)]
    pub native_write_engine_state: NativeWriteEngineState,
    #[serde(default)]
    pub native_write_validation_state: NativeWriteValidationState,
    #[serde(default)]
    pub recovery_active: bool,
    #[serde(default)]
    pub last_commit_xid: Option<u64>,
    #[serde(default)]
    pub recovery_reason: Option<String>,
    #[serde(default)]
    pub native_write_safety_state: NativeWriteSafetyState,
    #[serde(default)]
    pub write_incompatibilities: Option<Vec<String>>,
    #[serde(default)]
    pub write_unsupported_features: Option<Vec<String>>,
    #[serde(default)]
    pub last_recovery_action: Option<String>,
    #[serde(default)]
    pub dirty_transaction_count: i32,
    #[serde(default)]
    pub shutdown_drain_active: bool,
    #[serde(default)]
    pub in_flight_mutation_callbacks: i32,
    #[serde(default)]
    pub native_write_validation_evidence: Option<NativeWriteValidationEvidence>,
    #[serde(default)]
    pub native_write_diagnostics: Option<Vec<NativeWriteDiagnostic>>,
    #[serde(default)]
    pub recovery_identity: Option<String>,
    #[serde(default)]
    pub mount_ready: bool,
    #[serde(default)]
    pub host_process_id: i32,
    #[serde(default)]
    pub wal_accepted_sequence: u64,
    #[serde(default)]
    pub wal_apfs_durable_sequence: u64,
    #[serde(default)]
    pub wal_cleanup_sequence: u64,
    #[serde(default)]
    pub catalog_volume_id: Option<String>,
    #[serde(default)]
    pub catalog_container_uuid: Option<String>,
    #[serde(default)]
    pub catalog_volume_object_id: Option<u64>,
    #[serde(default)]
    pub catalog_decision: Option<ApfsCapabilityDecision>,
    #[serde(default)]
    pub catalog_reasons: Option<Vec<String>>,
    #[serde(default)]
    pub catalog_auto_mount_allowed: Option<bool>,
    #[serde(default)]
    pub catalog_space: Option<ApfsVolumeSpaceObservation>,
    #[serde(default)]
    pub catalog_volume_uuid: Option<String>,
    #[serde(default)]
    pub runtime_watermarks_known: Option<bool>,
    #[serde(default)]
    pub runtime_mutation_pending: bool,
    #[serde(default)]
    pub host_process_creation_time_file_time_utc: i64,
}

impl MountedVolumeState {
    pub fn new(volume_id: impl Into<String>, mount_point: impl Into<String>, access_mode: MountAccessMode) -> Self {
        MountedVolumeState {
            volume_id: volume_id.into(),
            mount_point: mount_point.into(),
            access_mode,
            volume_name: None,
            device_id: None,
            device_display_name: None,
            write_backend: default_disabled(),
            commit_model: NativeWriteCommitModel::ScaffoldCheckpoint,
            native_write_readiness: NativeWriteReadiness::Unavailable,
            native_write_engine_state: NativeWriteEngineState::Scaffold,
            native_write_validation_state: NativeWriteValidationState::Scaffold,
            recovery_active: false,
            last_commit_xid: None,
            recovery_reason: None,
            native_write_safety_state: NativeWriteSafetyState::ReadOnlyFallback,
            write_incompatibilities: None,
            write_unsupported_features: None,
            last_recovery_action: None,
            dirty_transaction_count: 0,
            shutdown_drain_active: false,
            in_flight_mutation_callbacks: 0,
            native_write_validation_evidence: None,
            native_write_diagnostics: None,
            recovery_identity: None,
            mount_ready: false,
            host_process_id: 0,
            wal_accepted_sequence: 0,
            wal_apfs_durable_sequence: 0,
            wal_cleanup_sequence: 0,
            catalog_volume_id: None,
            catalog_container_uuid: None,
            catalog_volume_object_id: None,
            catalog_decision: None,
            catalog_reasons: None,
            catalog_auto_mount_allowed: None,
            catalog_space: None,
            catalog_volume_uuid: None,
            runtime_watermarks_known: None,
            runtime_mutation_pending: false,
            host_process_creation_time_file_time_utc: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DriveLetterPreference {
    pub volume_uuid: Option<String>,
    pub preferred_letter: Option<String>,
    pub actual_letter: Option<String>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub state: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub text: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub allowed_letters: String,
    #[serde(default)]
    pub can_edit: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DriveLetterPreferenceResult {
    #[serde(default)]
    pub success: bool,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub code: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub message: String,
}

/// One catalog scan, retained with its checkpoint identity. Runtime availability is reported by
/// FsHost; this observation must never authorize allocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApfsVolumeSpaceObservation {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub container_id: String,
    #[serde(default)]
    pub checkpoint_xid: u64,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub container_total: ApfsSpaceAmount,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub container_free: ApfsSpaceAmount,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume: ApfsVolumeSpaceProjection,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OrdinaryManagementImageRegistration {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub source_image: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub destination_image: String,
}

net_enum! {
    pub enum RawSnapshotHardwareQualificationScheme {
        Unavailable = 0,
        QualifiedSerialTuple = 1,
        QualifiedDeviceVpd = 2,
    }
}

/// Operator-supplied qualification belongs in private configuration, never inferred from
/// discovered hardware.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RawSnapshotHardwareQualification {
    pub scheme: RawSnapshotHardwareQualificationScheme,
    pub bus_type: Option<u32>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub qualified_serial: Option<String>,
    pub qualified_vpd_type: Option<u32>,
}
