//! The pipe records, member order and
//! defaults exactly as the 1.0.7 positional records declare them.
//!
//! Records derive serde with their 1.0.7 property names (PascalCase) and are written through
//! [`apfs_model::naming::CamelCase`] by the codec, which gives System.Text.Json's camel-cased
//! names for these records and every Core record nested in them. Reading goes through
//! [`crate::de`] (case-insensitive names, STJ number rules). A missing member takes the 1.0.7
//! constructor default; a 1.0.7 non-nullable reference member that is JSON `null` reads as the
//! empty value (1.0.7 keeps null; every consumer treats both alike).
//!
//! Fusion is cut from this build: `ApfsControlTarget.RegisteredFusion` is never written; a
//! received `registeredFusion` member is tolerated only to be refused by
//! [`crate::selected_target::is_well_formed`] when it is not null.

use crate::de::null_as_default;
use crate::net_enum::NetEnum;
use apfs_json::NetDateTime as DateTime;
use apfs_model::capabilities::ApfsCapabilityDecision;
use apfs_model::encrypted::{EncryptedImageProfile, EncryptedVolumeState};
use apfs_model::models::{
    ApfsVolumeSpaceObservation, DeviceInventory, DriveLetterPreference, MountAccessMode, NativeWriteCommitModel,
    NativeWriteDiagnostic, NativeWriteEngineState, NativeWriteReadiness, NativeWriteSafetyState,
    NativeWriteValidationEvidence, NativeWriteValidationState, RuntimeState,
};
use serde::{Deserialize, Deserializer, Serialize};

fn disabled() -> String {
    "Disabled".to_string()
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct StatusChangedPayload {
    pub state: NetEnum<RuntimeState>,
    #[serde(deserialize_with = "null_as_default")]
    pub mount_points: Vec<String>,
    pub last_error: Option<String>,
    pub timestamp_utc: DateTime,
    #[serde(deserialize_with = "null_as_default")]
    pub warnings: Vec<String>,
    pub write_enabled: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub compatibility_warnings: Vec<String>,
    pub mounted_volumes: Option<Vec<MountedVolumeDisplay>>,
    #[serde(deserialize_with = "null_as_default")]
    pub write_backend: String,
    pub commit_model: NetEnum<NativeWriteCommitModel>,
    pub native_write_readiness: NetEnum<NativeWriteReadiness>,
    pub native_write_engine_state: NetEnum<NativeWriteEngineState>,
    pub native_write_validation_state: NetEnum<NativeWriteValidationState>,
    pub recovery_active: bool,
    pub recovery_reason: Option<String>,
    pub last_commit_xid: Option<u64>,
    pub native_write_safety_state: NetEnum<NativeWriteSafetyState>,
    pub write_incompatibilities: Option<Vec<String>>,
    pub write_unsupported_features: Option<Vec<String>>,
    pub last_recovery_action: Option<String>,
    pub dirty_transaction_count: i32,
    pub shutdown_drain_active: bool,
    pub in_flight_mutation_callbacks: i32,
    pub native_write_validation_evidence: Option<NativeWriteValidationEvidence>,
    pub native_write_diagnostics: Option<Vec<NativeWriteDiagnostic>>,
    pub connected_inventory: Option<Vec<DeviceInventory>>,
    pub inventory_generation: Option<i64>,
    pub volume_management_ready_images: Option<Vec<String>>,
    pub management_journal_root_inspected: bool,
    pub image_resize_format_enabled: bool,
    pub image_management_mutations_enabled: bool,
}

impl Default for StatusChangedPayload {
    fn default() -> Self {
        StatusChangedPayload {
            state: NetEnum::default(),
            mount_points: Vec::new(),
            last_error: None,
            timestamp_utc: DateTime::default(),
            warnings: Vec::new(),
            write_enabled: false,
            compatibility_warnings: Vec::new(),
            mounted_volumes: None,
            write_backend: disabled(),
            commit_model: NativeWriteCommitModel::ScaffoldCheckpoint.into(),
            native_write_readiness: NativeWriteReadiness::Unavailable.into(),
            native_write_engine_state: NativeWriteEngineState::Scaffold.into(),
            native_write_validation_state: NativeWriteValidationState::Scaffold.into(),
            recovery_active: false,
            recovery_reason: None,
            last_commit_xid: None,
            native_write_safety_state: NativeWriteSafetyState::ReadOnlyFallback.into(),
            write_incompatibilities: None,
            write_unsupported_features: None,
            last_recovery_action: None,
            dirty_transaction_count: 0,
            shutdown_drain_active: false,
            in_flight_mutation_callbacks: 0,
            native_write_validation_evidence: None,
            native_write_diagnostics: None,
            connected_inventory: None,
            inventory_generation: None,
            volume_management_ready_images: None,
            management_journal_root_inspected: false,
            image_resize_format_enabled: false,
            image_management_mutations_enabled: false,
        }
    }
}

impl StatusChangedPayload {
    /// The positional constructor with every optional parameter at its default.
    pub fn new(
        state: RuntimeState,
        mount_points: Vec<String>,
        last_error: Option<String>,
        timestamp_utc: DateTime,
        warnings: Vec<String>,
        write_enabled: bool,
        compatibility_warnings: Vec<String>,
    ) -> Self {
        StatusChangedPayload {
            state: state.into(),
            mount_points,
            last_error,
            timestamp_utc,
            warnings,
            write_enabled,
            compatibility_warnings,
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ServiceStoppingPayload {
    pub timestamp_utc: DateTime,
    pub cleanup_completed: bool,
    pub remaining_mount_points: Option<Vec<String>>,
    pub host_ownership_released: bool,
    pub pending_durability_cleared: bool,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct InventoryPayload {
    #[serde(deserialize_with = "null_as_default")]
    pub devices: Vec<DeviceInventory>,
    pub timestamp_utc: DateTime,
}

/// Reads the cut `registeredFusion` member: false for `null`, true for an object (a Fusion
/// profile this build refuses), and a read error for any other JSON value, as 1.0.7 fails to
/// bind a non-object to its `FusionImageProfile` record ("Malformed selected identity.").
/// Member types inside a sent object are not checked (the Fusion record is not ported).
fn fusion_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    struct FusionVisitor;

    impl<'de> serde::de::Visitor<'de> for FusionVisitor {
        type Value = bool;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("null or a Fusion profile object")
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_some<D2: Deserializer<'de>>(self, deserializer: D2) -> Result<bool, D2::Error> {
            deserializer.deserialize_any(FusionVisitor)
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
            while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
            Ok(true)
        }
    }

    deserializer.deserialize_option(FusionVisitor)
}

/// `ApfsControlTarget` (`[JsonUnmappedMemberHandling(Disallow)]`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default, deny_unknown_fields)]
pub struct ApfsControlTarget {
    #[serde(deserialize_with = "null_as_default")]
    pub device_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub volume_id: String,
    pub recovery_identity: Option<String>,
    pub volume_uuid: Option<String>,
    pub container_uuid: Option<String>,
    pub volume_object_id: Option<u64>,
    pub observation_contract: Option<String>,
    pub registered_image: Option<EncryptedImageProfile>,
    /// Fusion cut: true only when a sender supplied a non-null `registeredFusion`.
    #[serde(rename = "RegisteredFusion", skip_serializing, deserialize_with = "fusion_present")]
    pub registered_fusion_present: bool,
}

impl ApfsControlTarget {
    /// `new ApfsControlTarget(deviceId, volumeId)`.
    pub fn new(device_id: impl Into<String>, volume_id: impl Into<String>) -> Self {
        ApfsControlTarget { device_id: device_id.into(), volume_id: volume_id.into(), ..Default::default() }
    }

    pub fn with_recovery(mut self, recovery_identity: Option<String>) -> Self {
        self.recovery_identity = recovery_identity;
        self
    }
}

/// `ControlOperationRequestPayload` (`[JsonUnmappedMemberHandling(Disallow)]`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default, deny_unknown_fields)]
pub struct ControlOperationRequestPayload {
    #[serde(deserialize_with = "null_as_default")]
    pub operation_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub command: String,
    pub target: Option<ApfsControlTarget>,
    pub requested_mode: Option<String>,
    pub expires_at_utc: Option<DateTime>,
    /// `[JsonIgnore]`: stamped by the server from the authenticated pipe peer.
    #[serde(skip)]
    pub credential_client_process_id: i32,
    /// `[JsonIgnore]`.
    #[serde(skip)]
    pub credential_client_start_time_utc_ticks: i64,
}

impl ControlOperationRequestPayload {
    /// The positional constructor's first five parameters.
    pub fn new(
        operation_id: impl Into<String>,
        command: impl Into<String>,
        target: Option<ApfsControlTarget>,
        requested_mode: Option<String>,
        expires_at_utc: Option<DateTime>,
    ) -> Self {
        ControlOperationRequestPayload {
            operation_id: operation_id.into(),
            command: command.into(),
            target,
            requested_mode,
            expires_at_utc,
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct OperationResultQueryPayload {
    #[serde(deserialize_with = "null_as_default")]
    pub operation_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct OperationCancellationRequestPayload {
    #[serde(deserialize_with = "null_as_default")]
    pub operation_id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct OperationResultPayload {
    #[serde(deserialize_with = "null_as_default")]
    pub operation_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub command: String,
    pub target: Option<ApfsControlTarget>,
    pub fingerprint: Option<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub state: String,
    #[serde(deserialize_with = "null_as_default")]
    pub code: String,
    pub success: bool,
    pub requested_at_utc: DateTime,
    pub started_at_utc: Option<DateTime>,
    pub completed_at_utc: Option<DateTime>,
    pub final_status: Option<String>,
    pub evidence_path: Option<String>,
    pub requested_mode: Option<String>,
    pub effective_mode: Option<String>,
    pub recovery_state: Option<String>,
    pub recovery_active: bool,
    pub dirty_transaction_count: i32,
    pub pending_durability: bool,
    pub mount_proof: Option<String>,
    pub ownership_proof: Option<String>,
    pub durability_proof: Option<String>,
    pub diagnostic: Option<String>,
    pub quit_marker_written: bool,
    pub expires_at_utc: Option<DateTime>,
    pub encryption_state: Option<NetEnum<EncryptedVolumeState>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AckPayload {
    pub success: bool,
    pub message: Option<String>,
    #[serde(deserialize_with = "null_as_default")]
    pub code: String,
    pub status: Option<StatusChangedPayload>,
}

impl Default for AckPayload {
    fn default() -> Self {
        AckPayload { success: false, message: None, code: crate::constants::codes::OPERATION_SUCCEEDED.into(), status: None }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeMessageValidationResult {
    pub is_valid: bool,
    pub code: String,
    pub diagnostic: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct PongPayload {
    pub timestamp_utc: DateTime,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct MountedVolumeDisplay {
    #[serde(deserialize_with = "null_as_default")]
    pub volume_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub mount_point: String,
    #[serde(deserialize_with = "null_as_default")]
    pub volume_name: String,
    #[serde(deserialize_with = "null_as_default")]
    pub device_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub device_display_name: String,
    pub access_mode: NetEnum<MountAccessMode>,
    pub recovery_identity: Option<String>,
    pub state: NetEnum<RuntimeState>,
    pub write_enabled: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub write_backend: String,
    pub commit_model: NetEnum<NativeWriteCommitModel>,
    pub native_write_readiness: NetEnum<NativeWriteReadiness>,
    pub native_write_engine_state: NetEnum<NativeWriteEngineState>,
    pub native_write_validation_state: NetEnum<NativeWriteValidationState>,
    pub native_write_safety_state: NetEnum<NativeWriteSafetyState>,
    pub recovery_active: bool,
    pub recovery_reason: Option<String>,
    pub last_recovery_action: Option<String>,
    pub last_commit_xid: Option<u64>,
    pub write_incompatibilities: Option<Vec<String>>,
    pub write_unsupported_features: Option<Vec<String>>,
    pub dirty_transaction_count: i32,
    pub shutdown_drain_active: bool,
    pub in_flight_mutation_callbacks: i32,
    pub native_write_validation_evidence: Option<NativeWriteValidationEvidence>,
    pub native_write_diagnostics: Option<Vec<NativeWriteDiagnostic>>,
    pub mount_ready: bool,
    pub host_process_id: i32,
    pub wal_accepted_sequence: u64,
    pub wal_apfs_durable_sequence: u64,
    pub wal_cleanup_sequence: u64,
    pub pending_durability: bool,
    #[serde(deserialize_with = "null_as_default")]
    pub host_ownership_state: String,
    pub catalog_volume_id: Option<String>,
    pub catalog_container_uuid: Option<String>,
    pub catalog_volume_object_id: Option<u64>,
    pub catalog_decision: Option<NetEnum<ApfsCapabilityDecision>>,
    pub catalog_reasons: Option<Vec<String>>,
    pub catalog_auto_mount_allowed: Option<bool>,
    pub drive_letter_preference: Option<DriveLetterPreference>,
    pub catalog_space: Option<ApfsVolumeSpaceObservation>,
    pub has_runtime_status: bool,
    pub catalog_volume_uuid: Option<String>,
    /// `[JsonIgnore(Condition = WhenWritingDefault)]`.
    #[serde(skip_serializing_if = "is_zero")]
    pub host_process_creation_time_file_time_utc: i64,
    /// Read-only because the person wanted it so, not because writing was not safe.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub read_only_by_choice: bool,
}

impl Default for MountedVolumeDisplay {
    fn default() -> Self {
        MountedVolumeDisplay {
            volume_id: String::new(),
            mount_point: String::new(),
            volume_name: String::new(),
            device_id: String::new(),
            device_display_name: String::new(),
            access_mode: NetEnum::default(),
            recovery_identity: None,
            state: RuntimeState::MountedRo.into(),
            write_enabled: false,
            write_backend: disabled(),
            commit_model: NativeWriteCommitModel::ScaffoldCheckpoint.into(),
            native_write_readiness: NativeWriteReadiness::Unavailable.into(),
            native_write_engine_state: NativeWriteEngineState::Scaffold.into(),
            native_write_validation_state: NativeWriteValidationState::Scaffold.into(),
            native_write_safety_state: NativeWriteSafetyState::ReadOnlyFallback.into(),
            recovery_active: false,
            recovery_reason: None,
            last_recovery_action: None,
            last_commit_xid: None,
            write_incompatibilities: None,
            write_unsupported_features: None,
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
            pending_durability: false,
            host_ownership_state: "unknown".into(),
            catalog_volume_id: None,
            catalog_container_uuid: None,
            catalog_volume_object_id: None,
            catalog_decision: None,
            catalog_reasons: None,
            catalog_auto_mount_allowed: None,
            drive_letter_preference: None,
            catalog_space: None,
            has_runtime_status: false,
            catalog_volume_uuid: None,
            host_process_creation_time_file_time_utc: 0,
            read_only_by_choice: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct DriveLetterPreferenceRequestPayload {
    #[serde(deserialize_with = "null_as_default")]
    pub device_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub volume_id: String,
    #[serde(deserialize_with = "null_as_default")]
    pub volume_uuid: String,
    #[serde(deserialize_with = "null_as_default")]
    pub letter: String,
    pub target: Option<ApfsControlTarget>,
}
