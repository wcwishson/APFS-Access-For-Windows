//! The records the backend keeps about its hosts, mounts and shared containers.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use apfs_json::NetDateTime;
use apfs_model::models::{
    ApfsDiscoveryTopology, MountAccessMode, MountRequest, RawSnapshotHardwareQualificationScheme, VolumeInfo,
};
use apfs_model::net::Guid;
use apfs_win::guardian::HostProcessGuardian;
use apfs_win::launch::ChildProcess;
use apfs_win::sentinels::{new_guid_n, HostLifetimeSentinel};
use apfs_win::stderr_tail::HostStartupStderr;

use crate::apfs_container_manifest::ContainerManifestVolume;
use crate::native_ordinary_image_ownership::RetainedLaunch;

/// A string key compared with `StringComparer.OrdinalIgnoreCase`.
#[derive(Clone, Debug)]
pub struct IgnoreCaseKey(pub String);

impl PartialEq for IgnoreCaseKey {
    fn eq(&self, other: &Self) -> bool {
        apfs_win::ordinal::equals_ignore_case(&self.0, &other.0)
    }
}

impl Eq for IgnoreCaseKey {}

impl Hash for IgnoreCaseKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for c in self.0.chars() {
            apfs_win::ordinal::fold(c).hash(state);
        }
    }
}

impl From<&str> for IgnoreCaseKey {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApfsContainerHeader {
    pub block_size: u32,
    pub total_blocks: u64,
    pub checkpoint_xid: u64,
    pub volume_root_block: u64,
    pub container_uuid: Option<String>,
    pub first_volume_object_id: Option<u64>,
    pub identity_metadata_trusted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPartitionInfo {
    pub partition_number: i32,
    pub partition_type_guid: Guid,
    pub partition_unique_guid: Guid,
    pub identity_metadata_trusted: bool,
    pub start_offset_bytes: u64,
    pub partition_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeMountTarget {
    pub device_path: String,
    pub device_offset_bytes: u64,
    pub recovery_identity: Option<String>,
    pub volume_object_id: Option<u64>,
    pub container_uuid_hex: Option<String>,
    pub store_id: Option<String>,
    pub partition_id: Option<String>,
}

impl VolumeMountTarget {
    /// The legacy 3-argument constructor.
    pub fn legacy(device_path: impl Into<String>, device_offset_bytes: u64, recovery_identity: Option<String>) -> Self {
        Self {
            device_path: device_path.into(),
            device_offset_bytes,
            recovery_identity,
            volume_object_id: None,
            container_uuid_hex: None,
            store_id: None,
            partition_id: None,
        }
    }
}

/// `CatalogAttachment`: one definition, owned by the observer port.
pub use crate::native_apfs_observer::CatalogAttachment;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredVolume {
    pub volume_name: String,
    pub is_encrypted: bool,
    pub write_incompatibilities: Vec<String>,
    pub write_unsupported_features: Vec<String>,
    pub native_volume_path: String,
    pub mount_target: VolumeMountTarget,
    pub catalog: Option<CatalogAttachment>,
    pub catalog_volume_uuid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyDiscoveredVolume {
    pub volume_name: String,
    pub device_offset_bytes: u64,
    pub partition_unique_guid: Option<Guid>,
    pub container_header: ApfsContainerHeader,
    pub allow_partitionless_identity: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub device_id: String,
    pub display_name: String,
    pub volumes: Vec<DiscoveredVolume>,
    pub topology: Option<ApfsDiscoveryTopology>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryFingerprint {
    pub kind: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryCacheEntry {
    pub fingerprint: DiscoveryFingerprint,
    pub device: DiscoveredDevice,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareQualification {
    pub scheme: RawSnapshotHardwareQualificationScheme,
    pub bus_type: u32,
    pub vendor: String,
    pub product: String,
    pub qualified_serial: Option<String>,
    pub qualified_vpd_type: Option<u32>,
}

/// `HostStopResult(ProcessExited, ForcedKill, ExitCode)` plus its init-only members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostStopResult {
    pub process_exited: bool,
    pub forced_kill: bool,
    pub exit_code: Option<i32>,
    pub guardian_settled: bool,
    pub mount_absent: bool,
    pub ownership_released: bool,
    pub pending_durability_cleared: bool,
}

impl HostStopResult {
    pub fn new(process_exited: bool, forced_kill: bool, exit_code: Option<i32>) -> Self {
        Self { process_exited, forced_kill, exit_code, ..Self::default() }
    }

    /// Nothing can write to the drive any more: the exact process and its job are gone, and so is the drive letter.
    /// Whether everything had been saved is a separate question; the journal answers it at the next mount.
    pub fn cleanup_proven(&self) -> bool {
        self.process_exited && self.guardian_settled && self.mount_absent
    }
}

/// The init-only members of `HostProcessState` (1.0.7 `with`/object-initializer surface).
#[derive(Clone, Default)]
pub struct HostProcessInit {
    pub tracked_mount_point: Option<String>,
    pub container_control_file_path: Option<String>,
    pub container_control_token: Option<String>,
    pub container_uuid: Option<String>,
    pub container_manifest_path: Option<String>,
    pub original_mount_points: Vec<String>,
    pub raw_snapshots_enabled: bool,
    pub raw_snapshot_qualification: Option<HardwareQualification>,
    pub startup_stderr: Option<Arc<HostStartupStderr>>,
    /// 1.0.7 default `true`; [`HostProcessInit::default`] keeps that default.
    pub allow_startup_stderr_detail: Option<bool>,
    pub ordinary_image_launch: Option<Arc<RetainedLaunch>>,
    pub ordinary_image_discovery: Option<DiscoveredDevice>,
}

/// `HostProcessState`: one launched FsHost and everything tied to that exact process handle.
pub struct HostProcessState {
    pub process: Arc<ChildProcess>,
    pub guardian: Option<Arc<HostProcessGuardian>>,
    pub lifetime_sentinel: Option<Arc<HostLifetimeSentinel>>,
    pub lifetime_file_path: String,
    pub startup_gate_file_path: String,
    pub status_file_path: String,
    pub requested_access_mode: MountAccessMode,
    pub configured_write_backend: Option<String>,
    /// `Guid.NewGuid().ToString("N")`, fixed at construction.
    pub tracking_key: String,
    pub tracked_mount_point: Option<String>,
    pub container_control_file_path: Option<String>,
    pub container_control_token: Option<String>,
    pub container_uuid: Option<String>,
    pub container_manifest_path: Option<String>,
    pub original_mount_points: Vec<String>,
    pub forced_termination_requested: AtomicBool,
    /// `public int GracefulStopRequested` (Interlocked field).
    pub graceful_stop_requested: AtomicI32,
    /// `public long StopRequestedTimestamp`.
    pub stop_requested_timestamp: AtomicI64,
    pub completed_stop_result: Mutex<Option<HostStopResult>>,
    pub raw_snapshots_enabled: bool,
    pub raw_snapshot_qualification: Option<HardwareQualification>,
    pub startup_stderr: Option<Arc<HostStartupStderr>>,
    pub allow_startup_stderr_detail: bool,
    pub ordinary_image_launch: Option<Arc<RetainedLaunch>>,
    pub ordinary_image_discovery: Option<DiscoveredDevice>,
    /// Captured from the exact launch handle, never refreshed from a PID lookup.
    pub process_id: i32,
    pub process_creation_time_file_time_utc: Option<i64>,
    resource_cleanup_claimed: AtomicBool,
}

impl HostProcessState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        process: Arc<ChildProcess>,
        guardian: Option<Arc<HostProcessGuardian>>,
        lifetime_sentinel: Option<Arc<HostLifetimeSentinel>>,
        lifetime_file_path: String,
        startup_gate_file_path: String,
        status_file_path: String,
        requested_access_mode: MountAccessMode,
        configured_write_backend: Option<String>,
        init: HostProcessInit,
    ) -> Self {
        // `Guardian is { } g ? checked((int)g.ProcessId) : TryGetProcessId(Process) ?? 0`.
        let process_id = match &guardian {
            Some(g) => i32::try_from(g.process_id()).expect("checked((int)guardian.ProcessId)"),
            None => i32::try_from(process.id()).unwrap_or(0),
        };
        // `Guardian?.CreationTimeFileTimeUtc ?? CaptureProcessCreationTime(Process)`.
        let process_creation_time_file_time_utc = match &guardian {
            Some(g) => Some(g.creation_time_file_time_utc()),
            None => process.start_time_file_time_utc(),
        };
        Self {
            process,
            guardian,
            lifetime_sentinel,
            lifetime_file_path,
            startup_gate_file_path,
            status_file_path,
            requested_access_mode,
            configured_write_backend,
            tracking_key: new_guid_n(),
            tracked_mount_point: init.tracked_mount_point,
            container_control_file_path: init.container_control_file_path,
            container_control_token: init.container_control_token,
            container_uuid: init.container_uuid,
            container_manifest_path: init.container_manifest_path,
            original_mount_points: init.original_mount_points,
            forced_termination_requested: AtomicBool::new(false),
            graceful_stop_requested: AtomicI32::new(0),
            stop_requested_timestamp: AtomicI64::new(0),
            completed_stop_result: Mutex::new(None),
            raw_snapshots_enabled: init.raw_snapshots_enabled,
            raw_snapshot_qualification: init.raw_snapshot_qualification,
            startup_stderr: init.startup_stderr,
            allow_startup_stderr_detail: init.allow_startup_stderr_detail.unwrap_or(true),
            ordinary_image_launch: init.ordinary_image_launch,
            ordinary_image_discovery: init.ordinary_image_discovery,
            process_id,
            process_creation_time_file_time_utc,
            resource_cleanup_claimed: AtomicBool::new(false),
        }
    }

    /// `host with { TrackedMountPoint = mountPoint }`: a record copy. Every member, including
    /// the tracking key and the current values of the interlocked fields, is copied; the
    /// copy then evolves independently, as the 1.0.7 record copy does.
    pub fn with_tracked_mount_point(&self, mount_point: &str) -> Self {
        Self {
            process: Arc::clone(&self.process),
            guardian: self.guardian.clone(),
            lifetime_sentinel: self.lifetime_sentinel.clone(),
            lifetime_file_path: self.lifetime_file_path.clone(),
            startup_gate_file_path: self.startup_gate_file_path.clone(),
            status_file_path: self.status_file_path.clone(),
            requested_access_mode: self.requested_access_mode,
            configured_write_backend: self.configured_write_backend.clone(),
            tracking_key: self.tracking_key.clone(),
            tracked_mount_point: Some(mount_point.to_string()),
            container_control_file_path: self.container_control_file_path.clone(),
            container_control_token: self.container_control_token.clone(),
            container_uuid: self.container_uuid.clone(),
            container_manifest_path: self.container_manifest_path.clone(),
            original_mount_points: self.original_mount_points.clone(),
            forced_termination_requested: AtomicBool::new(self.forced_termination_requested.load(Ordering::SeqCst)),
            graceful_stop_requested: AtomicI32::new(self.graceful_stop_requested.load(Ordering::SeqCst)),
            stop_requested_timestamp: AtomicI64::new(self.stop_requested_timestamp.load(Ordering::SeqCst)),
            completed_stop_result: Mutex::new(self.completed_stop_result()),
            raw_snapshots_enabled: self.raw_snapshots_enabled,
            raw_snapshot_qualification: self.raw_snapshot_qualification.clone(),
            startup_stderr: self.startup_stderr.clone(),
            allow_startup_stderr_detail: self.allow_startup_stderr_detail,
            ordinary_image_launch: self.ordinary_image_launch.clone(),
            ordinary_image_discovery: self.ordinary_image_discovery.clone(),
            process_id: self.process_id,
            process_creation_time_file_time_utc: self.process_creation_time_file_time_utc,
            resource_cleanup_claimed: AtomicBool::new(self.resource_cleanup_claimed.load(Ordering::SeqCst)),
        }
    }

    /// `TryClaimResourceCleanup()`: true for the first caller only.
    pub fn try_claim_resource_cleanup(&self) -> bool {
        !self.resource_cleanup_claimed.swap(true, Ordering::SeqCst)
    }

    pub fn reset_resource_cleanup_claim(&self) {
        self.resource_cleanup_claimed.store(false, Ordering::SeqCst);
    }

    pub fn completed_stop_result(&self) -> Option<HostStopResult> {
        *self.completed_stop_result.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_completed_stop_result(&self, result: Option<HostStopResult>) {
        *self.completed_stop_result.lock().unwrap_or_else(|p| p.into_inner()) = result;
    }
}

impl std::fmt::Debug for HostProcessState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostProcessState")
            .field("tracking_key", &self.tracking_key)
            .field("process_id", &self.process_id)
            .field("status_file_path", &self.status_file_path)
            .field("requested_access_mode", &self.requested_access_mode)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlannedVolume {
    pub request: MountRequest,
    pub volume: VolumeInfo,
    pub device_path: String,
    pub device_offset_bytes: u64,
    pub volume_object_id: Option<u64>,
    pub recovery_identity: Option<String>,
    pub mount_point: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainerGroupMember {
    pub volume_id: String,
    pub mount_point: String,
    pub object_id: u64,
    pub requested_write: bool,
    pub recovery_identity: String,
    pub launched_with_owner: bool,
    pub attached: bool,
    /// `DateTime JoinedAtUtc`.
    pub joined_at_utc: NetDateTime,
}

/// `ContainerGroupState`: one FsHost owner per container UUID.
pub struct ContainerGroupState {
    pub container_uuid: String,
    pub device_path: String,
    pub device_offset_bytes: u64,
    pub manifest_path: String,
    pub owner: Arc<HostProcessState>,
    pub write_capable: bool,
    poisoned: AtomicBool,
    poison_reason: OnceLock<String>,
    /// `ConcurrentDictionary<string, ContainerGroupMember>(StringComparer.OrdinalIgnoreCase)`.
    pub members: Mutex<HashMap<IgnoreCaseKey, ContainerGroupMember>>,
    pub dormant_members: Mutex<HashMap<u64, ContainerManifestVolume>>,
}

impl ContainerGroupState {
    pub fn new(
        container_uuid: String,
        device_path: String,
        device_offset_bytes: u64,
        manifest_path: String,
        owner: Arc<HostProcessState>,
        write_capable: bool,
    ) -> Self {
        Self {
            container_uuid,
            device_path,
            device_offset_bytes,
            manifest_path,
            owner,
            write_capable,
            poisoned: AtomicBool::new(false),
            poison_reason: OnceLock::new(),
            members: Mutex::new(HashMap::new()),
            dormant_members: Mutex::new(HashMap::new()),
        }
    }

    /// `StatusFilePath => Owner.StatusFilePath`.
    pub fn status_file_path(&self) -> &str {
        &self.owner.status_file_path
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    pub fn poison_reason(&self) -> Option<&str> {
        self.poison_reason.get().map(String::as_str)
    }

    /// `Poison(reason)`: the first reason wins (`CompareExchange(ref _poisonReason, reason, null)`).
    pub fn poison(&self, reason: &str) {
        let _ = self.poison_reason.set(reason.to_string());
        self.poisoned.store(true, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for ContainerGroupState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContainerGroupState")
            .field("container_uuid", &self.container_uuid)
            .field("manifest_path", &self.manifest_path)
            .field("poisoned", &self.is_poisoned())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct ContainerGroupHit {
    pub group: Arc<ContainerGroupState>,
    pub mount_point: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_case_keys_match_ordinal_ignore_case() {
        let mut map = HashMap::new();
        map.insert(IgnoreCaseKey::from(r"r:\"), 1);
        assert_eq!(map.get(&IgnoreCaseKey::from(r"R:\")), Some(&1));
        map.insert(IgnoreCaseKey::from("Straße"), 2);
        assert_eq!(map.get(&IgnoreCaseKey::from("STRAßE")), Some(&2));
        assert_eq!(map.get(&IgnoreCaseKey::from("STRASSE")), None);
    }

    #[test]
    fn stop_result_cleanup_requires_every_proof() {
        let mut result = HostStopResult::new(true, false, Some(0));
        assert!(!result.cleanup_proven());
        result.guardian_settled = true;
        assert!(!result.cleanup_proven());
        result.mount_absent = true;
        assert!(result.cleanup_proven());
    }
}
