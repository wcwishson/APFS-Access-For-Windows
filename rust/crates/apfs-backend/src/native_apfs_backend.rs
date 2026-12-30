//! The part of the app that starts, watches and stops the mount programs.
//!
//! Product cuts that never come back here: legacy text parsing (`ParsedVolumeRow`,
//! `CommandResult`), every Fusion route, and System+Data group browse. Where kept code branches on
//! them, the port keeps the non-Fusion behaviour and refuses the cut route with
//! [`fusion_not_supported`].

use apfs_model::models::UnmountResult;
use apfs_model::net::Guid;

use crate::error::Error;
use crate::native_recovery_storage;
use crate::state::HostStopResult;

/// `BuildRecoveryIdentityFromComponents(partitionUniqueGuid, containerUuid, firstVolumeObjectId,
/// allowPartitionlessIdentity)`: the namespace material's `apfs-recovery-v1-` identity, or `None`
/// when the components do not form valid material.
pub fn build_recovery_identity_from_components(
    partition_unique_guid: Option<Guid>,
    container_uuid: Option<&str>,
    first_volume_object_id: Option<u64>,
    allow_partitionless_identity: bool,
) -> Option<String> {
    let material = native_recovery_storage::build_namespace_material(
        partition_unique_guid,
        container_uuid,
        first_volume_object_id,
        allow_partitionless_identity,
    )?;
    native_recovery_storage::namespace_recovery_identity(&material).ok()
}

pub const FORCE_STOPPED: &str = "FsHost was force-stopped before pending writes could be finalized.";
pub const FINAL_STATUS_UNAVAILABLE: &str = "FsHost stopped, but its final write status was unavailable.";

/// `IsCleanHostStop(processExited, forcedKill, exitCode)`: a natural zero exit.
pub fn is_clean_host_stop(process_exited: bool, forced_kill: bool, exit_code: Option<i32>) -> bool {
    process_exited && !forced_kill && exit_code == Some(0)
}

pub fn build_completed_unmount_result(mount_point: &str, stop_result: &HostStopResult) -> UnmountResult {
    if stop_result.cleanup_proven()
        && stop_result.ownership_released
        && stop_result.pending_durability_cleared
        && is_clean_host_stop(stop_result.process_exited, stop_result.forced_kill, stop_result.exit_code)
    {
        let mut result = UnmountResult::new(true, mount_point, None);
        result.mount_removed = true;
        result.host_ownership_released = true;
        result.pending_durability_cleared = true;
        return result;
    }
    let error = if stop_result.forced_kill {
        FORCE_STOPPED.to_string()
    } else if let Some(code) = stop_result.exit_code {
        format!("FsHost stopped with exit code {code}; pending writes were not finalized safely.")
    } else {
        FINAL_STATUS_UNAVAILABLE.to_string()
    };
    let mut result = UnmountResult::new(false, mount_point, Some(error));
    result.mount_removed = stop_result.mount_absent;
    result.host_ownership_released = stop_result.ownership_released;
    result
}

// ---------------------------------------------------------------------------------------------
// The backend object. Each group of its methods is an `impl NativeApfsBackend` block in its own
// module:
// - core (this module): state, construction, probe entry points, lifecycle leases, dispose;
// - `native_apfs_backend_mount`: MountCoreAsync, UnmountAsync, GetMountStateAsync and the
//   mounted runtime-status refresh;
// - `native_apfs_backend_host`: single-volume FsHost lifecycle, exit proofs, exit observers,
//   start/stop/readiness;
// - `native_apfs_backend_discovery`: volume resolution, device discovery, observer topology,
//   display names, legacy GPT/NXSB fallback;
// - `native_apfs_backend_container`: container groups.
// ---------------------------------------------------------------------------------------------

use std::sync::atomic::{AtomicI64, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use apfs_model::models::{
    DeviceInfo, DeviceInventory, MountedVolumeState, OrdinaryManagementImageRegistration,
    VolumeInfo,
};
use apfs_model::options::ServiceHostOptions;
use apfs_model::physical_permissions::PhysicalWritePermissions;

use crate::cancel::CancelToken;
use crate::error::Result;
use crate::platform::Platform;
use apfs_win::tool_location::{resolve_tool, OBSERVER_EXE_NAME};
use crate::native_apfs_backend_host::HostLifecycleHooks;
use crate::state::{ContainerGroupState, DiscoveredDevice, DiscoveryCacheEntry, HostProcessState, VolumeMountTarget};
use crate::sync::{Completion, ConcurrentMap, Gate, ReentrantGuard, ReentrantLock};

pub const MAX_HOST_EXIT_OBSERVER_PROOF_ATTEMPTS: i32 = 8;
pub const HOST_EXIT_OBSERVER_INITIAL_RETRY_DELAY: Duration = Duration::from_millis(50);
pub const HOST_EXIT_OBSERVER_WAIT_SLICE: Duration = Duration::from_millis(500);

/// `Func<IReadOnlyList<string>>` physical drive enumerator seam.
pub type DriveEnumerator = Arc<dyn Fn() -> Vec<String> + Send + Sync>;
/// `HostProcessLifecycleTestHooks.OnLifecycleDiagnostic`.
pub type LifecycleDiagnosticHook = Arc<dyn Fn(&str) + Send + Sync>;

/// The optional seams of the internal 1.0.7 constructor
/// `NativeApfsBackend(options, lifecycleTestHooks, observerRunner, observerPathOverride,
/// physicalWritePermissions, physicalDriveEnumerator)`. `StartProcess`/`CreateGuardian` hooks and
/// `IObserverRunner` are the [`Platform`] launcher and tool runner.
#[derive(Clone, Default)]
pub struct BackendSeams {
    pub platform: Option<Platform>,
    pub observer_path_override: Option<String>,
    pub physical_write_permissions: Option<PhysicalWritePermissions>,
    pub physical_drive_enumerator: Option<DriveEnumerator>,
    pub on_lifecycle_diagnostic: Option<LifecycleDiagnosticHook>,
    /// Overrides `Path.Combine(Path.GetTempPath(), "ApfsAccess", "write-diagnostics")`.
    pub write_diagnostics_root: Option<String>,
    /// `HostProcessLifecycleTestHooks` (host-lifecycle members).
    pub lifecycle_hooks: Option<HostLifecycleHooks>,
}

/// One `_hostExitObservers` entry: the background thread that keeps proving a host's exit.
#[derive(Debug, Default)]
pub struct HostExitObserver {
    /// The observed host's `TrackingKey`.
    pub tracking_key: String,
    /// Completed when the observer thread finishes (the 1.0.7 observer `Task`).
    pub finished: Completion,
}

/// `NativeApfsBackend`: the production backend. Shared as `Arc<NativeApfsBackend>`; background
/// observers hold their own `Arc`.
pub struct NativeApfsBackend {
    pub(crate) options: ServiceHostOptions,
    pub(crate) ordinary_image_registrations: Vec<OrdinaryManagementImageRegistration>,
    pub(crate) native_fs_host_path: Option<String>,
    /// `_nativeObserverPath` (`Lazy<string?>`).
    native_observer_path: OnceLock<Option<String>>,
    observer_path_override: Option<String>,
    pub(crate) platform: Platform,
    pub(crate) physical_drive_enumerator: Option<DriveEnumerator>,
    pub(crate) device_candidates: Vec<String>,
    /// `_gate` (mount lifecycle lock; taken after `_discoveryGate` when both are held).
    pub(crate) gate: Gate,
    pub(crate) discovery_gate: Gate,
    pub(crate) mounts: ConcurrentMap<MountedVolumeState>,
    pub(crate) hosts: ConcurrentMap<Arc<HostProcessState>>,
    pub(crate) retained_startup_hosts: ConcurrentMap<Arc<HostProcessState>>,
    /// One FsHost owner per container UUID (lowercase hex32).
    pub(crate) container_groups: ConcurrentMap<Arc<ContainerGroupState>>,
    pub(crate) completed_host_stops: ConcurrentMap<HostStopResult>,
    pub(crate) volume_cache: ConcurrentMap<VolumeInfo>,
    pub(crate) device_discovery_cache: ConcurrentMap<DiscoveryCacheEntry>,
    /// What each drive held when it was last read. Used while one of its volumes is mounted.
    pub(crate) known_inventory: ConcurrentMap<DiscoveredDevice>,
    /// Drives another program is changing right now.
    pub(crate) reserved: ConcurrentMap<()>,
    /// Volumes that were just renamed here. The mount program may still report an older name.
    pub(crate) new_names: ConcurrentMap<(String, std::time::Instant)>,
    pub(crate) mount_targets_by_volume_id: ConcurrentMap<VolumeMountTarget>,
    /// Container hex32 lower -> device id; verified by re-probe on every use.
    pub(crate) container_device_index: ConcurrentMap<String>,
    /// Fail-closed observer diagnostics by device id.
    pub(crate) discovery_diagnostics: ConcurrentMap<String>,
    pub(crate) device_display_name_by_id: ConcurrentMap<String>,
    /// `_runtimeStatusCache` + `_runtimeStatusReads` + `_runtimeStatusReadOperationCount`.
    pub(crate) host_exit_observers: ConcurrentMap<Arc<HostExitObserver>>,
    /// `_disposeFinalizationSync` (re-entrant, like the 1.0.7 monitor).
    finalization_sync: ReentrantLock,
    pub(crate) write_diagnostics_root: String,
    pub(crate) on_lifecycle_diagnostic: Option<LifecycleDiagnosticHook>,
    pub(crate) physical_write_permissions: Option<PhysicalWritePermissions>,
    /// `_lifecycleTestHooks` (host-lifecycle members; empty in production).
    pub(crate) lifecycle_hooks: HostLifecycleHooks,
    pub(crate) device_discovery_scan_count: AtomicI64,
    pub(crate) topology_discovery_generation: AtomicI64,
    pub(crate) mount_state_version: AtomicI64,
    /// How often a mounted volume got a new name.
    pub renamings: AtomicU64,
}

impl std::fmt::Debug for NativeApfsBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeApfsBackend")
            .field("native_fs_host_path", &self.native_fs_host_path)
            .field("device_candidates", &self.device_candidates)
            .finish_non_exhaustive()
    }
}

impl NativeApfsBackend {
    /// `NativeApfsBackend(options, PhysicalWritePermissions permissions)`.
    pub fn with_permissions(options: ServiceHostOptions, permissions: PhysicalWritePermissions) -> Result<Arc<Self>> {
        Self::with_seams(options, BackendSeams { physical_write_permissions: Some(permissions), ..BackendSeams::default() })
    }

    /// The internal constructor with every seam.
    pub fn with_seams(options: ServiceHostOptions, seams: BackendSeams) -> Result<Arc<Self>> {
        let platform = seams.platform.unwrap_or_else(Platform::system);
        let write_diagnostics_root = seams.write_diagnostics_root.unwrap_or_else(|| {
            let temp = std::env::temp_dir().to_string_lossy().into_owned();
            apfs_win::dotnet::combine_all(&[&temp, "ApfsAccess", "write-diagnostics"])
        });
        let native_fs_host_path = resolve_tool(options.native_fs_host_path.as_deref(), "ApfsAccess.FsHost.exe", None);
        let device_candidates = build_device_candidates(&options, seams.physical_drive_enumerator.as_ref());
        let backend = Self {
            ordinary_image_registrations: options.ordinary_management_images.clone(),
            native_fs_host_path,
            native_observer_path: OnceLock::new(),
            observer_path_override: seams.observer_path_override,
            platform,
            physical_drive_enumerator: seams.physical_drive_enumerator,
            device_candidates,
            gate: Gate::new(),
            discovery_gate: Gate::new(),
            mounts: ConcurrentMap::new(),
            hosts: ConcurrentMap::new(),
            retained_startup_hosts: ConcurrentMap::new(),
            container_groups: ConcurrentMap::new(),
            completed_host_stops: ConcurrentMap::new(),
            volume_cache: ConcurrentMap::new(),
            device_discovery_cache: ConcurrentMap::new(),
            known_inventory: ConcurrentMap::new(),
            reserved: ConcurrentMap::new(),
            new_names: ConcurrentMap::new(),
            mount_targets_by_volume_id: ConcurrentMap::new(),
            container_device_index: ConcurrentMap::new(),
            discovery_diagnostics: ConcurrentMap::new(),
            device_display_name_by_id: ConcurrentMap::new(),
            host_exit_observers: ConcurrentMap::new(),
            finalization_sync: ReentrantLock::new(),
            write_diagnostics_root,
            on_lifecycle_diagnostic: seams.on_lifecycle_diagnostic,
            physical_write_permissions: seams.physical_write_permissions,
            lifecycle_hooks: seams.lifecycle_hooks.unwrap_or_default(),
            device_discovery_scan_count: AtomicI64::new(0),
            topology_discovery_generation: AtomicI64::new(0),
            mount_state_version: AtomicI64::new(0),
            renamings: AtomicU64::new(0),
            options,
        };
        // `Directory.CreateDirectory(_writeDiagnosticsRoot)` throws from the 1.0.7 constructor.
        std::fs::create_dir_all(&backend.write_diagnostics_root).map_err(Error::from)?;
        Ok(Arc::new(backend))
    }

    /// The program that reads drives.
    pub(crate) fn native_observer_path(&self) -> Option<&str> {
        self.native_observer_path
            .get_or_init(|| {
                self.observer_path_override.clone().or_else(|| {
                    resolve_tool(self.options.native_observer_path.as_deref(), OBSERVER_EXE_NAME, None)
                })
            })
            .as_deref()
    }

    /// One complete observation; only one runs at a time.
    pub(crate) fn probe<T>(&self, cancel: &CancelToken, probe: impl FnOnce(&CancelToken) -> Result<T>) -> Result<T> {
        cancel.check()?;
        let _discovery = self.discovery_gate.acquire(cancel)?;
        probe(cancel)
    }

    /// `ProbeInventoryAsync(authoritative, token)`. Registered encrypted images are appended by
    /// [`Self::registered_encrypted_inventory`]; registered Fusion pairs are a product cut.
    pub fn probe_inventory(&self, authoritative: bool, cancel: &CancelToken) -> Result<Vec<DeviceInventory>> {
        self.probe(cancel, |probe_token| {
            let mut inventory = Vec::new();
            self.ensure_ordinary_image_registrations(probe_token)?;
            for candidate in self.get_effective_device_candidates() {
                probe_token.check()?;
                match self.observe(&candidate, authoritative, probe_token)? {
                    Some(device) => inventory.push(device),
                    None => {
                        self.device_discovery_cache.remove(&candidate);
                        self.device_display_name_by_id.remove(&candidate);
                    }
                }
            }
            probe_token.check()?;
            Ok(inventory)
        })
    }

    /// One drive or image file, whether it is in the settings or not.
    pub fn probe_device(&self, device_id: &str, cancel: &CancelToken) -> Result<Option<DeviceInventory>> {
        self.probe(cancel, |probe_token| self.observe(device_id, false, probe_token))
    }

    fn observe(&self, device_id: &str, authoritative: bool, cancel: &CancelToken) -> Result<Option<DeviceInventory>> {
        let Some(discovered) = self.discover_device(device_id, authoritative, cancel)? else { return Ok(None) };
        self.device_display_name_by_id.insert(device_id, discovered.display_name.clone());
        let info = |v| self.create_discovered_volume_info(device_id, v, discovered.topology.as_ref());
        let volumes = discovered.volumes.iter().map(info).collect();
        let device = DeviceInfo { device_id: device_id.into(), display_name: discovered.display_name.clone(), is_connected: true };
        Ok(Some(DeviceInventory { device, volumes, topology: discovered.topology.clone() }))
    }

    pub(crate) fn get_effective_device_candidates(&self) -> Vec<String> {
        if self.options.native_auto_discover_physical_drives {
            build_device_candidates(&self.options, self.physical_drive_enumerator.as_ref())
        } else {
            self.device_candidates.clone()
        }
    }

    pub(crate) fn get_lifecycle_shutdown_timeout(&self) -> Duration {
        Duration::from_secs(self.options.native_host_stop_timeout_seconds.clamp(1, 60) as u64)
    }

    /// `lock (_disposeFinalizationSync)`.
    pub(crate) fn finalization_lock(&self) -> ReentrantGuard<'_> {
        self.finalization_sync.enter()
    }

    /// `WriteLifecycleDiagnostic(stage, mountPoint, host, detail)`: best-effort JSON file under
    /// the write-diagnostics root, then the test hook; never fails.
    pub(crate) fn write_lifecycle_diagnostic(
        &self,
        stage: &str,
        mount_point: Option<&str>,
        host: Option<&HostProcessState>,
        detail: Option<&str>,
    ) {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Diagnostic<'a> {
            stage: &'a str,
            process_id: u32,
            mount_point: Option<&'a str>,
            host_process_id: Option<u32>,
            detail: Option<&'a str>,
            timestamp_utc: apfs_json::NetDateTime,
        }
        let date = apfs_json::NetDateTime::from_filetime_utc(self.platform.clock.utc_now_file_time());
        let process_id = std::process::id();
        let path = apfs_win::dotnet::combine(
            &self.write_diagnostics_root,
            &format!("backend-{stage}-{}-{process_id}.json", compact_millis_stamp(date)),
        );
        let body = Diagnostic {
            stage,
            process_id,
            mount_point,
            host_process_id: host.map(|h| h.process.id()),
            detail,
            timestamp_utc: date,
        };
        if let Ok(json) = apfs_json::to_compact(&body) {
            let _ = std::fs::create_dir_all(&self.write_diagnostics_root).and_then(|_| std::fs::write(&path, json));
        }
        if let Some(hook) = &self.on_lifecycle_diagnostic {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(stage)));
        }
    }
}

/// `{DateTime.UtcNow:yyyyMMddHHmmssfff}` for a UTC [`apfs_json::NetDateTime`].
pub fn compact_millis_stamp(date: apfs_json::NetDateTime) -> String {
    // to_stj_string: `yyyy-MM-ddTHH:mm:ss[.fffffff]Z` with trailing fraction zeros trimmed.
    let text = date.to_stj_string();
    let (clock, fraction) = match text.find('.') {
        Some(dot) => (&text[..dot], text[dot + 1..].trim_end_matches('Z')),
        None => (text.trim_end_matches('Z'), ""),
    };
    let mut out: String = clock.chars().filter(char::is_ascii_digit).collect();
    let millis: String = fraction.chars().chain(std::iter::repeat('0')).take(3).collect();
    out.push_str(&millis);
    out
}

pub fn build_device_candidates(options: &ServiceHostOptions, enumerator: Option<&DriveEnumerator>) -> Vec<String> {
    let physical = if options.native_auto_discover_physical_drives {
        match enumerator {
            Some(enumerate) => enumerate(),
            None => apfs_win::drives::enumerate_physical_drives(),
        }
    } else {
        Vec::new()
    };
    apfs_win::drives::merge_and_deduplicate_candidates(
        options.native_device_candidates.iter().map(|c| Some(c.as_str())),
        options.ordinary_management_images.iter().map(|r| Some(r.destination_image.as_str())),
        physical.iter().map(|p| Some(p.as_str())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn proven() -> HostStopResult {
        HostStopResult {
            process_exited: true,
            forced_kill: false,
            exit_code: Some(0),
            guardian_settled: true,
            mount_absent: true,
            ownership_released: true,
            pending_durability_cleared: true,
        }
    }

    #[test]
    fn clean_stop_requires_a_natural_zero_exit() {
        assert!(is_clean_host_stop(true, false, Some(0)));
        assert!(!is_clean_host_stop(true, true, Some(0)));
        assert!(!is_clean_host_stop(true, false, Some(1)));
        assert!(!is_clean_host_stop(true, false, None));
        assert!(!is_clean_host_stop(false, false, Some(0)));
    }

    #[test]
    fn completed_unmount_results() {
        let ok = build_completed_unmount_result("R:\\", &proven());
        assert!(ok.success && ok.mount_removed && ok.host_ownership_released && ok.pending_durability_cleared);
        assert_eq!(ok.error, None);

        let forced = build_completed_unmount_result("R:\\", &HostStopResult { forced_kill: true, ..proven() });
        assert!(!forced.success);
        assert_eq!(forced.error.as_deref(), Some(FORCE_STOPPED));
        assert!(forced.mount_removed && forced.host_ownership_released && !forced.pending_durability_cleared);

        let code = build_completed_unmount_result("R:\\", &HostStopResult { exit_code: Some(-5), ..proven() });
        assert_eq!(code.error.as_deref(), Some("FsHost stopped with exit code -5; pending writes were not finalized safely."));

        let unproven = build_completed_unmount_result(
            "R:\\",
            &HostStopResult { exit_code: None, mount_absent: false, ..proven() },
        );
        assert_eq!(unproven.error.as_deref(), Some(FINAL_STATUS_UNAVAILABLE));
        assert!(!unproven.mount_removed);

        let not_cleared = build_completed_unmount_result("R:\\", &HostStopResult { pending_durability_cleared: false, ..proven() });
        assert!(!not_cleared.success);
        assert_eq!(not_cleared.error.as_deref(), Some("FsHost stopped with exit code 0; pending writes were not finalized safely."));
    }

    use crate::test_support::TempDir;

    fn backend_in(dir: &TempDir, options: ServiceHostOptions) -> (Arc<NativeApfsBackend>, Arc<Mutex<Vec<String>>>) {
        let stages = Arc::new(Mutex::new(Vec::new()));
        let hook_stages = Arc::clone(&stages);
        let seams = BackendSeams {
            write_diagnostics_root: Some(dir.join("diag")),
            on_lifecycle_diagnostic: Some(Arc::new(move |stage: &str| hook_stages.lock().unwrap().push(stage.to_string()))),
            physical_drive_enumerator: Some(Arc::new(Vec::new)),
            ..BackendSeams::default()
        };
        (NativeApfsBackend::with_seams(options, seams).expect("backend"), stages)
    }

    fn options() -> ServiceHostOptions {
        ServiceHostOptions { native_auto_discover_physical_drives: false, ..ServiceHostOptions::default() }
    }

    #[test]
    fn construction_creates_the_diagnostics_root_and_merges_candidates() {
        let dir = TempDir::new("backend-core");
        let mut opts = options();
        opts.native_device_candidates = vec!["\\\\.\\PhysicalDrive3".into(), " D:\\a.img ".into(), "d:\\A.IMG".into()];
        let (backend, _) = backend_in(&dir, opts);
        assert!(std::path::Path::new(&dir.join("diag")).is_dir());
        assert_eq!(backend.device_candidates, vec!["\\\\.\\PhysicalDrive3".to_string(), "D:\\a.img".to_string()]);
        assert_eq!(backend.get_effective_device_candidates(), backend.device_candidates);
    }

    #[test]
    fn a_cancelled_probe_does_not_start() {
        let dir = TempDir::new("backend-core");
        let (backend, _) = backend_in(&dir, options());
        let cancelled = CancelToken::new();
        cancelled.cancel();
        assert!(backend.probe(&cancelled, |_| Ok(())).unwrap_err().is_cancelled());
        let seen = backend.probe(&CancelToken::none(), |token| Ok(token.is_cancelled())).unwrap();
        assert!(!seen);
        assert!(!backend.discovery_gate.is_held());
    }

    #[test]
    fn compact_millis_stamp_matches_dotnet_format() {
        let date = apfs_json::NetDateTime::parse("2026-12-20T07:08:09.0450000Z").unwrap();
        assert_eq!(compact_millis_stamp(date), "20261220070809045");
        let whole = apfs_json::NetDateTime::parse("2026-01-02T03:04:05Z").unwrap();
        assert_eq!(compact_millis_stamp(whole), "20260102030405000");
    }
}
