//! Mounting: every request is resolved to a volume, volumes are grouped by container, and each
//! container is served by one FsHost owner. A volume whose container already has a live owner is
//! attached to it; siblings that are not being mounted are declared to the owner as dormant so it
//! can keep the whole container consistent.
//!
//! A refused or failed volume is a failed [`MountResult`]; only cancellation and misuse are errors.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfs_json::NetDateTime;
use apfs_model::models::{
    MountAccessMode, MountRequest, MountResult, MountedVolumeState, NativeWriteSafetyState, VolumeInfo,
};
use apfs_model::net::{eq_ignore_case, is_null_or_white_space};
use apfs_model::rw_profile::resolve_engine_state;
use apfs_model::topology;
use apfs_model::write_gate::{self, WriteGateDecision};
use apfs_win::ordinal::equals_ignore_case;

use crate::apfs_container_manifest::{normalize_container_uuid, write_manifest, ContainerManifestVolume};
use crate::apfs_container_status::{self as container_status, ContainerMountStatus, ContainerVolumeStatus};
use crate::apfs_device_layout::build_device_display_name;
use crate::cancel::CancelToken;
use crate::container_control_channel::ContainerControlAction;
use crate::error::{Error, Result};
use crate::native_apfs_backend::NativeApfsBackend;
use crate::native_apfs_backend_container_detach::is_quiesced;
use crate::native_apfs_backend_host::{describe_host_stop_result, host_exit_code, normalize_mount_point, try_signal_host_stop};
use crate::native_apfs_backend_start::try_split_legacy_volume_id;
use crate::runtime_status::{derive_last_recovery_action, is_write_backend_mode, normalize_write_backend_name};
use crate::state::{ContainerGroupMember, ContainerGroupState, HostProcessState, IgnoreCaseKey, PlannedVolume};

/// How long to pause between two looks at a starting FsHost.
const STARTUP_POLL: Duration = Duration::from_millis(25);
/// Why a running owner can refuse a joining volume without having changed anything.
const REFUSED_BEFORE_JOINING: [&str; 6] = [
    "ActivationDriveInventoryUnavailable",
    "ActivationMountPointBusyOrInvalid",
    "ActivationMountPointReserved",
    "CheckpointCensusPeerRecoveryUnresolved",
    "DormantAdmissionUnavailable",
    "VolumeNotDormant",
];
/// Longest failure text taken from an FsHost that did not start.
const STARTUP_DETAIL_CHARS: usize = 512;

/// Why a started owner never became ready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StartupFailure {
    Exited,
    TimedOut,
}

impl StartupFailure {
    /// (diagnostic code, safety gate state, group reason)
    fn labels(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Exited => ("FsHostStartupExit", "HostStartupExit", "ContainerStartupExit"),
            Self::TimedOut => ("FsHostStartupTimeout", "HostStartupTimeout", "ContainerStartupTimeout"),
        }
    }
}

type Entry = (usize, PlannedVolume);

impl NativeApfsBackend {
    /// Mounts one volume.
    pub fn mount(self: &Arc<Self>, request: &MountRequest, cancel: &CancelToken) -> Result<MountResult> {
        let mut results = self.mount_volumes(std::slice::from_ref(request), cancel)?;
        Ok(results.remove(0))
    }

    /// Mounts several volumes; the results line up with `requests`.
    pub fn mount_volumes(self: &Arc<Self>, requests: &[MountRequest], cancel: &CancelToken) -> Result<Vec<MountResult>> {
        cancel.check()?;
        if !self.native_fs_host_path.as_deref().is_some_and(|path| std::path::Path::new(path).is_file()) {
            let missing = MountResult {
                write_backend: self.write_backend_name(),
                ..failure("FsHostMissing", "HostMissing", "APFS mount component is missing or not installed.".into())
            };
            return Ok(vec![missing; requests.len()]);
        }

        let mut results: Vec<Option<MountResult>> = vec![None; requests.len()];
        let mut plans: Vec<(String, Vec<Entry>)> = Vec::new();
        for (index, request) in requests.iter().enumerate() {
            let planned = match self.plan_volume(request, cancel)? {
                Ok(planned) => planned,
                Err(refused) => {
                    results[index] = Some(refused);
                    continue;
                }
            };
            match normalize_container_uuid(planned.volume.catalog_container_uuid.as_deref()) {
                Ok(container) => match plans.iter_mut().find(|(uuid, _)| *uuid == container) {
                    Some((_, entries)) => entries.push((index, planned)),
                    None => plans.push((container, vec![(index, planned)])),
                },
                Err(_) => {
                    let error = format!("Volume '{}' has no readable container identity; it was not mounted.", planned.volume.volume_name);
                    results[index] = Some(volume_failure(&planned.volume, "ContainerIdentityMissing", error));
                }
            }
        }
        for (container, entries) in plans {
            cancel.check()?;
            self.mount_container(&container, entries, &mut results, cancel)?;
        }
        Ok(results.into_iter().map(|r| r.expect("every request was planned or refused")).collect())
    }

    /// Finds the requested volume on its drive. The inner `Err` is a refusal to report.
    fn plan_volume(&self, request: &MountRequest, cancel: &CancelToken) -> Result<std::result::Result<PlannedVolume, MountResult>> {
        let unknown = |detail: Option<String>| {
            let text = detail.unwrap_or_else(|| format!("Unknown volume id '{}'. Probe volumes before mounting.", request.volume_id));
            Ok(Err(failure("UnknownVolume", "UnknownVolume", text)))
        };
        let Some(volume) = self.resolve_volume(&request.volume_id, cancel)? else { return unknown(None) };
        let target = match self.resolve_mount_target(&volume) {
            Ok(target) => target,
            Err(error) => return unknown(Some(error.to_string())),
        };
        Ok(Ok(PlannedVolume {
            request: request.clone(),
            volume,
            device_path: target.device_path,
            device_offset_bytes: target.device_offset_bytes,
            volume_object_id: target.volume_object_id,
            recovery_identity: target.recovery_identity,
            mount_point: normalize_mount_point(&request.drive_letter.to_string()),
        }))
    }

    /// Finds a volume by id, always re-reading the drive it is expected on. Ids look like
    /// `apfs-vol:<container>:<object>` or the older `device|name`.
    pub(crate) fn resolve_volume(&self, volume_id: &str, cancel: &CancelToken) -> Result<Option<VolumeInfo>> {
        let probe = |device: &str| match device.trim() {
            "" => Ok(Vec::new()),
            _ => self.probe_device(device, cancel).map(|found| found.map_or(Vec::new(), |device| device.volumes)),
        };
        let is_exact = |volume: &VolumeInfo| equals_ignore_case(&volume.volume_id, volume_id);
        if let Some((container, _)) = topology::try_parse_volume_id(Some(volume_id)) {
            // Most likely drive first; the full candidate list is only for a container never seen.
            let mut tried: Vec<String> = Vec::new();
            let known = [self.volume_cache.get(volume_id).map(|v| v.device_id), self.container_device_index.get(&container)];
            for device in known.into_iter().flatten().chain(self.get_effective_device_candidates()) {
                cancel.check()?;
                if device.trim().is_empty() || tried.iter().any(|seen| equals_ignore_case(seen, &device)) {
                    continue;
                }
                if let Some(hit) = probe(&device)?.into_iter().find(&is_exact) {
                    return Ok(Some(hit));
                }
                tried.push(device);
            }
            return Ok(None);
        }
        let Some((device, name)) = try_split_legacy_volume_id(volume_id) else { return Ok(None) };
        let found = probe(device)?;
        if let Some(hit) = found.iter().find(|v| is_exact(v)) {
            return Ok(Some(hit.clone()));
        }
        let mut named = found.into_iter().filter(|v| equals_ignore_case(&v.volume_name, name));
        Ok(named.next().filter(|_| named.next().is_none()))
    }

    fn mount_container(
        self: &Arc<Self>,
        container: &str,
        entries: Vec<Entry>,
        results: &mut [Option<MountResult>],
        cancel: &CancelToken,
    ) -> Result<()> {
        let _gate = self.gate.acquire(cancel)?;
        self.cleanup_exited_hosts_no_lock();
        self.reap_drained_poisoned_container_groups_no_lock();

        let live = self.try_get_live_container_group_no_lock(container);
        let mut admitted: Vec<Entry> = Vec::with_capacity(entries.len());
        for (index, planned) in entries {
            if let Some(refused) = self.refuse_volume(&planned) {
                results[index] = Some(refused);
                continue;
            }
            if let Some(group) = &live {
                self.completed_host_stops.remove(&planned.mount_point);
                results[index] = Some(self.attach_to_owner(group, &planned, cancel)?);
                continue;
            }
            let same_device = admitted.first().is_none_or(|(_, first)| {
                equals_ignore_case(&first.device_path, &planned.device_path) && first.device_offset_bytes == planned.device_offset_bytes
            });
            if !same_device {
                let error = format!("Volume '{}' does not share the container device identity; failing closed.", planned.volume.volume_id);
                results[index] = Some(volume_failure(&planned.volume, "ContainerGroupDeviceMismatch", error));
                continue;
            }
            self.completed_host_stops.remove(&planned.mount_point);
            admitted.push((index, planned));
        }
        if admitted.is_empty() {
            return Ok(());
        }

        let planned: Vec<&PlannedVolume> = admitted.iter().map(|(_, planned)| planned).collect();
        let group = match self.start_owner(container, &planned, cancel) {
            Ok(group) => group,
            Err(error) if error.is_cancelled() => return Err(error),
            Err(error) => {
                for (index, planned) in &admitted {
                    results[*index] = Some(volume_failure(&planned.volume, "FsHostStartFailed", error_chain(&error)));
                }
                return Ok(());
            }
        };
        let timeout = self.startup_timeout();
        match self.wait_for_owner_ready(&group, &planned, timeout, cancel) {
            Err(cancelled) => {
                self.stop_failed_startup(&group, "ContainerStartupCanceled");
                return Err(cancelled);
            }
            Ok(Ok(status)) => {
                for (index, planned) in &admitted {
                    results[*index] = Some(self.mounted_result(planned, &group, &status));
                }
            }
            Ok(Err(outcome)) => {
                let exit_code = host_exit_code(&group.owner);
                let detail = startup_failure_detail(&group.owner, container, outcome);
                let (code, gate_state, reason) = outcome.labels();
                let stop = self.stop_failed_startup(&group, reason);
                for (index, planned) in &admitted {
                    let mut error = match outcome {
                        StartupFailure::Exited => format!(
                            "FsHost exited before drive {} became ready (exitCode={}).",
                            planned.mount_point,
                            exit_code.map_or_else(|| "unknown".to_string(), |code| code.to_string())
                        ),
                        StartupFailure::TimedOut => format!(
                            "FsHost did not expose drive {} within {}s ({}).",
                            planned.mount_point,
                            timeout.as_secs(),
                            describe_host_stop_result(&stop)
                        ),
                    };
                    if let Some(detail) = &detail {
                        error.push_str(&format!(" {detail}."));
                    }
                    results[*index] = Some(failure(code, gate_state, error));
                }
            }
        }
        Ok(())
    }

    /// Everything that keeps a volume from being mounted right now, checked before any process
    /// starts. `None` means it may go ahead.
    fn refuse_volume(&self, planned: &PlannedVolume) -> Option<MountResult> {
        let volume = &planned.volume;
        let mount_point = planned.mount_point.as_str();
        let refused = |code: &str, gate_state: &str, error: String| {
            Some(MountResult { write_incompatibilities: volume.write_incompatibilities.clone(), ..failure(code, gate_state, error) })
        };
        if volume.is_encrypted {
            let error = format!("Volume '{}' is encrypted and is skipped in this phase.", volume.volume_name);
            return refused("EncryptedVolume", "EncryptedUnsupported", error);
        }
        if !volume.supports_explorer_mount {
            let error = format!("Volume '{}' does not support Explorer mounting.", volume.volume_name);
            return refused("ExplorerMountUnsupported", "ExplorerMountUnsupported", error);
        }
        // Only this volume may come back to its letter. Another volume asking for it must be refused
        // here: a refusal by the running owner counts as a failed owner and takes its drives down.
        let own_mount = normalize_container_uuid(volume.catalog_container_uuid.as_deref())
            .ok()
            .and_then(|uuid| self.container_groups.get(&uuid))
            .is_some_and(|group| {
                let members = lock(&group.members);
                members.get(&IgnoreCaseKey::from(mount_point)).is_some_and(|m| equals_ignore_case(&m.volume_id, &volume.volume_id))
            });
        if (self.mounts.contains_key(mount_point) && !own_mount)
            || self.hosts.contains_key(mount_point)
            || self.has_retained_startup_host_no_lock(mount_point)
        {
            return Some(mount_point_busy(mount_point));
        }
        if !own_mount && self.is_drive_visible(mount_point) {
            let error = format!(
                "Mount point '{mount_point}' is still visible in Explorer. Close Explorer windows or files and try eject again before remounting."
            );
            return Some(failure("MountPointStillVisible", "MountPointStillVisible", error));
        }
        if planned.volume_object_id.unwrap_or(0) == 0 {
            let error = format!("Volume '{}' has no authoritative object ID; failing closed.", volume.volume_id);
            return Some(volume_failure(volume, "ContainerVolumeOidMissing", error));
        }
        if planned.request.access_mode == MountAccessMode::ReadWrite {
            let decision = self.evaluate_write_gate(volume);
            if !decision.allow_write && self.write_backend_name() != "Disabled" {
                return Some(self.write_blocked(planned, &decision));
            }
        }
        None
    }

    /// Whether the write policy lets this app write to `volume`.
    pub(crate) fn evaluate_write_gate(&self, volume: &VolumeInfo) -> WriteGateDecision {
        let admitted = self.apply_native_source_admission(volume.clone(), false);
        match &self.physical_write_permissions {
            Some(permissions) => {
                let options = permissions.resolve(&self.options, &admitted).0;
                write_gate::evaluate_for_volume(&options, &admitted)
            }
            None => write_gate::evaluate_for_volume(&self.options, &admitted),
        }
    }

    fn write_blocked(&self, planned: &PlannedVolume, decision: &WriteGateDecision) -> MountResult {
        let volume = &planned.volume;
        let detail = format!("Write-gate policy blocked writable mount ({})", describe_write_gate(decision));
        self.write_lifecycle_diagnostic("write-blocked", Some(&planned.mount_point), None, Some(&detail));
        let ending = if eq_ignore_case(&self.options.read_write_mode, "RwWithRoFallback") {
            "Falling back to read-only mount."
        } else {
            "Write mount was blocked."
        };
        let write_backend = self.write_backend_name();
        MountResult {
            native_write_readiness: volume.native_write_readiness,
            native_write_engine_state: resolve_engine_state(
                &self.options,
                MountAccessMode::ReadOnly,
                &write_backend,
                volume.native_write_readiness,
                false,
            ),
            write_backend,
            native_write_safety_state: NativeWriteSafetyState::RecoveryBlocked,
            last_recovery_action: derive_last_recovery_action(Some("WriteGateBlocked"), None),
            safety_gate_state: Some(decision.gate_state.trim().to_string()),
            ..volume_failure(volume, "NativeWriteGateBlocked", format!("{detail}. {ending}"))
        }
    }

    /// Writes the manifest, starts its FsHost and records the group and its mounts.
    fn start_owner(self: &Arc<Self>, container: &str, planned: &[&PlannedVolume], cancel: &CancelToken) -> Result<Arc<ContainerGroupState>> {
        if self.container_groups.contains_key(container) {
            return Err(Error::invalid_operation(format!("Container '{container}' already has a live owner.")));
        }
        let (rows, volumes) = self.manifest_rows(container, planned)?;
        let write = planned.iter().any(|p| p.request.access_mode == MountAccessMode::ReadWrite);
        let (device, offset) = (planned[0].device_path.as_str(), planned[0].device_offset_bytes);
        let temp_root = crate::env::get("APFSACCESS_RUNTIME_ROOT")
            .filter(|root| !root.trim().is_empty())
            .map(|root| apfs_win::dotnet::combine(&root, "temp"));
        let manifest = write_manifest(container, device, offset, &rows, temp_root.as_deref())?;
        let owner = self.start_container_owner(&manifest, &volumes, write, cancel).inspect_err(|_| {
            let _ = std::fs::remove_file(&manifest.manifest_path);
        })?;
        let group =
            Arc::new(ContainerGroupState::new(container.to_string(), device.to_string(), offset, manifest.manifest_path, owner, write));
        lock(&group.dormant_members).extend(rows.into_iter().filter(|row| !row.initially_active).map(|row| (row.object_id, row)));
        self.container_groups.insert(container, Arc::clone(&group));
        for planned in planned {
            self.register_member(&group, planned);
        }
        self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        Ok(group)
    }

    /// The manifest rows and, in the same order, the volumes they describe: the requested ones,
    /// then (for a writer) every other volume of the container as a dormant member.
    fn manifest_rows(&self, container: &str, planned: &[&PlannedVolume]) -> Result<(Vec<ContainerManifestVolume>, Vec<VolumeInfo>)> {
        let mut rows = Vec::with_capacity(planned.len());
        let mut volumes = Vec::with_capacity(planned.len());
        for p in planned {
            rows.push(ContainerManifestVolume::new(
                p.volume_object_id.unwrap_or(0),
                container,
                Some(p.volume.volume_name.clone()),
                p.mount_point.clone(),
                p.request.access_mode == MountAccessMode::ReadWrite,
                Some(recovery_identity(p).to_string()),
            ));
            volumes.push(p.volume.clone());
        }
        let writer = planned.iter().find(|p| p.request.access_mode == MountAccessMode::ReadWrite);
        let Some(writer) = writer.filter(|_| is_write_backend_mode(Some(&self.options.write_backend_mode), "Native")) else {
            return Ok((rows, volumes));
        };
        let mut peers: Vec<VolumeInfo> = self
            .volume_cache
            .values()
            .into_iter()
            .filter(|v| {
                equals_ignore_case(&v.device_id, &writer.volume.device_id)
                    && v.catalog_container_uuid.as_deref().is_some_and(|uuid| eq_ignore_case(uuid, container))
                    && !planned.iter().any(|p| equals_ignore_case(&p.volume.volume_id, &v.volume_id))
            })
            .collect();
        peers.sort_by_key(|v| v.catalog_volume_object_id);
        for peer in peers {
            let target = self.resolve_mount_target(&peer)?;
            let decision = self.evaluate_sibling_write_gate(&writer.volume, &peer);
            let identity = target.recovery_identity.filter(|id| !id.trim().is_empty());
            let same_place = equals_ignore_case(&target.device_path, &writer.device_path)
                && target.device_offset_bytes == writer.device_offset_bytes;
            let (Some(object_id), Some(identity), true) = (
                target.volume_object_id.filter(|oid| *oid != 0),
                identity,
                same_place && decision.allow_write && !peer.is_encrypted && peer.supports_explorer_mount,
            ) else {
                return Err(Error::invalid_operation(format!(
                    "CheckpointCensusPeerAdmissionRefused: {}: {}",
                    peer.volume_id,
                    describe_write_gate(&decision)
                )));
            };
            rows.push(ContainerManifestVolume {
                initially_active: false,
                ..ContainerManifestVolume::new(object_id, container, Some(peer.volume_name.clone()), "", true, Some(identity))
            });
            volumes.push(peer);
        }
        Ok((rows, volumes))
    }

    /// A sibling of a volume being written shares its checkpoints, so it is judged with the
    /// writer's own permission.
    fn evaluate_sibling_write_gate(&self, writer: &VolumeInfo, peer: &VolumeInfo) -> WriteGateDecision {
        let (options, volume) = match &self.physical_write_permissions {
            Some(permissions) => permissions.resolve_census(&self.options, writer, peer),
            None => (std::borrow::Cow::Borrowed(&self.options), std::borrow::Cow::Borrowed(peer)),
        };
        match self.source_admission_reason(&peer.device_id, &options) {
            Some(reason) => WriteGateDecision {
                allow_write: false,
                gate_state: "NativeSourceAdmissionBlocked".into(),
                reason: Some(reason),
            },
            None => write_gate::evaluate_for_volume(&options, &volume),
        }
    }

    fn register_member(&self, group: &ContainerGroupState, planned: &PlannedVolume) {
        let volume = &planned.volume;
        let mount_point = planned.mount_point.as_str();
        let requested_write = planned.request.access_mode == MountAccessMode::ReadWrite;
        let write_enabled = requested_write && group.write_capable;
        if let Some(permissions) = self.physical_write_permissions.as_ref().filter(|_| write_enabled) {
            let birth = group.owner.process_creation_time_file_time_utc.unwrap_or(0);
            permissions.retain_owner(volume, group.owner.process_id, birth, mount_point);
        }
        lock(&group.members).insert(IgnoreCaseKey::from(mount_point), self.member(planned, true));
        let access = if write_enabled { MountAccessMode::ReadWrite } else { MountAccessMode::ReadOnly };
        let display_name = self.device_display_name_by_id.get(&volume.device_id).filter(|name| !name.trim().is_empty());
        let mounted = MountedVolumeState {
            volume_name: Some(volume.volume_name.clone()),
            device_id: Some(volume.device_id.clone()),
            device_display_name: Some(display_name.unwrap_or_else(|| build_device_display_name(&volume.device_id))),
            write_backend: if write_enabled { self.write_backend_name() } else { "Disabled".into() },
            recovery_identity: volume.recovery_identity.clone(),
            host_process_id: group.owner.process_id,
            catalog_volume_id: volume.catalog_volume_id.clone(),
            catalog_container_uuid: volume.catalog_container_uuid.clone(),
            catalog_volume_object_id: volume.catalog_volume_object_id,
            catalog_decision: volume.catalog_decision,
            catalog_reasons: volume.catalog_reasons.clone(),
            catalog_auto_mount_allowed: volume.catalog_auto_mount_allowed,
            catalog_space: volume.catalog_space.clone(),
            catalog_volume_uuid: volume.catalog_volume_uuid.clone(),
            ..MountedVolumeState::new(volume.volume_id.clone(), mount_point, access)
        };
        self.mounts.insert(mount_point, mounted);
    }

    fn member(&self, planned: &PlannedVolume, attached: bool) -> ContainerGroupMember {
        ContainerGroupMember {
            volume_id: planned.volume.volume_id.clone(),
            mount_point: planned.mount_point.clone(),
            object_id: planned.volume_object_id.unwrap_or(0),
            requested_write: planned.request.access_mode == MountAccessMode::ReadWrite,
            recovery_identity: recovery_identity(planned).to_string(),
            launched_with_owner: true,
            attached,
            joined_at_utc: NetDateTime::from_filetime_utc(self.platform.clock.utc_now_file_time()),
        }
    }

    /// Waits until every requested drive is visible and the owner reports it ready.
    fn wait_for_owner_ready(
        &self,
        group: &ContainerGroupState,
        planned: &[&PlannedVolume],
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<std::result::Result<ContainerMountStatus, StartupFailure>> {
        let started = Instant::now();
        loop {
            cancel.check()?;
            if group.owner.process.has_exited() {
                return Ok(Err(StartupFailure::Exited));
            }
            if planned.iter().all(|p| self.is_container_mount_visible(&p.mount_point)) {
                let status = container_status::try_read(Some(group.status_file_path()), Some(&group.container_uuid), None);
                if owner_is_ready(group, planned, &status) {
                    return Ok(Ok(status));
                }
            }
            if started.elapsed() >= timeout {
                return Ok(Err(StartupFailure::TimedOut));
            }
            cancel.sleep(STARTUP_POLL)?;
        }
    }

    /// Stops an owner that did not start properly; its drive letters stay reserved until the
    /// process and the letters are proven gone.
    fn stop_failed_startup(self: &Arc<Self>, group: &Arc<ContainerGroupState>, reason: &str) -> crate::state::HostStopResult {
        try_signal_host_stop(&group.owner);
        self.contain_container_group_after_control_failure(group, reason)
    }

    /// Whether the mount program that serves the container of this volume can take it in this way as it
    /// runs now. If not, the mounted volumes of the container have to be mounted anew together with it.
    pub fn can_join(&self, volume: &VolumeInfo, letter: char, write: bool) -> bool {
        let container = normalize_container_uuid(volume.catalog_container_uuid.as_deref()).ok();
        let (Some(group), Some(object_id)) = (container.and_then(|uuid| self.container_groups.get(&uuid)), volume.catalog_volume_object_id) else {
            return true;
        };
        if let Some(member) = lock(&group.members).values().find(|m| m.object_id == object_id) {
            return member.requested_write == write && equals_ignore_case(&member.mount_point, &normalize_mount_point(&letter.to_string()));
        }
        let dormant = lock(&group.dormant_members);
        dormant.get(&object_id).is_some_and(|row| !write || (group.write_capable && row.requested_write))
    }

    /// Attaches a volume to the FsHost that already serves its container.
    fn attach_to_owner(self: &Arc<Self>, group: &Arc<ContainerGroupState>, planned: &PlannedVolume, cancel: &CancelToken) -> Result<MountResult> {
        let volume = &planned.volume;
        let id = &volume.volume_id;
        let refused = |code: &str, error: String| Ok(volume_failure(volume, code, error));
        if group.is_poisoned() {
            return refused(
                "ContainerOwnerPoisoned",
                format!(
                    "Container '{}' is quarantined after an ambiguous owner operation ({}); remount is blocked until its owner is gone.",
                    group.container_uuid,
                    group.poison_reason().unwrap_or("Unknown")
                ),
            );
        }
        if !equals_ignore_case(&planned.device_path, &group.device_path) || planned.device_offset_bytes != group.device_offset_bytes {
            return refused(
                "ContainerGroupDeviceMismatch",
                format!("Volume '{id}' does not share container '{}' device identity; failing closed.", group.container_uuid),
            );
        }
        let object_id = planned.volume_object_id.unwrap_or(0);
        let write = planned.request.access_mode == MountAccessMode::ReadWrite;
        let existing =
            lock(&group.members).values().find(|m| equals_ignore_case(&m.volume_id, id) || m.object_id == object_id).cloned();
        let dormant = if existing.is_none() { lock(&group.dormant_members).get(&object_id).cloned() } else { None };
        let (member, action) = match (existing, dormant) {
            (Some(member), _) => (member, ContainerControlAction::Attach),
            (None, Some(row)) => {
                if row.recovery_identity.as_deref() != Some(recovery_identity(planned)) || (write && !(group.write_capable && row.requested_write)) {
                    return refused("ContainerDormantAdmissionChanged", "Dormant volume identity or access admission changed.".into());
                }
                (self.member(planned, false), ContainerControlAction::Activate)
            }
            (None, None) => {
                return refused(
                    "ContainerVolumeNotPredeclared",
                    format!("Volume '{id}' was not part of the live container owner's launch manifest; refusing a second raw owner."),
                );
            }
        };
        if member.attached {
            return refused("VolumeAlreadyInGroup", format!("Volume '{id}' is already mounted in container '{}'.", group.container_uuid));
        }
        if !equals_ignore_case(&member.mount_point, &planned.mount_point) {
            return refused(
                "ContainerMountPointChanged",
                format!("Volume '{id}' can only reattach at its launch-bound mount point '{}'.", member.mount_point),
            );
        }
        if member.requested_write != write {
            return refused("ContainerAccessModeChanged", format!("Volume '{id}' can only reattach with its launch-bound access mode."));
        }

        // The drive may appear even if the reply is lost, so the member is recorded first.
        lock(&group.members).insert(IgnoreCaseKey::from(planned.mount_point.as_str()), member.clone());
        let control = self.send_container_control(group, &member, action, cancel)?;
        if !control.success {
            let error = format!("FsHost could not reattach volume '{id}' ({}).", control.code);
            if action == ContainerControlAction::Activate && REFUSED_BEFORE_JOINING.contains(&control.code.as_str()) {
                // Nothing was changed: the other volumes stay mounted and this one can be tried again.
                lock(&group.members).remove(&IgnoreCaseKey::from(planned.mount_point.as_str()));
                return refused(&control.code, error);
            }
            self.contain_container_group_after_control_failure(group, &format!("Attach:{}", control.code));
            return refused(&control.code, error);
        }
        if !self.wait_for_container_mount_visibility(&planned.mount_point, true, self.startup_timeout(), &CancelToken::none())? {
            self.contain_container_group_after_control_failure(group, "Attach:ContainerReattachVisibilityTimeout");
            let error = format!("Volume '{id}' did not become visible after FsHost acknowledged reattach.");
            return refused("ContainerReattachVisibilityTimeout", error);
        }
        self.register_member(group, planned);
        lock(&group.dormant_members).remove(&object_id);
        let status = container_status::try_read(Some(group.status_file_path()), Some(&group.container_uuid), None);
        let mounted = self.mounted_result(planned, group, &status);
        Ok(if mounted.success { MountResult { diagnostic_code: Some("ContainerVolumeReattached".into()), ..mounted } } else { mounted })
    }

    /// The result for a volume its owner serves, taken from the owner's own status.
    fn mounted_result(&self, planned: &PlannedVolume, group: &ContainerGroupState, status: &ContainerMountStatus) -> MountResult {
        let volume = &planned.volume;
        if !status.is_known {
            let error = format!(
                "FsHost did not publish an owned status for container '{}' ({}).",
                group.container_uuid,
                status.unknown_reason.as_deref().unwrap_or("Unknown")
            );
            return volume_failure(volume, "ContainerStatusUnavailable", error);
        }
        if !status.lease_held {
            let error = format!("FsHost did not retain the raw-device lease for container '{}'.", group.container_uuid);
            return volume_failure(volume, "ContainerLeaseUnavailable", error);
        }
        if ready_row(group, planned, status).is_none() {
            let error = format!("FsHost did not publish a ready, identity-matched status for volume '{}'.", volume.volume_id);
            return volume_failure(volume, "ContainerVolumeNotReady", error);
        }
        self.refresh_group_mounts(group, status);
        let Some(mounted) = self.mounts.get(&planned.mount_point) else {
            let error = format!("Drive {} went away while it was being mounted.", planned.mount_point);
            return volume_failure(volume, "ContainerVolumeNotReady", error);
        };
        let write_enabled = mounted.access_mode == MountAccessMode::ReadWrite;
        let code = match (write_enabled, planned.request.access_mode) {
            (true, _) if is_write_backend_mode(Some(&mounted.write_backend), "Native") => "ExperimentalNativeWriteMount",
            (true, _) => "ExperimentalOverlayWriteMount",
            (false, MountAccessMode::ReadWrite) => "WriteDowngradedToReadOnly",
            (false, _) => "DirectReadMount",
        };
        let gate_state = if mounted.recovery_active {
            "RecoveryRequired".to_string()
        } else {
            write_gate::evaluate_for_request(&self.options).gate_state
        };
        MountResult {
            diagnostic_code: Some(code.into()),
            is_read_only: !write_enabled,
            write_enabled,
            safety_gate_state: Some(gate_state),
            write_backend: mounted.write_backend,
            commit_model: mounted.commit_model,
            native_write_readiness: mounted.native_write_readiness,
            native_write_engine_state: mounted.native_write_engine_state,
            native_write_validation_state: mounted.native_write_validation_state,
            native_write_safety_state: mounted.native_write_safety_state,
            write_incompatibilities: volume.write_incompatibilities.clone(),
            write_unsupported_features: volume.write_unsupported_features.clone(),
            mount_ready: mounted.mount_ready,
            host_process_id: mounted.host_process_id,
            recovery_active: mounted.recovery_active,
            recovery_reason: mounted.recovery_reason,
            last_commit_xid: mounted.last_commit_xid,
            dirty_transaction_count: mounted.dirty_transaction_count,
            in_flight_mutation_callbacks: mounted.in_flight_mutation_callbacks,
            shutdown_drain_active: mounted.shutdown_drain_active,
            wal_accepted_sequence: mounted.wal_accepted_sequence,
            wal_apfs_durable_sequence: mounted.wal_apfs_durable_sequence,
            wal_cleanup_sequence: mounted.wal_cleanup_sequence,
            ..MountResult::new(true, Some(planned.mount_point.clone()), None, mounted.access_mode)
        }
    }

    pub(crate) fn write_backend_name(&self) -> String {
        normalize_write_backend_name(Some(&self.options.write_backend_mode)).to_string()
    }

    fn startup_timeout(&self) -> Duration {
        Duration::from_secs(self.options.native_host_startup_timeout_seconds.clamp(2, 300) as u64)
    }
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

fn failure(code: &str, gate_state: &str, error: String) -> MountResult {
    MountResult {
        diagnostic_code: Some(code.into()),
        is_read_only: true,
        safety_gate_state: Some(gate_state.into()),
        ..MountResult::new(false, None, Some(error), MountAccessMode::ReadOnly)
    }
}

fn volume_failure(volume: &VolumeInfo, code: &str, error: String) -> MountResult {
    MountResult {
        write_incompatibilities: volume.write_incompatibilities.clone(),
        write_unsupported_features: volume.write_unsupported_features.clone(),
        ..failure(code, code, error)
    }
}

fn mount_point_busy(mount_point: &str) -> MountResult {
    let error = format!("Mount point '{mount_point}' is already in use or still owned by an FsHost process.");
    failure("MountPointBusy", "MountPointBusy", error)
}

fn describe_write_gate(decision: &WriteGateDecision) -> String {
    let or = |text: &str, fallback: &str| if text.trim().is_empty() { fallback.to_string() } else { text.trim().to_string() };
    format!(
        "writeGateState={}, writeGateReason={}",
        or(&decision.gate_state, "unknown"),
        or(decision.reason.as_deref().unwrap_or(""), "n/a")
    )
}

fn recovery_identity(planned: &PlannedVolume) -> &str {
    planned.recovery_identity.as_deref().or(planned.volume.recovery_identity.as_deref()).unwrap_or("")
}

fn error_chain(error: &Error) -> String {
    match std::error::Error::source(error) {
        Some(source) => format!("{error} {source}"),
        None => error.to_string(),
    }
}

/// The one status row that proves `planned` is mounted, ready and exactly the volume asked for.
fn ready_row<'a>(group: &ContainerGroupState, planned: &PlannedVolume, status: &'a ContainerMountStatus) -> Option<&'a ContainerVolumeStatus> {
    let object_id = planned.volume_object_id.filter(|oid| *oid != 0)?;
    let mut rows = status.volumes.iter().filter(|row| row.object_id == object_id);
    let row = rows.next().filter(|_| rows.next().is_none())?;
    let canonical = format!("apfs-vol:{}:{object_id}", group.container_uuid);
    (row.mounted && row.ready && eq_ignore_case(&row.canonical_id, &canonical) && row.recovery_identity == recovery_identity(planned)).then_some(row)
}

/// Ready means: this exact process holds the drive, every requested volume is served, and every
/// dormant sibling is idle and unchanged.
fn owner_is_ready(group: &ContainerGroupState, planned: &[&PlannedVolume], status: &ContainerMountStatus) -> bool {
    let dormant = lock(&group.dormant_members);
    if !status.is_known
        || !status.lease_held
        || status.owner_pid != group.owner.process_id
        || status.volumes.len() != planned.len() + dormant.len()
    {
        return false;
    }
    let dormant_idle = dormant.values().all(|member| {
        let canonical = format!("apfs-vol:{}:{}", group.container_uuid, member.object_id);
        !status.recovery_required
            && group.owner.process_creation_time_file_time_utc == Some(status.owner_start_file_time_utc)
            && status.volumes.iter().filter(|row| row.object_id == member.object_id).count() == 1
            && status.volumes.iter().any(|row| {
                row.object_id == member.object_id
                    && is_quiesced(row)
                    && Some(row.recovery_identity.as_str()) == member.recovery_identity.as_deref()
                    && row.canonical_id == canonical
            })
    });
    dormant_idle && planned.iter().all(|p| ready_row(group, p, status).is_some())
}

/// What the host said about why it did not start: its status file, else its last error line.
fn startup_failure_detail(owner: &HostProcessState, container: &str, outcome: StartupFailure) -> Option<String> {
    let from_status = || {
        let text = crate::runtime_status::read_all_text_shared(&owner.status_file_path).ok()?;
        let status = container_status::parse(&text).ok()?;
        let ours = status.owner_pid == owner.process_id
            && eq_ignore_case(&status.container_uuid, container)
            && owner.process_creation_time_file_time_utc == Some(status.owner_start_file_time_utc);
        let reason = one_line(&status.recovery_reason).filter(|_| ours && status.recovery_required)?;
        Some(format!("FsHost status: container recoveryReason={reason}"))
    };
    let from_stderr = || {
        let stderr = owner.startup_stderr.as_ref().filter(|_| outcome == StartupFailure::Exited)?;
        one_line(&stderr.last_line()?).map(|line| format!("FsHost stderr: {line}"))
    };
    from_status().or_else(from_stderr)
}

/// Collapses whitespace and control characters and caps the length.
fn one_line(text: &str) -> Option<String> {
    let words: Vec<&str> = text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|word| !word.is_empty()).collect();
    let line: String = words.join(" ").chars().take(STARTUP_DETAIL_CHARS).collect();
    (!is_null_or_white_space(Some(&line))).then_some(line)
}
