//! Finding devices and volumes, and the retained owners of ordinary images.
//!
//! Observer-primary: when the packaged (or overridden) observer is present, one validated snapshot
//! is the source of every row; the on-disk GPT / superblock reads in [`apfs_device_layout`] only
//! add device offsets and partition GUIDs. A raw device whose snapshot fails yields no rows; an
//! image falls back to the legacy rows. The Fusion two-store path is not ported (product cut).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use apfs_model::write_gate::PHYSICAL_BACKUP_READ_ONLY;
use apfs_model::capabilities::{self, ApfsCapabilityDecision, REASON_BESIDE_ENCRYPTED, REASON_LOCKED_ENCRYPTED};
use apfs_model::models::{ApfsDiscoveryTopology, MountAccessMode, MountedVolumeState, NativeWriteReadiness, VolumeInfo};
use apfs_model::options::ServiceHostOptions;
use apfs_model::topology::{self, ApfsObserverEvidence, ApfsTopologySnapshot};
use apfs_model::volume_topology;
use apfs_win::ordinal::equals_ignore_case;
use apfs_win::tool_runner::ToolRunError;

use crate::apfs_device_layout::{
    build_device_display_name, build_native_volume_path, create_volume_id, discover_legacy_volumes, file_name,
    is_raw_physical_device_path, try_get_discovery_fingerprint,
};
use crate::cancel::CancelToken;
use crate::error::{Error, Result};
use crate::native_apfs_backend::{build_recovery_identity_from_components, NativeApfsBackend};
use crate::native_apfs_observer::{self as observer, CatalogAttachment, DISCOVERY_PROFILE};
use crate::native_ordinary_image_ownership::RetainedLaunch;
use crate::runtime_status::is_write_backend_mode;
use crate::state::{DiscoveredDevice, DiscoveredVolume, DiscoveryCacheEntry, HostProcessState, IgnoreCaseKey, LegacyDiscoveredVolume, VolumeMountTarget};

const ENCRYPTED_WRITE_UNSUPPORTED: &str = "Encrypted APFS write path is not supported in this release.";
const WRITE_BACKEND_DISABLED: &str =
    "Write backend is disabled (set Service.WriteBackendMode=Overlay or Native for experimental write-path testing).";
const UNVERIFIED_OBSERVER_SOURCE: &str = "Observer source identity could not be verified.";

/// How an observer run failed: `Propagate` is the 1.0.7 `OperationCanceledException` /
/// `ObserverCleanupException` that escapes discovery; `Failed` becomes the observer error text.
enum ObserverFault {
    Propagate(Error),
    Failed(Error),
}

fn distinct_non_blank(values: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    values.iter().filter(|v| !v.trim().is_empty() && seen.insert(IgnoreCaseKey::from(v.as_str()))).cloned().collect()
}

fn lower(value: &str) -> String {
    value.to_ascii_lowercase()
}

impl NativeApfsBackend {
    /// `DiscoverDevice(deviceId, authoritative, token)`: a retained ordinary-image owner
    /// reports its launch inventory (the offline observer must not reopen an active source);
    /// every other device is scanned.
    pub(crate) fn discover_device(
        &self,
        device_id: &str,
        authoritative: bool,
        cancel: &CancelToken,
    ) -> Result<Option<DiscoveredDevice>> {
        if !self.ordinary_image_registrations.iter().any(|r| equals_ignore_case(&r.destination_image, device_id)) {
            return self.discover_unowned_device(device_id, authoritative, cancel);
        }
        // Serialize this registered image's observation with owner publication.
        let _gate = self.gate.acquire(cancel)?;
        let Some(owner) = self.get_retained_ordinary_image_owner_no_lock(device_id)? else {
            return self.discover_unowned_device(device_id, authoritative, cancel);
        };
        self.require_ordinary_image_registration_no_lock(&owner, device_id)?;
        owner.ordinary_image_discovery.clone().map(Some).ok_or_else(|| Error::io("OrdinaryImageRetainedInventoryUnproved"))
    }

    /// `DiscoverUnownedDevice(deviceId, authoritative, token)`: cached while the device fingerprint
    /// is unchanged, unless the caller asked for an authoritative scan.
    fn discover_unowned_device(&self, device_id: &str, authoritative: bool, cancel: &CancelToken) -> Result<Option<DiscoveredDevice>> {
        cancel.check()?;
        if device_id.trim().is_empty() {
            return Ok(None);
        }
        if self.reserved.contains_key(device_id) {
            return Ok(self.known_inventory.get(device_id));
        }
        if let Some(in_use) = self.inventory_in_use(device_id) {
            return Ok(Some(in_use));
        }
        let Some(fingerprint) = try_get_discovery_fingerprint(device_id) else {
            self.device_discovery_cache.remove(device_id);
            return self.discover_device_without_cache(device_id, cancel);
        };
        cancel.check()?;
        if !authoritative {
            if let Some(cached) = self.device_discovery_cache.get(device_id).filter(|c| c.fingerprint == fingerprint) {
                return Ok(Some(cached.device));
            }
        }
        let Some(discovered) = self.scan_device(device_id, cancel)? else { return Ok(None) };
        self.device_discovery_cache.insert(device_id, DiscoveryCacheEntry { fingerprint, device: discovered.clone() });
        self.cache_discovered_volumes(&discovered.volumes, device_id, discovered.topology.as_ref());
        Ok(Some(discovered))
    }

    fn discover_device_without_cache(&self, device_id: &str, cancel: &CancelToken) -> Result<Option<DiscoveredDevice>> {
        let Some(discovered) = self.scan_device(device_id, cancel)? else { return Ok(None) };
        self.cache_discovered_volumes(&discovered.volumes, device_id, discovered.topology.as_ref());
        Ok(Some(discovered))
    }

    /// The scan both 1.0.7 paths share: one observation, or the device forgotten when it holds nothing.
    fn scan_device(&self, device_id: &str, cancel: &CancelToken) -> Result<Option<DiscoveredDevice>> {
        self.device_discovery_cache.remove(device_id);
        self.device_discovery_scan_count.fetch_add(1, Ordering::SeqCst);
        let (volumes, topology) = self.discover_volumes(device_id, cancel)?;
        cancel.check()?;
        if volumes.is_empty() && topology.is_none() {
            self.device_discovery_cache.remove(device_id);
            // A volume was mounted while the drive was read, and its mount program keeps others out.
            if let Some(in_use) = self.inventory_in_use(device_id) {
                self.discovery_diagnostics.remove(device_id);
                return Ok(Some(in_use));
            }
            self.remove_cached_volumes_for_device(device_id);
            return Ok(None);
        }
        let display_name = if is_raw_physical_device_path(device_id) {
            build_device_display_name(device_id)
        } else {
            format!("APFS Image ({})", file_name(device_id))
        };
        let device = DiscoveredDevice { device_id: device_id.into(), display_name, volumes, topology };
        self.known_inventory.insert(device_id, device.clone());
        Ok(Some(device))
    }

    /// Leaves a drive to another program: it is not opened again until [`Self::release`], and is
    /// shown as it was last seen. An observation that is under way ends first.
    pub fn reserve(&self, device_id: &str, cancel: &CancelToken) -> Result<()> {
        self.probe(cancel, |_| {
            self.reserved.insert(device_id, ());
            Ok(())
        })
    }

    pub fn release(&self, device_id: &str) {
        self.device_discovery_cache.remove(device_id);
        self.reserved.remove(device_id);
    }

    pub fn is_reserved(&self, device_id: &str) -> bool {
        self.reserved.contains_key(device_id)
    }

    /// A mounted drive is not read again, so the new name of a volume is noted here.
    pub(crate) fn note_volume_name(&self, device_id: &str, volume_id: &str, name: &str) {
        let Some(mut device) = self.known_inventory.get(device_id) else { return };
        for volume in &mut device.volumes {
            if volume.catalog.as_ref().is_some_and(|c| c.catalog_volume_id == volume_id) {
                volume.volume_name = name.into();
            }
        }
        for volume in device.topology.iter_mut().flat_map(|t| &mut t.snapshot.volumes).filter(|v| v.id == volume_id) {
            volume.name = name.into();
        }
        self.known_inventory.insert(device_id, device);
        self.renamings.fetch_add(1, Ordering::SeqCst);
    }

    /// Shows the new name at once; the mount program reports it a moment later.
    pub fn renamed(&self, device_id: &str, volume_id: &str, name: &str) {
        let _gate = self.gate.acquire(&CancelToken::none());
        self.new_names.insert(volume_id, (name.into(), std::time::Instant::now()));
        self.note_volume_name(device_id, volume_id, name);
        for mount in self.mounts.values().into_iter().filter(|mount| mount.volume_id == volume_id) {
            self.mounts.insert(&mount.mount_point.clone(), MountedVolumeState { volume_name: Some(name.into()), ..mount });
            self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The name of a volume when its mount program reports this one, unless that report is older than
    /// the name the volume was given here.
    pub(crate) fn name_after_report(&self, volume_id: &str, reported: &str) -> String {
        const REPORTED_BY_THEN: std::time::Duration = std::time::Duration::from_secs(5);
        match self.new_names.get(volume_id) {
            Some((name, since)) if name != reported && since.elapsed() < REPORTED_BY_THEN => name,
            Some(_) => {
                self.new_names.remove(volume_id);
                reported.into()
            }
            None => reported.into(),
        }
    }

    /// A drive with a mounted volume is not read again: its owner has it open and is changing it.
    fn inventory_in_use(&self, device_id: &str) -> Option<DiscoveredDevice> {
        let owned = self.container_groups.snapshot().iter().any(|(_, group)| equals_ignore_case(&group.device_path, device_id));
        self.known_inventory.get(device_id).filter(|_| owned)
    }

    fn discover_volumes(
        &self,
        device_id: &str,
        cancel: &CancelToken,
    ) -> Result<(Vec<DiscoveredVolume>, Option<ApfsDiscoveryTopology>)> {
        let generation = self.topology_discovery_generation.fetch_add(1, Ordering::SeqCst) + 1;
        if !self.is_observer_available() {
            return Ok((self.build_legacy_discovered_volumes(device_id), None));
        }
        match self.run_observer_evidence(device_id, DISCOVERY_PROFILE, cancel) {
            Ok(evidence) => {
                let Some(topology) = bind_discovery_topology(device_id, generation, &evidence) else {
                    // Valid JSON from an unrelated source cannot become this device's legacy rows
                    // merely because its topology could not be bound.
                    self.record_discovery_failure(device_id, UNVERIFIED_OBSERVER_SOURCE);
                    return Ok((Vec::new(), None));
                };
                self.discovery_diagnostics.remove(device_id);
                let volumes = self.build_snapshot_discovered_volumes(device_id, &topology.snapshot);
                Ok((volumes, Some(topology)))
            }
            Err(ObserverFault::Propagate(error)) => Err(error),
            Err(ObserverFault::Failed(error)) if is_raw_physical_device_path(device_id) => {
                self.record_discovery_failure(
                    device_id,
                    &format!(
                        "Observer snapshot unavailable for raw device '{device_id}' ({}); failing closed with an empty volume list (no legacy fallback on raw physical media).",
                        error.message()
                    ),
                );
                Ok((Vec::new(), None))
            }
            Err(ObserverFault::Failed(_)) => {
                self.discovery_diagnostics.remove(device_id);
                Ok((self.build_legacy_discovered_volumes(device_id), None))
            }
        }
    }

    /// `RecordDiscoveryFailure(deviceId, diagnostic)`: kept in memory, and the first of a run of
    /// identical failures is written to disk.
    fn record_discovery_failure(&self, device_id: &str, diagnostic: &str) {
        let unchanged = self.discovery_diagnostics.get(device_id).is_some_and(|previous| previous == diagnostic);
        self.discovery_diagnostics.insert(device_id, diagnostic.to_string());
        if unchanged {
            return;
        }
        let slug = observer::build_device_slug(device_id).unwrap_or_else(|_| "device".into());
        self.write_lifecycle_diagnostic(
            &format!("observer-discovery-failed-{slug}"),
            None,
            None,
            Some(&format!("device='{device_id}', profile='{DISCOVERY_PROFILE}': {diagnostic}")),
        );
    }

    fn is_observer_available(&self) -> bool {
        self.native_observer_path().is_some_and(|path| !path.trim().is_empty() && std::path::Path::new(path).is_file())
    }

    /// `IsObserverEvidencePackaged()`: trust comes only from the resolved path; an override only
    /// selects which binary runs and never grants trust.
    fn is_observer_evidence_packaged(&self) -> bool {
        observer::is_packaged_observer_path(self.native_observer_path(), Some(&apfs_win::tool_location::app_base_directory()))
    }

    fn build_legacy_discovered_volumes(&self, device_id: &str) -> Vec<DiscoveredVolume> {
        let legacy = discover_legacy_volumes(device_id);
        let names: Vec<String> = legacy.iter().map(|v| v.volume_name.clone()).collect();
        let attachments = observer::resolve_catalog_attachments(&names, None, self.is_observer_evidence_packaged());
        legacy.iter().zip(attachments).map(|(volume, catalog)| build_discovered_volume(device_id, volume, catalog)).collect()
    }

    /// `BuildSnapshotDiscoveredVolumes(deviceId, snapshot)`: one row per snapshot volume, sized and
    /// keyed from the snapshot; legacy reads supply only the device offset and partition GUID.
    fn build_snapshot_discovered_volumes(&self, device_id: &str, snapshot: &ApfsTopologySnapshot) -> Vec<DiscoveredVolume> {
        let mut legacy_by_container: HashMap<String, LegacyDiscoveredVolume> = HashMap::new();
        for legacy in discover_legacy_volumes(device_id) {
            if let Some(uuid) = legacy.container_header.container_uuid.as_deref().filter(|u| !u.trim().is_empty()) {
                legacy_by_container.entry(lower(uuid)).or_insert(legacy);
            }
        }
        let mut name_counts: HashMap<IgnoreCaseKey, usize> = HashMap::new();
        for volume in snapshot.volumes.iter().filter(|v| !v.name.trim().is_empty()) {
            *name_counts.entry(IgnoreCaseKey::from(volume.name.as_str())).or_default() += 1;
        }
        let volumes_by_id: HashMap<&str, &topology::ApfsVolumeRecord> =
            snapshot.volumes.iter().filter(|v| !v.id.trim().is_empty()).map(|v| (v.id.as_str(), v)).collect();
        let packaged = self.is_observer_evidence_packaged();
        let raw = is_raw_physical_device_path(device_id);
        let mut rows = Vec::with_capacity(snapshot.volumes.len());
        for container in &snapshot.containers {
            let affordance = legacy_by_container.get(&lower(&container.uuid));
            // The snapshot links volumes to containers, not stores: attribute the single store
            // (and its partition) only when the container has exactly one.
            let store_id = (container.store_ids.len() == 1).then(|| container.store_ids[0].clone());
            let partition_id = store_id.as_deref().and_then(|id| {
                snapshot.stores.iter().find(|s| s.id == id).map(|s| s.partition_id.clone()).filter(|p| !p.trim().is_empty())
            });
            // The mount program checks all volumes of a container and cannot look into an encrypted one.
            let is_mountable = !container.volume_ids.iter().filter_map(|id| volumes_by_id.get(id.as_str())).any(|v| v.locked);
            for volume_id in &container.volume_ids {
                let Some(volume) = volumes_by_id.get(volume_id.as_str()).filter(|_| !volume_id.trim().is_empty()) else {
                    continue;
                };
                let Some((_, object_id)) = topology::try_parse_volume_id(Some(&volume.id)).filter(|(_, oid)| *oid != 0) else {
                    continue;
                };
                let mut capped = observer::apply_observer_provenance_cap(capabilities::evaluate(volume, container), packaged);
                if !is_mountable && !volume.locked {
                    capped.decision = ApfsCapabilityDecision::Unsupported;
                    capped.reasons = vec![REASON_BESIDE_ENCRYPTED.into()];
                    capped.auto_mount_allowed = false;
                }
                let catalog = CatalogAttachment {
                    volume_object_id: object_id,
                    container_uuid_hex: Some(container.uuid.clone()),
                    catalog_volume_id: volume.id.clone(),
                    decision: capped.decision,
                    reasons: capped.reasons,
                    auto_mount_allowed: capped.auto_mount_allowed,
                    space: observer::observe_volume_space(container, volume),
                };
                let recovery_identity = build_recovery_identity_from_components(
                    affordance.and_then(|a| a.partition_unique_guid),
                    Some(&container.uuid),
                    Some(object_id),
                    affordance.map_or(!raw, |a| a.allow_partitionless_identity),
                );
                let duplicated = name_counts.get(&IgnoreCaseKey::from(volume.name.as_str())).is_some_and(|&n| n > 1);
                let native_volume_path = if duplicated {
                    build_native_volume_path(device_id, &format!("{}_{object_id}", volume.name))
                } else {
                    build_native_volume_path(device_id, &volume.name)
                };
                rows.push(DiscoveredVolume {
                    volume_name: volume.name.clone(),
                    is_encrypted: volume.locked || volume.encryption_mode != "none",
                    write_incompatibilities: Vec::new(),
                    write_unsupported_features: Vec::new(),
                    native_volume_path,
                    mount_target: VolumeMountTarget {
                        device_path: device_id.into(),
                        device_offset_bytes: affordance.map_or(0, |a| a.device_offset_bytes),
                        recovery_identity,
                        volume_object_id: Some(object_id),
                        container_uuid_hex: Some(container.uuid.clone()),
                        store_id: store_id.clone(),
                        partition_id: partition_id.clone(),
                    },
                    catalog: Some(catalog),
                    catalog_volume_uuid: Some(volume.uuid.clone()).filter(|u| !u.is_empty()),
                });
            }
        }
        rows
    }

    fn cache_discovered_volumes(&self, volumes: &[DiscoveredVolume], device_id: &str, topology: Option<&ApfsDiscoveryTopology>) {
        let mut ids = HashSet::new();
        for discovered in volumes {
            let volume = self.create_discovered_volume_info(device_id, discovered, topology);
            ids.insert(volume.volume_id.clone());
            // Container index for canonical routing of uncached ids.
            if let Some(container) = volume.catalog_container_uuid.as_deref().filter(|c| !c.trim().is_empty()) {
                self.container_device_index.insert(container, device_id.to_string());
            }
            self.volume_cache.insert(&volume.volume_id.clone(), volume);
        }
        self.remove_stale_volume_cache_entries(device_id, &ids);
    }

    fn remove_cached_volumes_for_device(&self, device_id: &str) {
        self.remove_stale_volume_cache_entries(device_id, &HashSet::new());
    }

    /// `RemoveStaleVolumeCacheEntries(deviceId, currentVolumeIds)`: by cached device, not id syntax.
    fn remove_stale_volume_cache_entries(&self, device_id: &str, current: &HashSet<String>) {
        if let Some(permissions) = &self.physical_write_permissions {
            permissions.retain_discovery(device_id, current);
        }
        let current: HashSet<IgnoreCaseKey> = current.iter().map(|id| IgnoreCaseKey::from(id.as_str())).collect();
        for (key, cached) in self.volume_cache.snapshot() {
            if !equals_ignore_case(&cached.device_id, device_id) || current.contains(&IgnoreCaseKey::from(key.as_str())) {
                continue;
            }
            self.volume_cache.remove(&key);
            self.mount_targets_by_volume_id.remove(&key);
        }
    }

    /// The observer run behind `TryDiscoverTopologySnapshot` / `RunObserverEvidenceOrThrow`.
    fn run_observer_evidence(&self, device_id: &str, profile: &str, cancel: &CancelToken) -> std::result::Result<ApfsObserverEvidence, ObserverFault> {
        use ObserverFault::{Failed, Propagate};
        let observer_path = self.native_observer_path().filter(|p| !p.trim().is_empty() && std::path::Path::new(p).is_file());
        let Some(observer_path) = observer_path else {
            return Err(Failed(Error::invalid_operation(format!(
                "No native APFS observer is available for discovery target '{device_id}'."
            ))));
        };
        let slug = observer::build_device_slug(device_id).map_err(Failed)?;
        let arguments = observer::build_observer_arguments(device_id, profile, &slug).map_err(Failed)?;
        let result = match self.platform.tools.run(observer_path, &arguments, cancel) {
            Ok(result) => result,
            Err(error @ (ToolRunError::Canceled(_) | ToolRunError::Cleanup { .. })) => return Err(Propagate(error.into())),
            Err(error) => return Err(Failed(error.into())),
        };
        cancel.check().map_err(|c| Propagate(c.into()))?;
        if result.exit_code != 0 {
            return Err(Failed(Error::invalid_operation(format!(
                "ApfsObserver.exe failed with exit code {} for '{device_id}': {}",
                result.exit_code,
                result.stderr.trim()
            ))));
        }
        if result.stdout.trim().is_empty() {
            return Err(Failed(Error::invalid_operation(format!(
                "ApfsObserver.exe returned empty evidence for '{device_id}': {}",
                result.stderr.trim()
            ))));
        }
        observer::parse_and_validate_evidence(&result.stdout).map_err(|error| {
            if error.is_invalid_operation() {
                Failed(error)
            } else {
                Failed(Error::invalid_operation(format!(
                    "ApfsObserver.exe emitted malformed evidence for '{device_id}': {}",
                    error.message()
                )))
            }
        })
    }

    /// `CreateDiscoveredVolumeInfo(deviceId, discoveredVolume, topology)`: the published row. The
    /// canonical catalog id is the routing key; legacy rows keep `device|name`.
    pub(crate) fn create_discovered_volume_info(
        &self,
        device_id: &str,
        discovered: &DiscoveredVolume,
        topology: Option<&ApfsDiscoveryTopology>,
    ) -> VolumeInfo {
        let write_backend = self.options.write_backend_mode.trim();
        let incompatibilities = distinct_non_blank(&discovered.write_incompatibilities);
        let unsupported = distinct_non_blank(&discovered.write_unsupported_features);
        let catalog = discovered.catalog.as_ref();
        let catalog_allows_write = catalog.is_none_or(|c| c.decision == ApfsCapabilityDecision::Writable);
        let catalog_blocks_write = catalog.is_some() && !catalog_allows_write;
        let is_encrypted = discovered.is_encrypted
            || catalog.is_some_and(|c| {
                c.decision == ApfsCapabilityDecision::Locked && c.reasons.iter().any(|r| r == REASON_LOCKED_ENCRYPTED)
            });
        let native = is_write_backend_mode(Some(write_backend), "Native");
        let supports_write = self.options.enable_native_write
            && catalog_allows_write
            && !is_encrypted
            && incompatibilities.is_empty()
            && (is_write_backend_mode(Some(write_backend), "Overlay") || native);
        let readiness = match (supports_write, native) {
            (false, _) => NativeWriteReadiness::Unavailable,
            (true, true) => NativeWriteReadiness::BootstrapReady,
            (true, false) => NativeWriteReadiness::MutationReady,
        };
        let volume_id = catalog.map_or_else(|| create_volume_id(device_id, &discovered.volume_name), |c| c.catalog_volume_id.clone());
        self.mount_targets_by_volume_id.insert(&volume_id, discovered.mount_target.clone());

        let write_block_reason = if let Some(c) = catalog.filter(|_| catalog_blocks_write) {
            Some(format!("Observer catalog decision '{:?}' disallows write ({}).", c.decision, c.reasons.join(", ")))
        } else if is_encrypted {
            Some(ENCRYPTED_WRITE_UNSUPPORTED.into())
        } else if !incompatibilities.is_empty() {
            Some(incompatibilities.join(" "))
        } else if supports_write {
            None
        } else {
            Some(WRITE_BACKEND_DISABLED.into())
        };
        let mut volume = VolumeInfo::new(volume_id, device_id, discovered.volume_name.clone(), supports_write);
        volume.is_encrypted = is_encrypted;
        volume.supports_explorer_mount = !is_encrypted;
        volume.native_volume_path = Some(discovered.native_volume_path.clone());
        volume.supports_native_write = supports_write;
        volume.write_block_reason = write_block_reason;
        volume.write_incompatibilities = Some(incompatibilities);
        volume.write_unsupported_features = Some(unsupported);
        volume.native_write_readiness = readiness;
        volume.recovery_identity = discovered.mount_target.recovery_identity.clone();
        volume.catalog_volume_id = catalog.map(|c| c.catalog_volume_id.clone());
        volume.catalog_container_uuid = catalog.and_then(|c| c.container_uuid_hex.clone());
        volume.catalog_volume_object_id = catalog.map(|c| c.volume_object_id);
        volume.catalog_decision = catalog.map(|c| c.decision);
        volume.catalog_reasons = catalog.map(|c| c.reasons.clone());
        volume.catalog_auto_mount_allowed = catalog.map(|c| c.auto_mount_allowed);
        volume.catalog_volume_uuid = discovered.catalog_volume_uuid.clone();
        volume.catalog_space = catalog.and_then(|c| c.space.clone());

        let unmasked = refuse_physical_backup_write(volume);
        if let Some(permissions) = &self.physical_write_permissions {
            permissions.observe(&unmasked, topology);
        }
        self.apply_native_source_admission(unmasked, true)
    }

    /// `ApplyNativeSourceAdmission(volume, discovery)`: native-backend rows on an unverified source
    /// are published read-only with the reason.
    pub(crate) fn apply_native_source_admission(&self, volume: VolumeInfo, discovery: bool) -> VolumeInfo {
        if volume.native_write_admission_block_reason.as_deref() == Some(PHYSICAL_BACKUP_READ_ONLY)
            || !is_write_backend_mode(Some(&self.options.write_backend_mode), "Native")
        {
            return volume;
        }
        let (options, admitted) = match &self.physical_write_permissions {
            Some(permissions) if discovery => permissions.resolve_for_discovery(&self.options, &volume),
            Some(permissions) => permissions.resolve(&self.options, &volume),
            None => (std::borrow::Cow::Borrowed(&self.options), std::borrow::Cow::Borrowed(&volume)),
        };
        let admitted = admitted.into_owned();
        match self.source_admission_reason(&admitted.device_id, &options) {
            None => admitted,
            Some(reason) => VolumeInfo {
                supports_read_write: false,
                supports_native_write: false,
                native_write_readiness: NativeWriteReadiness::Unavailable,
                write_block_reason: Some(reason.clone()),
                native_write_admission_block_reason: Some(reason),
                ..admitted
            },
        }
    }

    /// `GetSourceAdmissionReason(device, options)`.
    pub(crate) fn source_admission_reason(&self, device: &str, options: &ServiceHostOptions) -> Option<String> {
        match &self.lifecycle_hooks.source_admission {
            Some(probe) => probe(device, options),
            None => crate::native_write_source_admission::get_block_reason(device, Some(options)),
        }
    }

    /// The exact-incarnation proof both retained-owner lookups require.
    fn is_live_exact_owner(&self, owner: &HostProcessState) -> bool {
        let Some(creation) = owner.process_creation_time_file_time_utc.filter(|&c| c > 0) else { return false };
        owner.process_id > 0
            && self.try_probe_exact_process_handle_exit(&owner.process) == Some(false)
            && self.try_probe_process_creation_time(owner.process_id) == Some(creation)
    }

    fn get_retained_ordinary_image_owner_no_lock(&self, image: &str) -> Result<Option<Arc<HostProcessState>>> {
        const UNPROVED: &str = "OrdinaryImageRetainedOwnerUnproved";
        let groups: Vec<_> = self.container_groups.values().into_iter().filter(|g| equals_ignore_case(&g.device_path, image)).collect();
        if groups.iter().any(|g| g.is_poisoned()) {
            return Err(Error::io(UNPROVED));
        }
        let matches = |host: &HostProcessState| {
            host.ordinary_image_launch.as_ref().is_some_and(|launch| equals_ignore_case(launch.record().image(), image))
        };
        if self.retained_startup_hosts.values().iter().any(|h| matches(h)) {
            return Err(Error::io(UNPROVED));
        }
        let mut owners: Vec<Arc<HostProcessState>> = Vec::new();
        let candidates = groups.iter().map(|g| Arc::clone(&g.owner)).chain(self.hosts.values().into_iter().filter(|h| matches(h)));
        for host in candidates {
            if !owners.iter().any(|o| Arc::ptr_eq(o, &host)) {
                owners.push(host);
            }
        }
        let owner = match owners.len() {
            0 => return Ok(None),
            1 => owners.remove(0),
            _ => return Err(Error::io("OrdinaryImageRetainedOwnerAmbiguous")),
        };
        if owner.ordinary_image_launch.is_none() || !self.is_live_exact_owner(&owner) {
            return Err(Error::io(UNPROVED));
        }
        Ok(Some(owner))
    }

    fn require_ordinary_image_registration_no_lock(&self, owner: &Arc<HostProcessState>, image: &str) -> Result<()> {
        let launch = owner.ordinary_image_launch.as_ref().ok_or_else(|| Error::io("OrdinaryImageRetainedOwnerUnproved"))?;
        self.require_ordinary_image_launch_configuration(launch, image)?;
        if !owner.ordinary_image_discovery.as_ref().is_some_and(|d| equals_ignore_case(&d.device_id, image)) {
            return Err(Error::io("OrdinaryImageRetainedInventoryUnproved"));
        }
        if owner.requested_access_mode != MountAccessMode::ReadWrite {
            return Ok(());
        }
        for group in self.container_groups.values().into_iter().filter(|g| Arc::ptr_eq(&g.owner, owner)) {
            let members = group.members.lock().unwrap_or_else(|e| e.into_inner());
            for member in members.values() {
                let oid = member.object_id.to_string();
                let bound = launch.record().launch_bindings().iter().any(|b| {
                    b.container_uuid() == group.container_uuid && b.oid() == oid && b.recovery_identity() == member.recovery_identity
                });
                if !bound {
                    return Err(Error::io("OrdinaryImageRetainedLaunchBindingChanged"));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn require_ordinary_image_launch_configuration(&self, launch: &RetainedLaunch, image: &str) -> Result<()> {
        self.require_ordinary_image_registrations_configuration()?;
        let registrations: Vec<_> =
            self.options.ordinary_management_images.iter().filter(|r| equals_ignore_case(&r.destination_image, image)).collect();
        let [registration] = registrations.as_slice() else {
            return Err(Error::io("OrdinaryImageRetainedRegistrationChanged"));
        };
        let (root, spool, recovery) = self.ordinary_image_roots()?;
        launch.require_registration(registration, &root, &spool, &recovery)
    }

    fn require_ordinary_image_registrations_configuration(&self) -> Result<()> {
        if self.ordinary_image_registrations != self.options.ordinary_management_images {
            return Err(Error::io("OrdinaryImageRetainedRegistrationChanged"));
        }
        Ok(())
    }

    /// The management root and the explicit spool and recovery roots, checked in 1.0.7 order.
    fn ordinary_image_roots(&self) -> Result<(String, String, String)> {
        let root = self
            .options
            .management_journal_root
            .clone()
            .ok_or_else(|| Error::io("Fresh ordinary image registration requires a stable management root."))?;
        let spool = crate::env::get("APFSACCESS_SPOOL_ROOT").ok_or_else(|| Error::io("Explicit stable spool root is required."))?;
        let recovery =
            crate::env::get("APFSACCESS_RECOVERY_ROOT").ok_or_else(|| Error::io("Explicit stable recovery root is required."))?;
        Ok((root, spool, recovery))
    }

    /// `EnsureOrdinaryImageRegistrations(token)`: each registered destination is a fresh copy or
    /// still matches its retained owner's launch.
    pub(crate) fn ensure_ordinary_image_registrations(&self, cancel: &CancelToken) -> Result<()> {
        self.require_ordinary_image_registrations_configuration()?;
        if self.ordinary_image_registrations.is_empty() {
            return Ok(());
        }
        let (root, spool, recovery) = self.ordinary_image_roots()?;
        let _gate = self.gate.acquire(cancel)?;
        for registration in &self.options.ordinary_management_images {
            cancel.check()?;
            match self.get_retained_ordinary_image_owner_no_lock(&registration.destination_image)? {
                None => crate::native_ordinary_image_ownership::register_fresh_copy(registration, &root, &spool, &recovery)?,
                Some(owner) => self.require_ordinary_image_registration_no_lock(&owner, &registration.destination_image)?,
            }
        }
        Ok(())
    }
}

/// `BuildDiscoveredVolume(deviceId, legacy, catalog)`: the recovery identity uses the attached
/// catalog volume OID, else the first-observed one, and only from trusted container metadata.
/// Time Machine volumes on a real drive open read-only.
fn refuse_physical_backup_write(volume: VolumeInfo) -> VolumeInfo {
    let backup_only = volume.catalog_reasons.as_deref().is_some_and(|r| r.len() == 1 && r[0] == "special-role:backup");
    if volume_topology::local_path(Some(&volume.device_id))
        || volume.catalog_decision != Some(ApfsCapabilityDecision::Readable)
        || !backup_only
    {
        return volume;
    }
    VolumeInfo {
        supports_read_write: false,
        supports_native_write: false,
        native_write_readiness: NativeWriteReadiness::Unavailable,
        write_block_reason: Some(PHYSICAL_BACKUP_READ_ONLY.into()),
        native_write_admission_block_reason: Some(PHYSICAL_BACKUP_READ_ONLY.into()),
        ..volume
    }
}

fn build_discovered_volume(device_id: &str, legacy: &LegacyDiscoveredVolume, catalog: Option<CatalogAttachment>) -> DiscoveredVolume {
    let header = &legacy.container_header;
    let recovery_identity = header.identity_metadata_trusted.then(|| {
        build_recovery_identity_from_components(
            legacy.partition_unique_guid,
            header.container_uuid.as_deref(),
            catalog.as_ref().map(|c| c.volume_object_id).or(header.first_volume_object_id),
            legacy.allow_partitionless_identity,
        )
    });
    DiscoveredVolume {
        volume_name: legacy.volume_name.clone(),
        is_encrypted: false,
        write_incompatibilities: Vec::new(),
        write_unsupported_features: Vec::new(),
        native_volume_path: build_native_volume_path(device_id, &legacy.volume_name),
        mount_target: VolumeMountTarget {
            recovery_identity: recovery_identity.flatten(),
            volume_object_id: catalog.as_ref().map(|c| c.volume_object_id),
            container_uuid_hex: catalog.as_ref().and_then(|c| c.container_uuid_hex.clone()),
            ..VolumeMountTarget::legacy(device_id, legacy.device_offset_bytes, None)
        },
        catalog,
        catalog_volume_uuid: None,
    }
}

/// `BindDiscoveryTopology(deviceId, generation, evidence)`: only an authenticated single-source
/// invocation of this exact device binds; a guessed path, label or unrelated disk does not.
pub(crate) fn bind_discovery_topology(device_id: &str, generation: i64, evidence: &ApfsObserverEvidence) -> Option<ApfsDiscoveryTopology> {
    let snapshot = evidence.topology.as_ref()?;
    let source = evidence.source.as_ref()?;
    let slug = observer::build_device_slug(device_id).ok()?;
    let [disk] = snapshot.disks.as_slice() else { return None };
    if !equals_ignore_case(&source.path, device_id)
        || !evidence.secondary_sources.as_ref().is_some_and(Vec::is_empty)
        || topology::build_disk_id(&slug).ok()? != disk.id
        || !equals_ignore_case(&disk.device_identifier, device_id)
    {
        return None;
    }
    // Only a single partitionless store on this sole authenticated source has a proven raw disk
    // edge; other partitionless layouts keep an unknown parent.
    let raw_store = snapshot.partitions.is_empty() && snapshot.stores.len() == 1 && snapshot.stores[0].partition_id.is_empty();
    let mut bound = snapshot.clone();
    for store in &mut bound.stores {
        store.disk_id = raw_store.then(|| disk.id.clone());
    }
    Some(ApfsDiscoveryTopology { generation, device_id: device_id.into(), disk_ids: vec![disk.id.clone()], snapshot: bound })
}

#[cfg(test)]
mod tests;
