//! Starting FsHost: which device and offset a volume lives on, and the one launch every mount
//! uses (a container owner driven by a manifest). The older one-volume-per-process launch is not
//! carried over: it re-planned the whole save on every write callback.

use std::sync::Arc;

use apfs_model::image_repair;
use apfs_model::models::{MountAccessMode, VolumeInfo};
use apfs_model::net::Guid;
use apfs_model::topology;
use apfs_model::volume_topology;
use apfs_win::launch::HostStartInfo;
use apfs_win::ordinal::equals_ignore_case;

use crate::apfs_container_manifest::WrittenContainerManifest;
use crate::cancel::CancelToken;
use crate::error::{Error, Result};
use apfs_win::sentinels::{new_guid_n, HostLifetimeSentinel, HostStartupGate};
use crate::native_apfs_backend::NativeApfsBackend;
use crate::container_control_channel;
use crate::native_apfs_backend_host::delete_file_best_effort;
use crate::native_apfs_volume_management::require_clear_root;
use crate::native_ordinary_image_ownership::{self as ownership, RetainedLaunch};
use crate::native_recovery_storage;
use crate::state::{DiscoveredDevice, HostProcessInit, HostProcessState, VolumeMountTarget};

/// `TrySplitLegacyVolumeId(volumeId)`: `device|name` with both halves non-empty.
pub fn try_split_legacy_volume_id(volume_id: &str) -> Option<(&str, &str)> {
    if volume_id.trim().is_empty() {
        return None;
    }
    let separator = volume_id.find('|')?;
    if separator < 1 || separator >= volume_id.len() - 1 {
        return None;
    }
    Some((&volume_id[..separator], &volume_id[separator + 1..]))
}

/// The FsHost command line under construction (`ProcessStartInfo.ArgumentList`).
struct Arguments<'a>(&'a mut Vec<String>);

impl Arguments<'_> {
    fn add(&mut self, value: impl Into<String>) {
        self.0.push(value.into());
    }

    fn pair(&mut self, flag: &str, value: impl Into<String>) {
        self.add(flag);
        self.add(value);
    }

    fn flag_bool(&mut self, flag: &str, value: bool) {
        self.pair(flag, if value { "true" } else { "false" });
    }
}

/// Everything start-up owns before the host state exists; dropped (disposed) on early failure.
#[derive(Default)]
struct StartResources {
    lifetime_sentinel: Option<Arc<HostLifetimeSentinel>>,
    ordinary_image_launch: Option<Arc<RetainedLaunch>>,
    ordinary_image_discovery: Option<DiscoveredDevice>,
}

/// The sidecar files one owner process is started with.
struct OwnerFiles<'a> {
    lifetime: &'a str,
    status: &'a str,
    control: &'a str,
}

impl StartResources {
    /// `CleanupHostResources` for a start that never created a process: release the leases,
    /// then delete the start's sidecar files and container control endpoint.
    fn dispose(&self, files: &[&str], control_file: &str) {
        if let Some(sentinel) = &self.lifetime_sentinel {
            sentinel.dispose();
        }
        if let Some(launch) = &self.ordinary_image_launch {
            launch.dispose();
        }
        for file in files {
            delete_file_best_effort(file);
        }
        container_control_channel::cleanup_endpoint(Some(control_file));
    }
}

impl NativeApfsBackend {
    pub(crate) fn resolve_mount_target(&self, volume: &VolumeInfo) -> Result<VolumeMountTarget> {
        if let Some(image) = &volume.registered_image {
            return Ok(VolumeMountTarget {
                device_path: image.image_path.clone(),
                device_offset_bytes: image.store_offset,
                recovery_identity: None,
                volume_object_id: Some(image.volume_object_id),
                container_uuid_hex: Some(Guid::parse(&image.container_uuid)?.to_n()),
                store_id: None,
                partition_id: None,
            });
        }
        // A metadata-only recovery diagnostic row is not a mount candidate.
        if volume.native_volume_path.is_none() {
            return Ok(VolumeMountTarget {
                device_path: volume.device_id.clone(),
                device_offset_bytes: 0,
                recovery_identity: None,
                volume_object_id: None,
                container_uuid_hex: None,
                store_id: None,
                partition_id: None,
            });
        }
        if let Some(direct) = self.mount_targets_by_volume_id.get(&volume.volume_id) {
            if equals_ignore_case(&direct.device_path, &volume.device_id) {
                return Ok(direct);
            }
        }
        if let Some((device_id, _)) = try_split_legacy_volume_id(&volume.volume_id) {
            if equals_ignore_case(&volume.device_id, device_id) {
                if let Some(canonical) = self.try_resolve_canonical_volume_id(Some(&volume.volume_id)) {
                    if let Some(translated) = self.mount_targets_by_volume_id.get(&canonical) {
                        if equals_ignore_case(&translated.device_path, device_id) {
                            return Ok(translated);
                        }
                    }
                }
            }
        }
        Err(Error::invalid_operation(format!(
            "No authoritative mount target was discovered for volume '{}'.",
            volume.volume_id
        )))
    }

    /// `TryResolveCanonicalVolumeId(volumeId)`: canonical ids pass through; a legacy
    /// `device|name` id translates only on exactly one cached match.
    pub(crate) fn try_resolve_canonical_volume_id(&self, volume_id: Option<&str>) -> Option<String> {
        let volume_id = volume_id.filter(|v| !v.trim().is_empty())?;
        if topology::try_parse_volume_id(Some(volume_id)).is_some() {
            return Some(volume_id.to_string());
        }
        let (device_id, volume_name) = try_split_legacy_volume_id(volume_id)?;
        let mut found: Option<String> = None;
        for (_, cached) in self.volume_cache.snapshot() {
            if !equals_ignore_case(&cached.device_id, device_id) || !equals_ignore_case(&cached.volume_name, volume_name) {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(cached.volume_id.clone());
        }
        found
    }

    /// `ResolvePhysicalWritePermission(volume).Options.NativeWriteAllowRawPhysicalDevices`.
    fn allows_raw_host_startup(&self, volume: &VolumeInfo) -> bool {
        match &self.physical_write_permissions {
            Some(permissions) => permissions.resolve(&self.options, volume).0.native_write_allow_raw_physical_devices,
            None => self.options.native_write_allow_raw_physical_devices,
        }
    }

    /// `ValidateLaunchNamespaceWitness(target)`: the image file is local and the namespace
    /// material verifies.
    fn validate_launch_namespace_witness(target: &VolumeMountTarget) -> Result<()> {
        let image = volume_topology::local_path(Some(&target.device_path));
        if image {
            apfs_win::paths::validate_local_file(&target.device_path)?;
        }
        native_recovery_storage::build_verified_namespace_material(
            target.partition_id.as_deref(),
            target.container_uuid_hex.as_deref(),
            target.volume_object_id,
            target.recovery_identity.as_deref(),
            image && target.device_offset_bytes == 0,
        )?;
        Ok(())
    }

    fn ensure_launch_namespace_witness(&self, target: &VolumeMountTarget) -> Result<()> {
        Self::validate_launch_namespace_witness(target)?;
        let partitionless = volume_topology::local_path(Some(&target.device_path)) && target.device_offset_bytes == 0;
        let root = self
            .options
            .management_journal_root
            .as_deref()
            .ok_or_else(|| Error::io("ManagementJournalRoot is not configured."))?;
        native_recovery_storage::ensure_namespace_witness(
            root,
            target.partition_id.as_deref(),
            target.container_uuid_hex.as_deref(),
            target.volume_object_id,
            target.recovery_identity.as_deref(),
            partitionless,
        )
    }

    /// Starts the one FsHost that serves every volume of a container. `volumes` lines up with
    /// `manifest.volumes`. On failure no process exists and nothing is left behind.
    pub(crate) fn start_container_owner(
        &self,
        manifest: &WrittenContainerManifest,
        volumes: &[VolumeInfo],
        write: bool,
        cancel: &CancelToken,
    ) -> Result<Arc<HostProcessState>> {
        let scratch = std::env::temp_dir().join("ApfsAccess");
        let file = |leaf: &str, extension: &str| -> Result<String> {
            let directory = scratch.join(leaf);
            std::fs::create_dir_all(&directory)?;
            let name = format!("container_{}_{}.{extension}", manifest.container_uuid, new_guid_n());
            Ok(directory.join(name).to_string_lossy().into_owned())
        };
        let lifetime = file("container-signals", "alive")?;
        let status = file("container-status", "status.json")?;
        let control = file("container-control", "control")?;
        let gate = HostStartupGate::create(&scratch.join("container-signals").to_string_lossy())?;
        let mut owned = StartResources::default();
        let paths = OwnerFiles { lifetime: &lifetime, status: &status, control: &control };
        self.launch_container_owner(manifest, volumes, write, &gate, &paths, &mut owned, cancel).inspect_err(|_| {
            owned.dispose(&[&lifetime, &status, gate.file_path()], &control);
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_container_owner(
        &self,
        manifest: &WrittenContainerManifest,
        volumes: &[VolumeInfo],
        write: bool,
        gate: &HostStartupGate,
        files: &OwnerFiles<'_>,
        owned: &mut StartResources,
        cancel: &CancelToken,
    ) -> Result<Arc<HostProcessState>> {
        let device = manifest.device.as_str();
        let offset = manifest.device_offset_bytes.to_string();
        let image = volume_topology::local_path(Some(device));
        let journal_root = self.options.management_journal_root.as_deref();
        if write {
            require_clear_root(journal_root)?;
        } else if image {
            image_repair::require_no_pending(journal_root)?;
        }

        owned.lifetime_sentinel = Some(Arc::new(HostLifetimeSentinel::create(files.lifetime)?));
        let fs_host = self
            .native_fs_host_path
            .clone()
            .ok_or_else(|| Error::invalid_operation("The native FsHost path is not configured."))?;
        let mut start = HostStartInfo::new(fs_host.clone());
        start.create_no_window = true;
        start.working_directory = std::path::Path::new(&fs_host)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(apfs_win::tool_location::app_base_directory);

        let mut list = Vec::new();
        let mut args = Arguments(&mut list);
        args.pair("--container-manifest", manifest.manifest_path.as_str());
        args.pair("--container-manifest-sha256", manifest.manifest_sha256.as_str());
        self.bind_ordinary_image(device, &offset, volumes, write && image, &mut start, owned)?;
        let token = container_control_channel::create_token();
        args.pair("--container-control-file", files.control);
        args.pair("--container-control-token", token.as_str());
        if write {
            self.append_read_write_arguments(&mut args);
            let raw = manifest
                .volumes
                .iter()
                .zip(volumes)
                .any(|(row, volume)| row.initially_active && row.requested_write && self.allows_raw_host_startup(volume));
            if raw || self.options.native_write_allow_raw_physical_devices {
                args.add("--allow-raw-physical-write");
            }
        } else {
            args.add("--readonly");
        }
        args.pair("--lifetime-file", files.lifetime);
        args.pair("--parent-pid", std::process::id().to_string());
        args.pair("--startup-gate-file", gate.file_path());
        args.pair("--startup-gate-token", gate.authorization_token());
        args.pair("--status-file", files.status);
        start.argument_list = list;

        if write {
            self.bind_recovery_namespaces(manifest, volumes)?;
        }
        cancel.check()?;
        // Nothing below this line can fail: once a process exists its owner record exists too.
        let launch = self.platform.launcher.start_with_credential(&start, gate, None)?;
        let active: Vec<_> = manifest.volumes.iter().filter(|v| v.initially_active).map(|v| v.mount_point.clone()).collect();
        Ok(Arc::new(HostProcessState::new(
            Arc::new(launch.process),
            launch.guardian.map(Arc::new),
            owned.lifetime_sentinel.clone(),
            files.lifetime.to_string(),
            gate.file_path().to_string(),
            files.status.to_string(),
            if write { MountAccessMode::ReadWrite } else { MountAccessMode::ReadOnly },
            Some(self.options.write_backend_mode.clone()),
            HostProcessInit {
                tracked_mount_point: active.first().cloned(),
                container_control_file_path: Some(files.control.to_string()),
                container_control_token: Some(token),
                container_uuid: Some(manifest.container_uuid.clone()),
                container_manifest_path: Some(manifest.manifest_path.clone()),
                original_mount_points: active,
                startup_stderr: launch.startup_stderr.map(Arc::new),
                ordinary_image_launch: owned.ordinary_image_launch.clone(),
                ordinary_image_discovery: owned.ordinary_image_discovery.clone(),
                ..HostProcessInit::default()
            },
        )))
    }

    /// Ties an image file to this launch: a writer records its ownership; a reader of an image
    /// this app already manages must match the recorded one.
    #[allow(clippy::too_many_arguments)]
    fn bind_ordinary_image(
        &self,
        device: &str,
        offset: &str,
        volumes: &[VolumeInfo],
        write: bool,
        start: &mut HostStartInfo,
        owned: &mut StartResources,
    ) -> Result<()> {
        let registered = self.ordinary_image_registrations.iter().any(|r| equals_ignore_case(&r.destination_image, device));
        if !write && !registered {
            return Ok(());
        }
        let root = self
            .options
            .management_journal_root
            .as_deref()
            .ok_or_else(|| Error::io("ManagementJournalRoot is not configured."))?;
        let record = if write {
            ownership::capture_launch(&mut start.environment, root, device, offset, volumes)?
        } else {
            ownership::read(root, device, offset)?
        };
        let launch = Arc::new(RetainedLaunch::new(record, offset)?);
        owned.ordinary_image_launch = Some(Arc::clone(&launch));
        owned.ordinary_image_discovery = self.device_discovery_cache.get(device).map(|entry| entry.device);
        if registered {
            self.require_ordinary_image_launch_configuration(&launch, device)?;
        }
        Ok(())
    }

    /// A writable owner opens the recovery journals of its read-only siblings too, so every
    /// volume's journal location is verified first, then all of them are recorded.
    fn bind_recovery_namespaces(&self, manifest: &WrittenContainerManifest, volumes: &[VolumeInfo]) -> Result<()> {
        let mut targets = Vec::with_capacity(volumes.len());
        for (row, volume) in manifest.volumes.iter().zip(volumes) {
            let target = self.resolve_mount_target(volume)?;
            if target.recovery_identity != row.recovery_identity
                || target.device_path != manifest.device
                || target.device_offset_bytes != manifest.device_offset_bytes
                || target.container_uuid_hex.as_deref() != Some(row.container_uuid.as_str())
                || target.volume_object_id != Some(row.object_id)
            {
                return Err(Error::io("VolumeManagementNamespaceLaunchTargetChanged"));
            }
            Self::validate_launch_namespace_witness(&target)?;
            targets.push(target);
        }
        targets.iter().try_for_each(|target| self.ensure_launch_namespace_witness(target))
    }

    /// The write policy half of the FsHost command line.
    fn append_read_write_arguments(&self, args: &mut Arguments<'_>) {
        let o = &self.options;
        args.add("--readwrite");
        args.pair("--write-safety-level", o.write_safety_level.as_str());
        args.pair("--write-backend", o.write_backend_mode.as_str());
        args.pair("--write-commit-timeout", o.write_commit_timeout_seconds.max(1).to_string());
        args.pair("--write-max-dirty-transactions", o.native_write_max_dirty_transactions.max(1).to_string());
        args.pair("--write-recovery-policy", o.native_write_recovery_policy.as_str());
        args.pair("--write-crash-replay-mode", o.native_write_crash_replay_mode.as_str());
        args.flag_bool("--write-integrity-check-on-mount", o.native_write_integrity_check_on_mount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_volume_ids_match_the_csharp_shapes() {
        assert_eq!(try_split_legacy_volume_id(r"\\.\PhysicalDrive2|Alpha"), Some((r"\\.\PhysicalDrive2", "Alpha")));
        assert_eq!(try_split_legacy_volume_id("|Alpha"), None);
        assert_eq!(try_split_legacy_volume_id("dev|"), None);
    }
}
