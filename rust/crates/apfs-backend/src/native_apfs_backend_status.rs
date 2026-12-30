//! What is mounted right now. Every row is re-read from the FsHost that owns it; a status that is
//! missing, stale or from another process never counts as healthy.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use apfs_model::models::{ApfsVolumeSpaceObservation, MountAccessMode, MountedVolumeState, NativeWriteSafetyState};
use apfs_model::net::{eq_ignore_case, is_null_or_white_space};
use apfs_model::topology::ApfsSpaceAmount;

use crate::apfs_container_status::{self as container_status, ContainerMountStatus};
use crate::cancel::CancelToken;
use crate::container_runtime_diagnostics::ContainerRuntimeDiagnostics;
use crate::error::Result;
use crate::native_apfs_backend::NativeApfsBackend;
use crate::runtime_status::{derive_safety_state, is_write_backend_mode};
use crate::state::{ContainerGroupMember, ContainerGroupState};

impl NativeApfsBackend {
    /// The mounted volumes with their current state, ordered by drive letter.
    pub fn mount_states(self: &Arc<Self>, cancel: &CancelToken) -> Result<Vec<MountedVolumeState>> {
        cancel.check()?;
        let _gate = self.gate.acquire(cancel)?;
        self.cleanup_exited_hosts_no_lock();
        for group in self.container_groups.values() {
            self.refresh_container_group(&group);
        }
        let mut mounts = self.mounts.values();
        mounts.sort_by_key(|mounted| mounted.mount_point.to_uppercase());
        Ok(mounts)
    }

    fn refresh_container_group(self: &Arc<Self>, group: &Arc<ContainerGroupState>) {
        let exited = self.try_prove_host_exited(&group.owner).0;
        let watched = self.is_host_exit_observer_owned_no_lock(&group.owner);
        if group.is_poisoned() || group.owner.stop_requested_timestamp.load(Ordering::SeqCst) != 0 || exited || watched {
            self.clear_container_owner_incarnation_no_lock(group);
        }
        if group.is_poisoned() || exited {
            if exited && self.are_container_mount_namespaces_absent(group) {
                if !watched || group.is_poisoned() {
                    let _sync = self.finalization_lock();
                    self.reap_container_group_no_lock(group, "owner-exit-proven-during-refresh");
                }
                return;
            }
            self.poison_container_group_no_lock(group, "OwnerExitedWithMountNamespace");
            let watch_point = group.owner.tracked_mount_point.as_deref().unwrap_or(&group.container_uuid);
            self.ensure_host_exit_observer(watch_point, &group.owner);
        } else if !watched {
            let status = container_status::try_read(Some(group.status_file_path()), Some(&group.container_uuid), None);
            self.refresh_group_mounts(group, &status);
        }
    }

    /// Applies one owner status to every mount the owner serves.
    pub(crate) fn refresh_group_mounts(&self, group: &ContainerGroupState, status: &ContainerMountStatus) {
        let members: Vec<ContainerGroupMember> = group.members.lock().unwrap_or_else(|p| p.into_inner()).values().cloned().collect();
        let mut changed = false;
        for member in members {
            let Some(current) = self.mounts.get(&member.mount_point) else { continue };
            let next = self.project_mount(group, &member, &current, status);
            if next != current {
                if let (Some(device), Some(name)) = (&next.device_id, next.volume_name.as_ref().filter(|_| next.volume_name != current.volume_name)) {
                    self.note_volume_name(device, &next.volume_id, name);
                }
                self.mounts.insert(&member.mount_point, next);
                changed = true;
            }
        }
        if changed {
            self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn project_mount(
        &self,
        group: &ContainerGroupState,
        member: &ContainerGroupMember,
        current: &MountedVolumeState,
        status: &ContainerMountStatus,
    ) -> MountedVolumeState {
        let known = status.is_known;
        let row = status.volumes.iter().find(|row| known && row.object_id == member.object_id);
        let ready = row.is_some_and(|row| row.mounted && row.ready);
        let birth = group.owner.process_creation_time_file_time_utc.filter(|birth| *birth > 0);
        let exact_owner = known
            && status.lease_held
            && ready
            && member.attached
            && !group.is_poisoned()
            && group.owner.stop_requested_timestamp.load(Ordering::SeqCst) == 0
            && status.owner_pid == group.owner.process_id
            && birth == Some(status.owner_start_file_time_utc)
            && row.is_some_and(|row| row.recovery_identity == member.recovery_identity);
        let recovery_active = status.recovery_required || row.is_some_and(|row| row.recovery_active);
        let degraded = row.is_some_and(|row| row.write_degraded);
        let write_enabled = known
            && status.lease_held
            && member.requested_write
            && group.write_capable
            && !recovery_active
            && !degraded
            && row.is_some_and(|row| row.writable);
        let access_mode = if write_enabled { MountAccessMode::ReadWrite } else { MountAccessMode::ReadOnly };
        let write_backend = if write_enabled { self.write_backend_name() } else { "Disabled".to_string() };
        let native = is_write_backend_mode(Some(&self.options.write_backend_mode), "Native");
        let runtime = ContainerRuntimeDiagnostics::project(
            native,
            known,
            status.lease_held,
            ready,
            write_enabled,
            recovery_active,
            degraded,
            status.checkpoint_xid,
        );
        let mut safety =
            derive_safety_state(access_mode, &write_backend, runtime.readiness, recovery_active, NativeWriteSafetyState::ReadOnlyFallback);
        if safety == NativeWriteSafetyState::PilotReadWrite && eq_ignore_case(&self.options.write_rollout_channel, "Enabled") {
            safety = NativeWriteSafetyState::StableReadWrite;
        }
        let recovery_reason = match row.map(|row| &row.recovery_reason) {
            Some(reason) if !is_null_or_white_space(Some(reason)) => Some(reason.clone()),
            _ if status.recovery_required => Some(status.recovery_reason.clone()),
            _ if known => None,
            _ => status.unknown_reason.clone(),
        };
        let next = MountedVolumeState {
            volume_name: row.and_then(|row| row.name.clone()).or(current.volume_name.clone()),
            mount_ready: ready,
            host_process_id: if known { status.owner_pid } else { current.host_process_id },
            host_process_creation_time_file_time_utc: if exact_owner { birth.unwrap_or(0) } else { 0 },
            access_mode,
            recovery_active,
            recovery_reason,
            write_backend,
            native_write_safety_state: safety,
            commit_model: runtime.commit_model,
            native_write_readiness: runtime.readiness,
            native_write_engine_state: runtime.engine_state,
            native_write_validation_state: runtime.validation_state,
            last_commit_xid: known.then_some(status.checkpoint_xid),
            catalog_space: match (current.catalog_space.clone(), row.and_then(|row| row.space)) {
                (Some(seen), Some((used, limit))) => Some(space_now(seen, used, limit)),
                (seen, _) => seen,
            },
            ..current.clone()
        };
        ContainerRuntimeDiagnostics::apply_watermarks(&next, known, row)
    }
}

/// What the drive was seen to hold when it was read, with the present figures of one volume.
fn space_now(mut space: ApfsVolumeSpaceObservation, used: u64, limit: u64) -> ApfsVolumeSpaceObservation {
    let unit = space.container_total.bytes.checked_div(space.container_total.blocks).unwrap_or(0).max(1);
    let amount = |bytes: u64| ApfsSpaceAmount { blocks: bytes / unit, bytes };
    space.container_free = amount((space.container_free.bytes + space.volume.allocated.bytes).saturating_sub(used));
    space.volume.allocated = amount(used);
    space.volume.quota = (limit > 0).then(|| amount(limit));
    space
}
