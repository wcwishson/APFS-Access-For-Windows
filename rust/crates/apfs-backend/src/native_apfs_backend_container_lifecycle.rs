//! The life of a container group: one FsHost owner
//! serves every mounted volume of a container. These members decide when such an owner and
//! its mounts may be released (its exit is proven and every member's mount namespace is
//! gone), and otherwise poison the group so its mounts fall back to read-only while the exit
//! observer keeps trying .
//! The `_NoLock` members expect the caller to hold [`NativeApfsBackend::finalization_lock`].

use std::sync::atomic::Ordering;
use std::sync::Arc;

use apfs_model::models::{MountAccessMode, NativeWriteSafetyState};
use apfs_win::drives::MountNamespaceObservation;

use crate::native_apfs_backend::NativeApfsBackend;
use crate::state::{ContainerGroupHit, ContainerGroupState, HostProcessState};

/// The member mount points of `group` (`group.Members.Keys`).
fn member_mount_points(group: &ContainerGroupState) -> Vec<String> {
    group.members.lock().unwrap_or_else(|p| p.into_inner()).keys().map(|key| key.0.clone()).collect()
}

/// The observer key for a container owner: `Owner.TrackedMountPoint ?? ContainerUuid`.
fn owner_observer_mount_point(group: &ContainerGroupState) -> String {
    group.owner.tracked_mount_point.clone().unwrap_or_else(|| group.container_uuid.clone())
}

// Several members are called only by the mount/unmount groups that are still being ported.
#[allow(dead_code)]
impl NativeApfsBackend {
    pub(crate) fn are_container_mount_namespaces_absent(&self, group: &ContainerGroupState) -> bool {
        member_mount_points(group)
            .iter()
            .all(|mount_point| self.probe_mount_namespace_for_cleanup(mount_point) == MountNamespaceObservation::Absent)
    }

    /// `PoisonContainerGroup_NoLock(group, reason)`: the group stops accepting work and every
    /// member mount is shown read-only and not ready; the first poisoning is diagnosed.
    pub(crate) fn poison_container_group_no_lock(&self, group: &ContainerGroupState, reason: &str) {
        let was_poisoned = group.is_poisoned();
        group.poison(reason);
        let members = member_mount_points(group);
        let mut changed = false;
        for mount_point in &members {
            let Some(current) = self.mounts.get(mount_point) else { continue };
            if !current.mount_ready
                && current.access_mode == MountAccessMode::ReadOnly
                && current.write_backend == "Disabled"
                && current.host_process_creation_time_file_time_utc == 0
            {
                continue;
            }
            let mut fallback = current;
            fallback.mount_ready = false;
            fallback.access_mode = MountAccessMode::ReadOnly;
            fallback.write_backend = "Disabled".to_string();
            fallback.native_write_safety_state = NativeWriteSafetyState::ReadOnlyFallback;
            fallback.host_process_creation_time_file_time_utc = 0;
            self.mounts.insert(mount_point, fallback);
            changed = true;
        }
        if changed {
            self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        }
        if !was_poisoned {
            self.write_lifecycle_diagnostic(
                "container-owner-poisoned",
                members.first().map(String::as_str),
                Some(&group.owner),
                Some(reason),
            );
        }
    }

    /// `ReapContainerGroup_NoLock(group, reason)`: releases the owner and forgets the group and
    /// its member mounts, only once every member namespace is gone and cleanup is proven.
    pub(crate) fn reap_container_group_no_lock(&self, group: &Arc<ContainerGroupState>, reason: &str) -> bool {
        if !self.are_container_mount_namespaces_absent(group) || !self.cleanup_host_resources(&group.owner) {
            return false;
        }
        let _ = self.container_groups.remove_if(&group.container_uuid, |current| Arc::ptr_eq(current, group));
        let members = member_mount_points(group);
        for mount_point in &members {
            self.mounts.remove(mount_point);
        }
        let _ = self.cleanup_host_resources(&group.owner);
        if !group.manifest_path.trim().is_empty() {
            let _ = std::fs::remove_file(&group.manifest_path);
        }
        self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        self.write_lifecycle_diagnostic(
            "container-group-reaped",
            members.first().map(String::as_str),
            Some(&group.owner),
            Some(reason),
        );
        true
    }

    /// `TryReapExitedContainerGroupByOwner_NoLock(owner, out retryForNamespace)`:
    /// `(reaped, retry_for_namespace)` for the group `owner` serves, if any.
    pub(crate) fn try_reap_exited_container_group_by_owner_no_lock(&self, owner: &Arc<HostProcessState>) -> (bool, bool) {
        let Some(group) = self.container_groups.values().into_iter().find(|group| Arc::ptr_eq(&group.owner, owner)) else {
            return (false, false);
        };
        if !self.are_container_mount_namespaces_absent(&group) {
            self.poison_container_group_no_lock(&group, "OwnerExitedWithMountNamespace");
            return (false, true);
        }
        let reaped = self.reap_container_group_no_lock(&group, "owner-exit-proven-by-observer");
        (reaped, !reaped)
    }

    /// `ReapDrainedPoisonedContainerGroups_NoLock()`: reaps poisoned groups whose owner has
    /// exited and whose mounts are gone, keeping the stop result for each listed member.
    pub(crate) fn reap_drained_poisoned_container_groups_no_lock(&self) {
        for group in self.container_groups.values() {
            if !group.is_poisoned()
                || !self.try_prove_host_exited(&group.owner).0
                || !self.are_container_mount_namespaces_absent(&group)
            {
                continue;
            }
            let tracked: Vec<String> =
                member_mount_points(&group).into_iter().filter(|point| self.mounts.contains_key(point)).collect();
            if self.reap_container_group_no_lock(&group, "poisoned-owner-contained-cleanup") {
                let stop_result = self.capture_host_stop_result(&group.owner);
                for mount_point in &tracked {
                    self.completed_host_stops.insert(mount_point, stop_result);
                }
            }
        }
    }

    pub(crate) fn clear_container_owner_incarnation_no_lock(&self, group: &ContainerGroupState) {
        let mut changed = false;
        for mount_point in member_mount_points(group) {
            if let Some(mut current) = self.mounts.get(&mount_point) {
                if current.host_process_creation_time_file_time_utc != 0 {
                    current.host_process_creation_time_file_time_utc = 0;
                    self.mounts.insert(&mount_point, current);
                    changed = true;
                }
            }
        }
        if changed {
            self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// `FindContainerGroupByMountPoint(mountPoint)`: the group with an attached member there.
    pub(crate) fn find_container_group_by_mount_point(&self, mount_point: &str) -> Option<ContainerGroupHit> {
        self.container_groups.values().into_iter().find_map(|group| {
            let attached = group
                .members
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|(key, member)| apfs_win::ordinal::equals_ignore_case(&key.0, mount_point) && member.attached);
            attached.then(|| ContainerGroupHit { group: Arc::clone(&group), mount_point: mount_point.to_string() })
        })
    }

    pub(crate) fn is_container_group_mount_no_lock(&self, mount_point: &str) -> bool {
        self.find_container_group_by_mount_point(mount_point).is_some()
    }

    /// `TryGetLiveContainerGroup_NoLock(containerUuid, out group)`: the group still holding
    /// the container (possibly poisoned), or `None` once it could be reaped.
    pub(crate) fn try_get_live_container_group_no_lock(
        self: &Arc<Self>,
        container_uuid: &str,
    ) -> Option<Arc<ContainerGroupState>> {
        let candidate = self.container_groups.get(container_uuid)?;
        if candidate.is_poisoned() {
            if self.try_prove_host_exited(&candidate.owner).0
                && self.are_container_mount_namespaces_absent(&candidate)
                && self.reap_container_group_no_lock(&candidate, "poisoned-owner-and-namespace-absent")
            {
                return None;
            }
            return Some(candidate);
        }
        if self.try_prove_host_exited(&candidate.owner).0 {
            if self.are_container_mount_namespaces_absent(&candidate) {
                if !self.is_host_exit_observer_owned_no_lock(&candidate.owner)
                    && self.reap_container_group_no_lock(&candidate, "owner-exit-proven")
                {
                    return None;
                }
                self.poison_container_group_no_lock(&candidate, "OwnerTerminalProofUnproven");
            } else {
                self.poison_container_group_no_lock(&candidate, "OwnerExitedWithMountNamespace");
            }
            self.ensure_host_exit_observer(&owner_observer_mount_point(&candidate), &candidate.owner);
        }
        Some(candidate)
    }
}

#[cfg(test)]
mod tests;
