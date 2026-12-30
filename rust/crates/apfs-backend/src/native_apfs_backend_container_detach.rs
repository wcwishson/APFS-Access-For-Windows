//! Ejecting the volumes of a container: `DetachContainerVolumeAsync`,
//! `SendContainerControlAsync`, `ContainContainerGroupAfterControlFailureAsync`,
//! `SettleContainerOwnerExitAsync`, `WaitForContainerMountVisibilityAsync` and
//! `IsContainerMountVisible`.
//!
//! Ejecting one volume of a shared container: while siblings stay attached, the owner detaches
//! just that volume and must prove (from its status file) that it drained exactly that target
//! while the siblings stay served; anything less quarantines and contains the owner. The last
//! volume stops the owner and reaps the group once every mount namespace is gone.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfs_model::models::UnmountResult;
use apfs_win::drives::MountNamespaceObservation;

use crate::apfs_container_status::{self, ContainerMountStatus, ContainerVolumeStatus};
use crate::cancel::CancelToken;
use crate::container_control_channel::{self, ContainerControlAction, ContainerControlResult};
use crate::error::Result;
use crate::native_apfs_backend::{build_completed_unmount_result, NativeApfsBackend};
use crate::native_apfs_backend_host::notify_shell_drive_removed;
use crate::state::{ContainerGroupHit, ContainerGroupMember, ContainerGroupState, HostProcessState, HostStopResult, IgnoreCaseKey};

fn refusal(mount_point: &str, error: String) -> Result<UnmountResult> {
    Ok(UnmountResult::new(false, mount_point, Some(error)))
}

fn observer_key(group: &ContainerGroupState) -> String {
    group.owner.tracked_mount_point.clone().unwrap_or_else(|| group.container_uuid.clone())
}

fn attached_members(group: &ContainerGroupState) -> Vec<ContainerGroupMember> {
    group.members.lock().unwrap_or_else(|p| p.into_inner()).values().filter(|m| m.attached).cloned().collect()
}

/// The detached volume row is fully quiesced: not served, no recovery, an empty drain whose
/// accepted, durable and cleanup sequence numbers agree.
pub(crate) fn is_quiesced(detached: &ContainerVolumeStatus) -> bool {
    let Some(drain) = &detached.drain else { return false };
    !detached.mounted
        && !detached.ready
        && !detached.writable
        && !detached.recovery_active
        && !detached.write_degraded
        && detached.recovery_reason.is_empty()
        && !drain.pending
        && drain.dirty_transactions == 0
        && drain.in_flight_callbacks == 0
        && !drain.shutdown_drain
        && drain.accepted == drain.durable
        && drain.durable == drain.cleanup
}

impl NativeApfsBackend {
    pub(crate) fn is_container_mount_visible(&self, mount_point: &str) -> bool {
        match &self.lifecycle_hooks.is_mount_visible {
            Some(visible) => crate::native_apfs_backend_host::guarded(|| visible(mount_point)).unwrap_or(true),
            None => self.is_drive_visible(mount_point),
        }
    }

    /// `WaitForContainerMountVisibilityAsync(mountPoint, expectedVisible, timeout, token)`:
    /// polls every 25 ms; "not visible" needs the namespace probed absent.
    pub(crate) fn wait_for_container_mount_visibility(
        &self,
        mount_point: &str,
        expected_visible: bool,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> Result<bool> {
        let matches = || {
            if expected_visible {
                self.is_container_mount_visible(mount_point)
            } else {
                self.probe_mount_namespace_for_cleanup(mount_point) == MountNamespaceObservation::Absent
            }
        };
        let started = Instant::now();
        while started.elapsed() < timeout {
            if matches() {
                return Ok(true);
            }
            cancel.sleep(Duration::from_millis(25))?;
        }
        Ok(matches())
    }

    /// `SendContainerControlAsync(group, member, action, token)`: a channel failure is a
    /// `ControlChannelFailed` result (diagnosed), and a detach must answer exactly `Detached`.
    pub(crate) fn send_container_control(
        &self,
        group: &ContainerGroupState,
        member: &ContainerGroupMember,
        action: ContainerControlAction,
        cancel: &CancelToken,
    ) -> Result<ContainerControlResult> {
        let owner = &group.owner;
        let (Some(path), Some(token)) = (
            owner.container_control_file_path.as_deref().filter(|p| !p.trim().is_empty()),
            owner.container_control_token.as_deref().filter(|t| !t.trim().is_empty()),
        ) else {
            return Ok(ContainerControlResult::new(false, "ControlEndpointUnavailable"));
        };
        let seconds = if matches!(action, ContainerControlAction::Attach | ContainerControlAction::Activate) {
            self.options.native_host_startup_timeout_seconds
        } else {
            self.options.native_host_stop_timeout_seconds
        };
        let timeout = Duration::from_secs(seconds.clamp(2, 60) as u64);
        let extras = (action == ContainerControlAction::Activate).then(|| {
            vec![member.mount_point.clone(), if member.requested_write { "W" } else { "R" }.to_string()]
        });
        match container_control_channel::send(path, token, action, member.object_id, timeout, cancel, extras.as_deref()) {
            Ok(result) if action == ContainerControlAction::Detach && result.success && result.code != "Detached" => {
                Ok(ContainerControlResult::new(false, "ControlResponseInvalid"))
            }
            Ok(result) => Ok(result),
            Err(error) if error.is_cancelled() => Err(error),
            Err(error) => {
                self.write_lifecycle_diagnostic(
                    "container-control-failed",
                    Some(&member.mount_point),
                    Some(owner),
                    Some(&error.to_string()),
                );
                Ok(ContainerControlResult::new(false, "ControlChannelFailed"))
            }
        }
    }

    /// `SettleContainerOwnerExitAsync(host, stopResult, token)`: a force-stopped owner can sit
    /// in PID termination limbo; give the exact exit proof a bounded 5 s to appear.
    pub(crate) fn settle_container_owner_exit(&self, host: &HostProcessState, mut stop_result: HostStopResult) -> HostStopResult {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let (exited, exit_code) = self.try_prove_host_exited(host);
            if exited {
                stop_result.process_exited = true;
                stop_result.exit_code = exit_code.or(stop_result.exit_code);
                return stop_result;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let (exited, exit_code) = self.try_prove_host_exited(host);
        if exited {
            stop_result.process_exited = true;
            stop_result.exit_code = exit_code.or(stop_result.exit_code);
        }
        stop_result
    }

    /// `ContainContainerGroupAfterControlFailureAsync(group, reason)`: quarantine, stop the
    /// owner, and reap only once its exit and every namespace's absence are proven.
    pub(crate) fn contain_container_group_after_control_failure(
        self: &Arc<Self>,
        group: &Arc<ContainerGroupState>,
        reason: &str,
    ) -> HostStopResult {
        self.poison_container_group_no_lock(group, reason);
        let mut stop_result = self.stop_host_process(&group.owner, &CancelToken::none());
        if !stop_result.process_exited {
            stop_result = self.settle_container_owner_exit(&group.owner, stop_result);
        }
        if stop_result.process_exited && self.are_container_mount_namespaces_absent(group) {
            let _sync = self.finalization_lock();
            self.reap_container_group_no_lock(group, "poisoned-owner-contained");
        } else {
            self.ensure_host_exit_observer(&observer_key(group), &group.owner);
        }
        stop_result
    }

    pub(crate) fn detach_container_volume(self: &Arc<Self>, hit: &ContainerGroupHit, cancel: &CancelToken) -> Result<UnmountResult> {
        let group = &hit.group;
        let mount_point = hit.mount_point.as_str();
        let member = group.members.lock().unwrap_or_else(|p| p.into_inner()).get(&IgnoreCaseKey::from(mount_point)).cloned();
        let Some(member) = member.filter(|m| m.attached) else {
            return refusal(mount_point, format!("Mount point '{mount_point}' is not mounted."));
        };

        if group.is_poisoned() {
            if self.try_prove_host_exited(&group.owner).0 && self.are_container_mount_namespaces_absent(group) {
                let _sync = self.finalization_lock();
                if self.reap_container_group_no_lock(group, "poisoned-owner-fully-absent-before-eject") {
                    return Ok(build_completed_unmount_result(mount_point, &self.capture_host_stop_result(&group.owner)));
                }
            }
            self.ensure_host_exit_observer(&observer_key(group), &group.owner);
            return refusal(
                mount_point,
                format!(
                    "Container owner is quarantined ({}); reservations remain until its process and every mount namespace are gone.",
                    group.poison_reason().unwrap_or("Unknown")
                ),
            );
        }

        if self.try_prove_host_exited(&group.owner).0 {
            self.poison_container_group_no_lock(group, "OwnerExitedBeforeEject");
            if self.are_container_mount_namespaces_absent(group) {
                let _sync = self.finalization_lock();
                if self.reap_container_group_no_lock(group, "owner-exited-before-eject") {
                    return Ok(build_completed_unmount_result(mount_point, &self.capture_host_stop_result(&group.owner)));
                }
            }
            self.ensure_host_exit_observer(&observer_key(group), &group.owner);
            return refusal(
                mount_point,
                "FsHost exited, but one or more container mount points remain visible; ownership is quarantined.".to_string(),
            );
        }

        if attached_members(group).len() > 1 {
            return self.detach_one_of_several(group, &member, cancel);
        }
        self.stop_last_container_volume(group, mount_point)
    }

    /// The sibling-safe branch: only this volume leaves; the owner keeps serving the others.
    fn detach_one_of_several(
        self: &Arc<Self>,
        group: &Arc<ContainerGroupState>,
        member: &ContainerGroupMember,
        cancel: &CancelToken,
    ) -> Result<UnmountResult> {
        let mount_point = member.mount_point.as_str();
        let control = self.send_container_control(group, member, ContainerControlAction::Detach, cancel)?;
        if !control.success {
            self.contain_container_group_after_control_failure(group, &format!("Detach:{}", control.code));
            return refusal(
                mount_point,
                format!(
                    "FsHost could not detach '{mount_point}' ({}); the shared owner was quarantined and contained.",
                    control.code
                ),
            );
        }

        let stop_timeout = Duration::from_secs(self.options.native_host_stop_timeout_seconds.clamp(1, 60) as u64);
        let removed = self.wait_for_container_mount_visibility(mount_point, false, stop_timeout, &CancelToken::none())?;
        if !removed || self.probe_mount_namespace_for_cleanup(mount_point) != MountNamespaceObservation::Absent {
            self.contain_container_group_after_control_failure(group, "Detach:ContainerDetachVisibilityTimeout");
            return refusal(
                mount_point,
                format!(
                    "Mount point '{mount_point}' remained visible after FsHost acknowledged detach; the shared owner was quarantined and contained."
                ),
            );
        }

        let namespace_absent = self.probe_mount_namespace_for_cleanup(mount_point) == MountNamespaceObservation::Absent;
        let read = || {
            let status = apfs_container_status::try_read(Some(group.status_file_path()), Some(&group.container_uuid), None);
            let detached = if status.is_known { single_volume(&status, member.object_id) } else { None };
            (status, detached)
        };
        let (mut status, mut detached) = read();
        let (mut proven, mut permanent) = self.is_detach_proven(group, member, namespace_absent, &status, detached.as_ref());
        if !proven && !permanent {
            let budget_ms = (i64::from(self.options.native_host_stop_timeout_seconds) * 100).clamp(350, 750) as u64;
            let deadline = Instant::now() + Duration::from_millis(budget_ms);
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(25));
                (status, detached) = read();
                (proven, permanent) = self.is_detach_proven(group, member, namespace_absent, &status, detached.as_ref());
                if proven || permanent {
                    break;
                }
            }
        }
        if !proven {
            self.contain_container_group_after_control_failure(group, "Detach:ContainerMemberDetachUnproven");
            return refusal(
                mount_point,
                format!(
                    "FsHost detach status did not prove the original owner, exact target, and cleared durability for '{mount_point}'; the shared owner was quarantined and contained."
                ),
            );
        }

        if let Some(entry) =
            group.members.lock().unwrap_or_else(|p| p.into_inner()).get_mut(&IgnoreCaseKey::from(mount_point))
        {
            entry.attached = false;
        }
        self.mounts.remove(mount_point);
        self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        notify_shell_drive_removed(mount_point);
        let mut result = UnmountResult::new(true, mount_point, None);
        result.mount_removed = true;
        result.host_ownership_released = false;
        result.pending_durability_cleared = true;
        result.container_member_detached = true;
        Ok(result)
    }

    /// `IsDetachProven(...)`: `(proven, permanentFailure)`. The same owner incarnation still
    /// holds the lease, the detached row is exactly this member and fully quiesced, and every
    /// other attached sibling is still mounted, ready, the same identity and visible.
    fn is_detach_proven(
        &self,
        group: &ContainerGroupState,
        member: &ContainerGroupMember,
        namespace_absent: bool,
        status: &ContainerMountStatus,
        detached: Option<&ContainerVolumeStatus>,
    ) -> (bool, bool) {
        let owner = &group.owner;
        let creation = owner.process_creation_time_file_time_utc.filter(|t| *t > 0);
        if group.is_poisoned()
            || owner.stop_requested_timestamp.load(Ordering::SeqCst) != 0
            || owner.process_id <= 0
            || creation.is_none()
            || self.try_prove_host_exited(owner).0
            || !namespace_absent
        {
            return (false, true);
        }
        if status.is_known
            && (!status.lease_held
                || status.recovery_required
                || status.owner_pid != owner.process_id
                || Some(status.owner_start_file_time_utc) != creation
                || member.recovery_identity.trim().is_empty())
        {
            return (false, true);
        }
        if detached.is_some_and(|row| row.recovery_identity != member.recovery_identity) {
            return (false, true);
        }
        let (true, Some(detached)) = (status.is_known, detached) else { return (false, false) };
        let sibling_proof_ok = attached_members(group).iter().any(|sibling| {
            sibling.object_id != member.object_id
                && status.volumes.iter().any(|row| {
                    row.object_id == sibling.object_id
                        && row.mounted
                        && row.ready
                        && row.recovery_identity == sibling.recovery_identity
                })
                && self.is_container_mount_visible(&sibling.mount_point)
        });
        (sibling_proof_ok && is_quiesced(detached), false)
    }

    /// The last attached volume: stop the shared owner gracefully, wait for the namespaces
    /// to go, then reap and remember the proven stop for every member.
    fn stop_last_container_volume(self: &Arc<Self>, group: &Arc<ContainerGroupState>, mount_point: &str) -> Result<UnmountResult> {
        // Once shutdown is signaled, finish the bounded ownership transition even if the
        // request is canceled (mirrors unmount).
        let mut stop_result = self.stop_mounted_host_process(&group.owner, &CancelToken::none());
        if !stop_result.process_exited {
            stop_result = self.settle_container_owner_exit(&group.owner, stop_result);
        }
        if !stop_result.process_exited {
            self.poison_container_group_no_lock(group, "LastVolumeOwnerStopUnproven");
            self.ensure_host_exit_observer(&observer_key(group), &group.owner);
            return refusal(mount_point, format!("FsHost for '{mount_point}' did not stop cleanly before timeout."));
        }

        let stop_timeout = Duration::from_secs(self.options.native_host_stop_timeout_seconds.clamp(1, 60) as u64);
        let unmounted = self.wait_for_drive_removal(mount_point, stop_timeout, &CancelToken::none());
        if !unmounted || !self.are_container_mount_namespaces_absent(group) {
            self.poison_container_group_no_lock(group, "LastVolumeMountNamespaceStillPresent");
            self.ensure_host_exit_observer(&observer_key(group), &group.owner);
            return refusal(
                mount_point,
                "One or more container mount points remained visible after FsHost stopped; ownership is quarantined until every namespace disappears."
                    .to_string(),
            );
        }

        // Remember the proven stop per member mount point so post-reap proof queries see the
        // completed release instead of "not mounted" (single-use, memory-only).
        let reaped = {
            let _sync = self.finalization_lock();
            self.reap_container_group_no_lock(group, "last-volume-ejected")
        };
        if !reaped {
            self.ensure_host_exit_observer(&observer_key(group), &group.owner);
            return Ok(build_completed_unmount_result(mount_point, &self.capture_host_stop_result(&group.owner)));
        }
        let stop_result = self.capture_host_stop_result(&group.owner);
        let members: Vec<String> =
            group.members.lock().unwrap_or_else(|p| p.into_inner()).keys().map(|key| key.0.clone()).collect();
        for member_mount_point in members {
            self.completed_host_stops.insert(&member_mount_point, stop_result);
        }
        notify_shell_drive_removed(mount_point);
        Ok(build_completed_unmount_result(mount_point, &stop_result))
    }
}

/// `status.Volumes.SingleOrDefault(v => v.ObjectId == objectId)`: a duplicate row is no row
/// (the 1.0.7 throws there; the caller treats an unreadable status as unproven).
fn single_volume(status: &ContainerMountStatus, object_id: u64) -> Option<ContainerVolumeStatus> {
    let mut rows = status.volumes.iter().filter(|row| row.object_id == object_id);
    let first = rows.next()?.clone();
    rows.next().is_none().then_some(first)
}

#[cfg(test)]
mod tests;
