//! Ejecting a drive: a container member detaches through its shared owner; a single-host
//! mount stops its FsHost gracefully (never forced), waits for the drive letter to go, and
//! only then releases the owner. Every refusal keeps ownership and says what to do next.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfs_model::models::UnmountResult;

use crate::cancel::CancelToken;
use crate::error::Result;
use crate::native_apfs_backend::{build_completed_unmount_result, NativeApfsBackend};
use crate::native_apfs_backend_host::{normalize_mount_point, notify_shell_drive_removed};

fn still_visible(mount_point: &str) -> String {
    format!(
        "Mount point '{mount_point}' remained visible after FsHost stopped. Close Explorer windows or files and try eject again."
    )
}

impl NativeApfsBackend {
    pub fn unmount(self: &Arc<Self>, mount_point: &str, cancel: &CancelToken) -> Result<UnmountResult> {
        cancel.check()?;
        if mount_point.trim().is_empty() {
            return Ok(UnmountResult::new(false, mount_point, Some("Mount point was not provided.".to_string())));
        }
        let normalized = normalize_mount_point(mount_point);
        let _gate = self.gate.acquire(cancel)?;
        self.cleanup_exited_hosts_no_lock();

        // Container sessions: per-volume eject through the shared owner; only the last
        // volume stops it.
        if let Some(hit) = self.find_container_group_by_mount_point(&normalized) {
            return self.detach_container_volume(&hit, &CancelToken::none());
        }

        let stop_timeout = self.get_lifecycle_shutdown_timeout();
        let Some(host) = self.hosts.get(&normalized) else {
            if let Some(completed) = self.completed_host_stops.get(&normalized) {
                let removed = !self.is_drive_visible(&normalized) || self.wait_for_drive_removal(&normalized, stop_timeout, cancel);
                if !removed {
                    return Ok(UnmountResult::new(false, normalized.clone(), Some(still_visible(&normalized))));
                }
                self.completed_host_stops.remove(&normalized);
                self.mounts.remove(&normalized);
                notify_shell_drive_removed(&normalized);
                return Ok(build_completed_unmount_result(&normalized, &completed));
            }
            if self.mounts.contains_key(&normalized) {
                if self.wait_for_drive_removal(&normalized, stop_timeout, cancel) {
                    self.mounts.remove(&normalized);
                    notify_shell_drive_removed(&normalized);
                    let mut result = UnmountResult::new(
                        false,
                        normalized.clone(),
                        Some("FsHost stopped, but its final write status was unavailable.".to_string()),
                    );
                    result.mount_removed = true;
                    return Ok(result);
                }
                return Ok(UnmountResult::new(false, normalized.clone(), Some(still_visible(&normalized))));
            }
            return Ok(UnmountResult::new(
                false,
                normalized.clone(),
                Some(format!("Mount point '{normalized}' is not mounted.")),
            ));
        };
        // Once shutdown is signaled, finish the bounded ownership transition even if the
        // request is canceled: abandoning it could drop the only reference to a live host.
        let mut stop_result = self.stop_mounted_host_process(&host, &CancelToken::none());
        let unmounted = stop_result.process_exited && self.wait_for_drive_removal(&normalized, stop_timeout, &CancelToken::none());
        if !unmounted {
            self.ensure_host_exit_observer(&normalized, &host);
            let error = if stop_result.process_exited {
                still_visible(&normalized)
            } else {
                format!("FsHost for '{normalized}' did not stop cleanly before timeout.")
            };
            return Ok(UnmountResult::new(false, normalized, Some(error)));
        }
        {
            let _sync = self.finalization_lock();
            if !self.is_host_exit_observer_owned_no_lock(&host) {
                let _ = self.try_finalize_proven_host_no_lock(&normalized, &host);
            }
            stop_result = self.capture_host_stop_result(&host);
        }
        if !stop_result.ownership_released {
            self.ensure_host_exit_observer(&normalized, &host);
            return Ok(build_completed_unmount_result(&normalized, &stop_result));
        }
        self.completed_host_stops.remove(&normalized);
        self.mounts.remove(&normalized);
        self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        notify_shell_drive_removed(&normalized);
        Ok(build_completed_unmount_result(&normalized, &stop_result))
    }

    /// `WaitForDriveRemovalAsync(mountPoint, timeout, token)`: looks every 25 ms.
    pub(crate) fn wait_for_drive_removal(&self, mount_point: &str, timeout: Duration, cancel: &CancelToken) -> bool {
        let started = Instant::now();
        while !cancel.is_cancelled() {
            if !self.is_drive_visible(mount_point) {
                return true;
            }
            if started.elapsed() >= timeout {
                return false;
            }
            if cancel.sleep(Duration::from_millis(25)).is_err() {
                return false;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests;
