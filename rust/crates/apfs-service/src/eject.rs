//! Ejecting volumes, containers and drives, and the clean stop of everything when the service ends.

use std::time::{Duration, Instant};

use apfs_backend::CancelToken;
use apfs_ipc::constants::codes;
use apfs_ipc::messages::{ApfsControlTarget, ServiceStoppingPayload};
use apfs_ipc::selected_target;
use apfs_json::NetDateTime as DateTime;
use apfs_model::admission;
use apfs_model::models::{MountedVolumeState, UnmountResult};
use apfs_model::net::eq_ignore_case;

use crate::engine::{is_safe, key, label, refuse, Command, Engine, Outcome, Retired, UNPROVEN_UNMOUNT};

/// How long a mount program may take to end after its last volume left.
const EXIT_PROOF: Duration = Duration::from_secs(12);

/// What stopping the service left behind.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StopReport {
    pub remaining: Vec<String>,
    pub ownership_released: bool,
    pub durability_cleared: bool,
    pub message: String,
}

impl StopReport {
    pub fn is_clean(&self) -> bool {
        self.remaining.is_empty() && self.ownership_released && self.durability_cleared
    }

    pub fn announcement(&self) -> ServiceStoppingPayload {
        let completed = self.ownership_released && self.durability_cleared;
        ServiceStoppingPayload {
            timestamp_utc: DateTime::utc_now(),
            cleanup_completed: completed,
            remaining_mount_points: completed.then(Vec::new),
            host_ownership_released: self.ownership_released,
            pending_durability_cleared: self.durability_cleared,
            diagnostic: Some(self.message.clone()),
        }
    }
}

impl Engine {
    /// Ejects the exact volume; `None` when it is not mounted.
    pub(crate) fn eject_volume(&self, target: &ApfsControlTarget, cancel: &CancelToken) -> Outcome<Option<(MountedVolumeState, UnmountResult)>> {
        let _command = self.command(cancel)?;
        let mut mounts = self.mounts(cancel)?;
        mounts.retain(|m| selected_target::matches_mount(target, m));
        match mounts.len() {
            0 => return Ok(None),
            1 => {}
            _ => return refuse(codes::AMBIGUOUS_TARGET, "More than one mount matches the exact volume."),
        }
        let retired = self.retire(mounts);
        self.remember_ejects(&retired);
        Ok(retired.results.into_iter().next())
    }

    /// Ejects every mounted volume of one drive, or of one container on it, and waits until the
    /// mount programs that served them have ended.
    pub(crate) fn eject_group(&self, device: &str, container: Option<&str>, cancel: &CancelToken) -> Outcome<Retired> {
        self.eject_group_held(&self.command(cancel)?, device, container, cancel)
    }

    /// The same for someone who holds the gate for longer.
    pub(crate) fn eject_group_held(&self, _command: &Command, device: &str, container: Option<&str>, cancel: &CancelToken) -> Outcome<Retired> {
        let mut mounts = self.mounts(cancel)?;
        mounts.retain(|m| {
            m.device_id.as_deref().is_some_and(|d| eq_ignore_case(d, device))
                && (container.is_none() || admission::same_uuid(m.catalog_container_uuid.as_deref(), container))
        });
        let mut retired = self.retire(mounts);
        let deadline = Instant::now() + EXIT_PROOF;
        while !retired.all_safe() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            for (mount, result) in retired.results.iter_mut().filter(|(_, result)| !is_safe(result)) {
                if let Ok(again) = self.unmount(&mount.mount_point) {
                    if again.success || again.mount_removed {
                        *result = again;
                    }
                }
            }
        }
        self.remember_ejects(&retired);
        Ok(retired)
    }

    fn remember_ejects(&self, retired: &Retired) {
        let mut warnings = Vec::new();
        {
            let mut marks = self.marks();
            for (mount, result) in retired.results.iter().filter(|(_, r)| r.mount_removed) {
                let id = key(&mount.volume_id);
                warnings.push(if result.pending_durability_cleared {
                    format!("'{}' is safely ejected; use Mount to mount it again.", label(mount))
                } else {
                    marks.unsafe_ejected.insert(id.clone());
                    format!(
                        "'{}' eject was not completed safely because pending writes were not proven durable; use Restore Full Access to recover it before mounting it again.",
                        label(mount)
                    )
                });
                marks.ejected.insert(id);
            }
        }
        self.publish_after(warnings);
    }

    /// Unmounts everything for good. New commands are refused from the first moment on.
    pub fn shut_down(&self) -> StopReport {
        self.begin_stop();
        let limit = Duration::from_secs(self.options.native_host_stop_timeout_seconds.clamp(1, 60) as u64);
        let deadline = Instant::now() + limit;
        let gate = self.gate_within(limit);
        if gate.is_none() {
            return self.stop_report(false, format!("APFS shutdown cleanup did not complete within {} seconds.", limit.as_secs()));
        }
        let mut errors = Vec::new();
        let mut durable = true;
        loop {
            // A drive that is still being written to is waited for; only a failed stop is retried.
            let mounts = match self.mounts(&CancelToken::none()) {
                Ok(mounts) => mounts,
                Err(error) => return self.stop_report(false, format!("APFS shutdown cleanup failed: {error}")),
            };
            if mounts.is_empty() {
                break;
            }
            errors.clear();
            let mut results = Vec::new();
            for mount in mounts {
                match self.unmount(&mount.mount_point) {
                    Ok(result) => {
                        durable &= !result.mount_removed || result.pending_durability_cleared;
                        if !result.success {
                            errors.push(result.error.clone().unwrap_or_else(|| UNPROVEN_UNMOUNT.to_string()));
                        }
                        results.push(result);
                    }
                    Err(error) => errors.push(error.to_string()),
                }
            }
            if errors.is_empty() || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        self.stop_report(durable && errors.is_empty(), errors.join(" "))
    }

    fn stop_report(&self, clean: bool, message: String) -> StopReport {
        let remaining = match self.mounts(&CancelToken::none()) {
            Ok(mounts) => mounts.iter().map(label).collect(),
            Err(_) if clean => Vec::new(),
            Err(error) => vec![error.to_string()],
        };
        let mut message = message;
        if !remaining.is_empty() {
            message = format!("{message} Remaining mounts: {}.", remaining.join(", ")).trim().to_string();
        } else if message.is_empty() {
            message = "All APFS drives were safely ejected.".into();
        }
        let report = StopReport {
            ownership_released: clean && remaining.is_empty(),
            durability_cleared: clean && remaining.is_empty(),
            remaining,
            message,
        };
        if report.is_clean() {
            self.publish(&[], None);
        } else {
            self.publish_after(vec![report.message.clone()]);
        }
        report
    }
}
