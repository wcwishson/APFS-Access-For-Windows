//! After a drive disappeared for a moment (a loose cable, a sleeping disk), its mount program
//! keeps the volume readable but no longer writes. Once the same drive is back for good, the
//! volumes are ejected and mounted again read-write, which replays what was accepted before.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfs_backend::{CancelToken, Result};
use apfs_ipc::constants::{commands, modes};
use apfs_ipc::messages::ApfsControlTarget;
use apfs_ipc::selected_target;
use apfs_json::NetDateTime as DateTime;
use apfs_model::models::{DeviceInventory, MountAccessMode, MountedVolumeState};
use apfs_model::net::{eq_ignore_case, Guid};

use crate::commands::Request;
use crate::engine::same_owner;
use crate::Service;

pub(crate) const POLL: Duration = Duration::from_secs(3);
const ATTEMPTS: u32 = 3;

struct Watch {
    since: Instant,
    not_before: Instant,
    attempts: u32,
}

#[derive(Default)]
pub(crate) struct Recovery(HashMap<String, Watch>);

/// The drive went away and everything accepted before had reached it.
fn is_clean_loss(mount: &MountedVolumeState) -> bool {
    mount.recovery_active
        && mount.recovery_reason.as_deref() == Some("PhysicalDeviceUnavailable")
        && mount.access_mode == MountAccessMode::ReadOnly
        && mount.dirty_transaction_count == 0
        && !mount.runtime_mutation_pending
        && !mount.shutdown_drain_active
        && mount.in_flight_mutation_callbacks == 0
        && mount.wal_accepted_sequence == mount.wal_apfs_durable_sequence
}

/// The connected volume of a mount, found by its lasting identity.
fn target(mount: &MountedVolumeState, devices: &[DeviceInventory]) -> Option<ApfsControlTarget> {
    let identity = mount.recovery_identity.as_deref().filter(|id| !id.trim().is_empty())?;
    let mut found = devices.iter().flat_map(|d| d.volumes.iter().map(move |v| (d, v))).filter(|(d, v)| {
        v.recovery_identity.as_deref() == Some(identity)
            && mount.device_id.as_deref().is_some_and(|id| eq_ignore_case(id, &d.device.device_id))
    });
    match (found.next(), found.next()) {
        (Some((device, volume)), None) => selected_target::create(device, volume).ok(),
        _ => None,
    }
}

impl Recovery {
    /// Looks once; repairs at most one mount program.
    pub fn look(&mut self, service: &Arc<Service>, cancel: &CancelToken) -> Result<()> {
        let engine = &service.engine;
        let mounts = engine.mounts(cancel)?;
        let mut lost: Vec<Vec<MountedVolumeState>> = Vec::new();
        for mount in &mounts {
            if is_clean_loss(mount) && !lost.iter().any(|group| same_owner(&group[0], mount)) {
                lost.push(mounts.iter().filter(|m| same_owner(m, mount)).cloned().collect());
            }
        }
        lost.retain(|group| group.iter().all(is_clean_loss));
        let name = |group: &[MountedVolumeState]| {
            let mut ids: Vec<&str> = group.iter().map(|m| m.volume_id.as_str()).collect();
            ids.sort_unstable();
            ids.join("|")
        };
        self.0.retain(|id, watch| lost.iter().any(|g| name(g) == *id) || watch.not_before > Instant::now());
        if lost.is_empty() {
            return Ok(());
        }
        let devices = engine.discover(cancel)?;
        let settle = Duration::from_secs(engine.options.device_loss_recovery_settle_seconds.clamp(0, 600) as u64);
        for group in lost {
            let id = name(&group);
            let Some(targets) = group.iter().map(|m| target(m, &devices)).collect::<Option<Vec<_>>>() else {
                self.0.remove(&id);
                continue;
            };
            let now = Instant::now();
            let watch = self.0.entry(id).or_insert(Watch { since: now, not_before: now, attempts: 0 });
            if now < watch.since + settle || now < watch.not_before || watch.attempts >= ATTEMPTS {
                continue;
            }
            watch.attempts += 1;
            watch.not_before = now + Duration::from_secs(if watch.attempts == 1 { 20 } else { 60 });
            restore(service, &group[0], &targets, cancel)?;
            return Ok(());
        }
        Ok(())
    }
}

fn restore(service: &Arc<Service>, owner: &MountedVolumeState, targets: &[ApfsControlTarget], cancel: &CancelToken) -> Result<()> {
    let run = |command: &str, target: &ApfsControlTarget, mode: Option<&str>| {
        let id = Guid::new_v4().to_d();
        let expires = Some(DateTime::utc_now().add_minutes(2));
        service.submit(Request::new(id, command, Some(target.clone()), mode.map(str::to_string), expires)).success
    };
    if !targets.iter().all(|target| run(commands::EJECT, target, None)) {
        return Ok(());
    }
    if service.engine.mounts(cancel)?.iter().any(|m| same_owner(m, owner)) {
        return Ok(());
    }
    for target in targets {
        for wait in [0, 3, 8] {
            cancel.sleep(Duration::from_secs(wait))?;
            if run(commands::MOUNT, target, Some(modes::READ_WRITE)) {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clean_loss_is_repaired() {
        let mut mount = MountedVolumeState::new("apfs-vol:1", "W:", MountAccessMode::ReadOnly);
        assert!(!is_clean_loss(&mount));
        mount.recovery_active = true;
        mount.recovery_reason = Some("PhysicalDeviceUnavailable".into());
        assert!(is_clean_loss(&mount));
        mount.wal_accepted_sequence += 1;
        assert!(!is_clean_loss(&mount));
        mount.wal_accepted_sequence -= 1;
        mount.dirty_transaction_count = 1;
        assert!(!is_clean_loss(&mount));
        assert_eq!(target(&mount, &[]), None);
    }
}
