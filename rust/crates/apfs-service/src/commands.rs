//! Carries out one control operation and reports what is true afterwards. Every report is built
//! from a fresh look at the mounts, not from the hope that a call worked.

use std::time::Duration;

use apfs_backend::CancelToken;
use apfs_ipc::constants::{codes, commands, modes, states};
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload, OperationResultPayload};
use apfs_ipc::credential_transport;
use apfs_ipc::selected_target;
use apfs_json::NetDateTime;
use apfs_model::credential::SupervisedCredentialSet;
use apfs_model::encrypted::{EncryptedImageProfile, EncryptedVolumeState};
use apfs_model::models::{MountAccessMode, MountedVolumeState, NativeWriteSafetyState, VolumeInfo};
use apfs_model::net::eq_ignore_case;
use apfs_model::physical_permissions::{has_configured_raw_permission, normalize_device, RequestPermission};
use apfs_model::{admission, capabilities, quit_marker, topology};
use tokio_util::sync::CancellationToken;

use crate::engine::{has_pending_durability, is_healthy_writable, is_safe, key, refuse, same_owner, Engine, Outcome, Refusal, Retired, UNPROVEN_UNMOUNT};
use crate::Service;

pub(crate) type Request = ControlOperationRequestPayload;
pub(crate) type Report = OperationResultPayload;

/// How long the mounts of a container may take to report ready.
const CONTAINER_READY: Duration = Duration::from_secs(120);

/// A finished operation. The operation store adds the request's own fields.
pub(crate) fn report(success: bool, code: &str, final_status: &str, diagnostic: impl Into<String>) -> Report {
    let state = match (success, code) {
        (true, _) => states::SUCCEEDED,
        (false, codes::OPERATION_CANCELLED) => states::CANCELLED,
        (false, _) => states::FAILED,
    };
    let diagnostic: String = diagnostic.into();
    Report {
        state: state.into(),
        code: code.into(),
        success,
        final_status: Some(final_status.into()),
        diagnostic: Some(diagnostic).filter(|text| !text.trim().is_empty()),
        ..Report::default()
    }
}

pub(crate) fn proven(mut report: Report, mount: &str, ownership: &str, durability: &str) -> Report {
    report.mount_proof = Some(mount.into());
    report.ownership_proof = Some(ownership.into());
    report.durability_proof = Some(durability.into());
    report
}

/// A refusal before or during the operation, without any claim about the result.
impl From<Refusal> for Report {
    fn from(refusal: Refusal) -> Self {
        let final_status = match refusal.code {
            codes::INVALID_ARGUMENTS | codes::AMBIGUOUS_TARGET | codes::MISSING_VOLUME => "invalid",
            codes::OPERATION_CANCELLED | codes::TIMEOUT => "not-proven",
            _ => "failed",
        };
        let mut failed = proven(report(false, refusal.code, final_status, refusal.message), "not-proven", "not-proven", "not-proven");
        failed.pending_durability = refusal.code == codes::TIMEOUT;
        failed
    }
}

fn mode_name(mode: MountAccessMode) -> String {
    if mode == MountAccessMode::ReadWrite { modes::READ_WRITE } else { modes::READ_ONLY }.into()
}

fn parse_mode(mode: Option<&str>) -> Outcome<MountAccessMode> {
    match mode {
        Some(modes::READ_WRITE) => Ok(MountAccessMode::ReadWrite),
        Some(modes::READ_ONLY) => Ok(MountAccessMode::ReadOnly),
        other => refuse(codes::INVALID_ARGUMENTS, format!("Unsupported requested mode '{}'.", other.unwrap_or_default())),
    }
}

pub(crate) fn final_status(mount: Option<&MountedVolumeState>) -> &'static str {
    let Some(mount) = mount else { return "absent" };
    if is_healthy_writable(mount) {
        "healthy-rw"
    } else if mount.recovery_active
        || matches!(
            mount.native_write_safety_state,
            NativeWriteSafetyState::ReadOnlyFallback | NativeWriteSafetyState::RecoveryBlocked
        )
    {
        "degraded"
    } else if mount.access_mode == MountAccessMode::ReadWrite {
        "mounted-rw"
    } else {
        "mounted-ro"
    }
}

/// Adds what the mount looks like now.
pub(crate) fn observed(mut report: Report, mount: Option<&MountedVolumeState>) -> Report {
    let Some(mount) = mount else { return report };
    report.effective_mode = Some(mode_name(mount.access_mode));
    report.recovery_state = Some(if mount.recovery_active { "active" } else { "inactive" }.into());
    report.recovery_active = mount.recovery_active;
    report.dirty_transaction_count = mount.dirty_transaction_count;
    report.pending_durability = has_pending_durability(mount);
    report
}

pub(crate) fn join(parts: &[&str]) -> String {
    parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

impl Engine {
    /// The one mount of the exact volume.
    pub(crate) fn exact_mount(&self, target: &ApfsControlTarget) -> Outcome<Option<MountedVolumeState>> {
        let mounts = self.mounts(&CancelToken::with_timeout(Duration::from_secs(2))).map_err(|error| Refusal {
            code: codes::SERVICE_UNAVAILABLE,
            message: if error.is_cancelled() {
                "Authoritative mount-state reconciliation timed out after 2 seconds.".into()
            } else {
                format!("Authoritative mount-state reconciliation failed: {error}")
            },
        })?;
        let mut exact = mounts.into_iter().filter(|m| selected_target::matches_mount(target, m));
        match (exact.next(), exact.next()) {
            (Some(_), Some(_)) => refuse(codes::AMBIGUOUS_TARGET, "The exact APFS volume has more than one mount."),
            (mount, _) => Ok(mount),
        }
    }

    /// Asks for permission to write to a physical drive that is not in the settings.
    pub(crate) fn begin_write_permission(&self, volume: &VolumeInfo) -> Outcome<Option<RequestPermission>> {
        if normalize_device(Some(&volume.device_id)).is_none() || has_configured_raw_permission(&self.options, &volume.device_id) {
            return Ok(None);
        }
        Ok(Some(self.permissions.begin(&self.options, volume, &CancellationToken::new())?))
    }

    /// Keeps the permission for the next start once the drive is really mounted read-write, or
    /// takes the volume down again when a new permission did not lead there.
    pub(crate) fn settle_write_permission(&self, permission: Option<RequestPermission>, target: &ApfsControlTarget, success: bool) -> (bool, String) {
        let Some(permission) = permission else { return (success, String::new()) };
        let mut note = String::new();
        if success {
            let confirm = || -> Outcome<()> {
                let devices = self.discover(&CancelToken::none())?;
                let (_, volume) = self.resolve(&devices, target)?;
                match self.exact_mount(target)? {
                    Some(mount) if is_healthy_writable(&mount) && (!permission.is_new() || retains(&permission, &mount)) => {
                        Ok(permission.confirm(&self.options, volume, &CancellationToken::new())?)
                    }
                    _ => refuse(codes::OPERATION_FAILED, "PhysicalWritePermissionFinalHealthyOwnerNotProven"),
                }
            };
            match confirm() {
                Ok(()) => return (true, "Exact physical-volume write permission persisted.".into()),
                Err(refusal) => note = format!("PhysicalWritePermissionNotCommitted: {}", refusal.message),
            }
        }
        if permission.is_new() {
            let owned = self.exact_mount(target).ok().flatten().filter(|mount| retains(&permission, mount));
            if owned.is_some() {
                let detached = self.eject_volume(target, &CancelToken::none());
                let safe = matches!(&detached, Ok(Some((_, result))) if is_safe(result));
                // The user asked for a mount, not for an eject.
                self.marks().ejected.remove(&key(&target.volume_id));
                note = join(&[&note, &format!("PhysicalWritePermissionGracefulDetach: {safe}")]);
            }
        }
        (false, note)
    }
}

fn retains(permission: &RequestPermission, mount: &MountedVolumeState) -> bool {
    permission.retains_owner(mount.host_process_id, mount.host_process_creation_time_file_time_utc, &mount.mount_point)
}

impl Service {
    /// Runs one admitted operation to its end.
    pub(crate) fn execute(self: &std::sync::Arc<Self>, request: &Request, cancel: &CancelToken) -> Report {
        let result = match request.command.as_str() {
            commands::MOUNT => self.mount(request, cancel),
            commands::EJECT => self.eject(request, cancel),
            commands::CONTAINER_MOUNT => self.container_mount(request, cancel),
            commands::CONTAINER_UNMOUNT => self.container_unmount(request, cancel),
            commands::DEVICE_EJECT => self.device_eject(request, cancel),
            commands::FIX => self.fix(request, cancel),
            commands::QUIT => Ok(self.stop_everything()),
            commands::REGISTER_IMAGE | commands::UNLOCK | commands::LOCK | commands::CHANGE_PASSWORD => Ok(self.encrypted_image(request, cancel)),
            _ => refuse(codes::UNKNOWN_COMMAND, "The operation command is missing or unknown."),
        };
        result.unwrap_or_else(Report::from)
    }

    fn mount(&self, request: &Request, cancel: &CancelToken) -> Outcome<Report> {
        let mode = parse_mode(request.requested_mode.as_deref())?;
        let target = target_of(request)?;
        let engine = &self.engine;
        let permission = if mode == MountAccessMode::ReadWrite {
            let devices = engine.discover(cancel)?;
            engine.begin_write_permission(engine.resolve(&devices, target)?.1)?
        } else {
            None
        };
        let outcome = engine.mount_volume(target, mode, cancel);
        if let Err(refusal) = &outcome {
            if refusal.code != codes::OPERATION_FAILED && refusal.code != codes::OPERATION_CANCELLED {
                return Err(refusal.clone());
            }
        }
        let reached = |mount: &Option<MountedVolumeState>| mount.as_ref().is_some_and(|m| m.access_mode == mode);
        let mut mount = engine.exact_mount(target)?;
        let success = outcome.is_ok() && reached(&mount);
        let new_permission = permission.as_ref().is_some_and(RequestPermission::is_new);
        let (success, permission_note) = engine.settle_write_permission(permission, target, success);
        if !success && new_permission {
            mount = engine.exact_mount(target)?;
        }
        let mode_note = match &mount {
            _ if mode == MountAccessMode::ReadOnly || reached(&mount) => "",
            Some(_) => "The requested read-write mode was not reached; the final mount is read-only.",
            None => "The requested read-write mode was not reached; no final mount was proven.",
        };
        let (code, message) = match outcome {
            Ok(message) => (if success { codes::OPERATION_SUCCEEDED } else { codes::OPERATION_FAILED }, message),
            Err(refusal) => (refusal.code, refusal.message),
        };
        let done = report(success, code, final_status(mount.as_ref()), join(&[&message, &permission_note, mode_note]));
        let mut done = observed(done, mount.as_ref());
        // A fresh read-write mount may already have something to write; that is not a failure.
        done.pending_durability &= !success;
        Ok(proven(done, if mount.is_some() { "present" } else { "absent" }, "not-applicable", "not-applicable"))
    }

    fn eject(&self, request: &Request, cancel: &CancelToken) -> Outcome<Report> {
        let target = target_of(request)?;
        if target.device_id.trim().is_empty() || target.volume_id.trim().is_empty() {
            return refuse(codes::MISSING_VOLUME, "A non-empty DeviceId and VolumeId are required.");
        }
        let Some((before, result)) = self.engine.eject_volume(target, cancel)? else {
            let mut done =
                report(true, codes::ALREADY_ACHIEVED, "absent", "The exact APFS volume is not currently mounted.");
            done.recovery_state = Some("inactive".into());
            return Ok(proven(done, "absent", "not-proven", "not-proven"));
        };
        let after = self.engine.exact_mount(target)?;
        let success = is_safe(&result) && after.is_none();
        let name = before.volume_name.as_deref().filter(|name| !name.trim().is_empty()).unwrap_or(&before.mount_point);
        let message = if success {
            join(&[&format!("{name} is ejected."), &self.after_eject(&target.device_id)])
        } else {
            let still = if after.is_some() { "The exact volume is still present after eject." } else { "" };
            join(&[result.error.as_deref().unwrap_or(UNPROVEN_UNMOUNT), still])
        };
        let code = if success { codes::OPERATION_SUCCEEDED } else { codes::UNSAFE_OWNERSHIP };
        let done = report(success, code, final_status(after.as_ref()), message);
        let mut done = observed(done, Some(after.as_ref().unwrap_or(&before)));
        done.pending_durability = !result.pending_durability_cleared || after.as_ref().is_some_and(has_pending_durability);
        let ownership = result.host_ownership_released || (result.success && result.container_member_detached);
        Ok(proven(
            done,
            if after.is_some() { "present" } else { "absent" },
            if ownership { "proven" } else { "not-proven" },
            if result.pending_durability_cleared { "proven" } else { "not-proven" },
        ))
    }

    /// The members of the container a command names.
    fn container_members(&self, target: &ApfsControlTarget, cancel: &CancelToken) -> Outcome<Vec<VolumeInfo>> {
        let container = target.container_uuid.as_deref().filter(|uuid| !uuid.trim().is_empty());
        if target.device_id.trim().is_empty() || container.is_none() || !target.volume_id.trim().is_empty() {
            return refuse(
                codes::AMBIGUOUS_TARGET,
                "Container mount and unmount require a nonblank device and container UUID with no volume ID.",
            );
        }
        let devices = self.engine.discover(cancel)?;
        let Some(device) = devices.iter().find(|d| eq_ignore_case(&d.device.device_id, &target.device_id)) else {
            return refuse(codes::MISSING_VOLUME, format!("Device '{}' is not connected.", target.device_id));
        };
        if !admission::validate(device) {
            return refuse(
                codes::AMBIGUOUS_TARGET,
                "Container topology evidence is malformed or contradictory; mutation was not attempted.",
            );
        }
        let is_member = |v: &&VolumeInfo| topology::matches_container_uuid(container, v.catalog_container_uuid.as_deref());
        let members: Vec<VolumeInfo> = device.volumes.iter().filter(is_member).cloned().collect();
        if members.is_empty() {
            let uuid = container.unwrap_or_default();
            let text = format!("Container '{uuid}' has no inventoried volumes on device '{}'.", target.device_id);
            return refuse(codes::MISSING_VOLUME, text);
        }
        Ok(members)
    }

    fn container_mount(&self, request: &Request, cancel: &CancelToken) -> Outcome<Report> {
        let mode = parse_mode(request.requested_mode.as_deref())?;
        let target = target_of(request)?;
        let members = self.container_members(target, cancel)?;
        let (eligible, skipped): (Vec<VolumeInfo>, Vec<VolumeInfo>) =
            members.into_iter().partition(|v| capabilities::allows_mount(v, mode == MountAccessMode::ReadOnly));
        let skipped: Vec<String> = skipped.iter().map(|v| format!("skipped:{}:ineligible", v.volume_id)).collect();
        let skipped = skipped.join(" ");
        if eligible.is_empty() {
            let text = "The container has no mount-eligible volumes for the requested mode; nothing was attempted.";
            return refuse(codes::INVALID_ARGUMENTS, join(&[&skipped, text]));
        }
        // (every member mounted as asked, one token per member)
        let look = || -> Outcome<(bool, String)> {
            let mut all = true;
            let mut tokens = Vec::new();
            for volume in &eligible {
                let exact = ApfsControlTarget::new(&target.device_id, &volume.volume_id).with_recovery(volume.recovery_identity.clone());
                let mount = self.engine.exact_mount(&exact)?;
                let state = match &mount {
                    Some(m) if m.access_mode == mode => "mounted",
                    Some(_) => "mode-mismatch",
                    None => "absent",
                };
                all &= state == "mounted";
                tokens.push(format!("vol:{}={state}", volume.volume_id));
            }
            Ok((all, tokens.join(" ")))
        };
        let finish = |tokens: &str| {
            let mut done = report(true, codes::OPERATION_SUCCEEDED, "container-mounted", join(&[tokens, &skipped]));
            done.effective_mode = Some(mode_name(mode));
            proven(done, "present", "not-applicable", "not-applicable")
        };
        let (settled, tokens) = look()?;
        if settled {
            return Ok(finish(&tokens));
        }
        // One mount program serves the whole container, so a partial state is rebuilt from nothing.
        let retired = self.engine.eject_group(&target.device_id, target.container_uuid.as_deref(), cancel)?;
        if !retired.all_safe() {
            return refuse(codes::UNSAFE_OWNERSHIP, retired.first_error().unwrap_or(UNPROVEN_UNMOUNT));
        }
        self.engine.mount_container(target, &eligible, mode, cancel)?;
        let wait = cancel.child_with_timeout(CONTAINER_READY);
        loop {
            let (settled, tokens) = look()?;
            if settled {
                return Ok(finish(&tokens));
            }
            if wait.sleep(Duration::from_millis(500)).is_err() {
                cancel.check()?;
                let text = "The container did not converge to all members mounted in the requested mode before the deadline; retry to reconcile (already-converged members succeed immediately).";
                return refuse(codes::TIMEOUT, join(&[&tokens, &skipped, text]));
            }
        }
    }

    fn container_unmount(&self, request: &Request, cancel: &CancelToken) -> Outcome<Report> {
        let target = target_of(request)?;
        self.container_members(target, cancel)?;
        let retired = self.engine.eject_group(&target.device_id, target.container_uuid.as_deref(), cancel)?;
        Ok(self.group_report(
            &retired,
            &target.device_id,
            "container-unmounted",
            "No member of the exact APFS container is currently mounted.",
            "All members of the exact APFS container were safely ejected.",
        ))
    }

    fn device_eject(&self, request: &Request, cancel: &CancelToken) -> Outcome<Report> {
        let target = target_of(request)?;
        let blank = |text: Option<&str>| text.is_none_or(|t| t.trim().is_empty());
        if blank(Some(&target.device_id)) || !blank(target.container_uuid.as_deref()) || !blank(Some(&target.volume_id)) {
            return refuse(codes::AMBIGUOUS_TARGET, "Device eject requires a nonblank device with no container or volume ID.");
        }
        let devices = self.engine.discover(cancel)?;
        if !devices.iter().any(|d| eq_ignore_case(&d.device.device_id, &target.device_id)) {
            return refuse(codes::MISSING_VOLUME, format!("Device '{}' is not connected.", target.device_id));
        }
        let retired = self.engine.eject_group(&target.device_id, None, cancel)?;
        Ok(self.group_report(
            &retired,
            &target.device_id,
            "device-ejected",
            "No volume on the exact device is currently mounted.",
            "All volumes on the exact device were safely ejected.",
        ))
    }

    /// Whether the drive can be unplugged now, for the person who ejected something on it.
    pub fn after_eject(&self, device: &str) -> String {
        let mounts = self.engine.mounts(&CancelToken::none()).unwrap_or_default();
        let is_here = |m: &&MountedVolumeState| m.device_id.as_deref().is_some_and(|d| eq_ignore_case(d, device));
        let names: Vec<&str> = mounts.iter().filter(is_here).map(|m| m.volume_name.as_deref().unwrap_or(&m.mount_point)).collect();
        let is_drive = normalize_device(Some(device)).is_some();
        let (are, last) = (if names.len() == 1 { "is" } else { "are" }, if is_drive { ", so do not unplug the drive yet" } else { "" });
        if !names.is_empty() {
            return format!("{} {are} still mounted{last}.", names.join(" and "));
        }
        let drive = self.list_drives().into_iter().find(|d| eq_ignore_case(&d.device, device)).filter(|d| d.is_external);
        match drive {
            // Its name starts with the letter Windows gave it.
            Some(drive) if drive.partitions.iter().any(|p| p.kind == "Windows" && p.name.as_bytes().get(1) == Some(&b':')) => {
                "Windows uses another part of this drive. Eject that in File Explorer before you unplug the drive.".into()
            }
            Some(_) => "You can unplug the drive now.".into(),
            None => String::new(),
        }
    }

    fn group_report(&self, retired: &Retired, device: &str, final_status: &str, nothing: &str, done: &str) -> Report {
        if retired.results.is_empty() {
            return proven(report(true, codes::ALREADY_ACHIEVED, final_status, nothing), "absent", "not-proven", "not-proven");
        }
        let token = |(mount, result): &(MountedVolumeState, _)| {
            format!("vol:{}={}", mount.volume_id, if is_safe(result) { "detached" } else { "failed" })
        };
        let tokens = retired.results.iter().map(token).collect::<Vec<_>>().join(" ");
        let remaining = retired.results.iter().filter(|(_, r)| !r.mount_removed).count();
        // Every mount program involved must have ended, not only let go of its volumes.
        let ended = retired
            .results
            .iter()
            .all(|(mount, _)| retired.results.iter().any(|(m, r)| same_owner(m, mount) && r.host_ownership_released));
        let success = retired.all_safe() && ended;
        if success {
            let done = report(true, codes::OPERATION_SUCCEEDED, final_status, join(&[&tokens, done, &self.after_eject(device)]));
            return proven(done, "absent", "proven", "proven");
        }
        let detail = retired.first_error().unwrap_or("The shared mount program did not end; ownership stays unproven.");
        let failed = report(false, codes::UNSAFE_OWNERSHIP, "failed", join(&[&tokens, detail]));
        proven(failed, if remaining == 0 { "absent" } else { "present" }, "not-proven", "not-proven")
    }

    /// The passwords of an operation: from the window in this process, or through a private pipe
    /// from the client that asked.
    fn passwords(&self, request: &Request, count: i32, cancel: &CancelToken) -> Outcome<SupervisedCredentialSet> {
        let given = self.passwords.lock().unwrap_or_else(|p| p.into_inner()).remove(&request.operation_id);
        let given = match given {
            Some(given) => given,
            None => {
                let (pid, started) = (request.credential_client_process_id, request.credential_client_start_time_utc_ticks);
                credential_transport::receive(&request.operation_id, pid, started, count, cancel)?
            }
        };
        if given.count() as i32 == count { Ok(given) } else { refuse(codes::INVALID_ARGUMENTS, "Wrong number of passwords.") }
    }

    /// register-image, unlock, lock and change-password.
    fn encrypted_image(&self, request: &Request, cancel: &CancelToken) -> Report {
        let ended = |report: Report, state: EncryptedVolumeState| Report { encryption_state: Some(state.into()), ..report };
        let failed = |code: &'static str, text: &str| ended(report(false, code, "failed", text), EncryptedVolumeState::Failed);
        let target = request.target.as_ref().filter(|t| selected_target::is_well_formed(t) && request.requested_mode.is_none());
        let Some((target, profile)) = target.and_then(|t| Some((t, t.registered_image.as_ref()?))) else {
            return failed(codes::INVALID_ARGUMENTS, "An exact registered encrypted image target and its selected access mode are required.");
        };
        let engine = &self.engine;
        let work = || -> Outcome<Report> {
            if request.command == commands::REGISTER_IMAGE {
                let _command = engine.command(cancel)?;
                engine.images.register(profile, &engine.discover(cancel)?)?;
                return Ok(ended(report(true, codes::OPERATION_SUCCEEDED, "locked", ""), EncryptedVolumeState::Locked));
            }
            let devices = engine.discover(cancel)?;
            if let Err(refusal) = engine.resolve(&devices, target) {
                return Ok(failed(refusal.code, "Registered image selection changed. Refresh before acting."));
            }
            if request.command == commands::LOCK {
                return self.lock_image(request, target, profile, cancel);
            }
            if engine.exact_mount(target)?.is_some() {
                return Ok(failed(codes::OPERATION_CONFLICT, "The image is unlocked already."));
            }
            if !engine.images.may_try(profile) {
                return Ok(failed(codes::OPERATION_CONFLICT, "Wait five seconds before the next try."));
            }
            if request.command == commands::CHANGE_PASSWORD {
                let mut passwords = self.passwords(request, 2, cancel)?;
                let _command = engine.command(cancel)?;
                engine.images.change_password(profile, &mut passwords, cancel)?;
                let done = report(true, codes::OPERATION_SUCCEEDED, "password-changed", "The password was changed.");
                return Ok(ended(proven(done, "absent", "proven", "proven"), EncryptedVolumeState::Locked));
            }
            engine.images.set_state(profile, EncryptedVolumeState::Unlocking);
            let mut passwords = self.passwords(request, 1, cancel)?;
            engine.unlock_image(target, profile, &mut passwords, cancel)?;
            let mount = engine.exact_mount(target)?;
            let ready = |m: &MountedVolumeState| {
                m.access_mode == profile.access_mode() && m.mount_ready && !m.recovery_active && (!profile.writable || m.runtime_watermarks_known == Some(true))
            };
            let success = mount.as_ref().is_some_and(ready);
            let (code, status, text) = match (success, profile.writable) {
                (false, _) => (codes::OPERATION_FAILED, "failed", "The image was unlocked but is not ready. Lock it and try again."),
                (true, true) => (codes::OPERATION_SUCCEEDED, "unlocked-read-write", "Unlocked with read/write access to this image."),
                (true, false) => (codes::OPERATION_SUCCEEDED, "unlocked-read-only", "Unlocked with read-only access."),
            };
            let state = if success { EncryptedVolumeState::Unlocked } else { EncryptedVolumeState::Failed };
            engine.images.set_state(profile, state);
            let mut done = ended(report(success, code, status, text), state);
            done.effective_mode = mount.map(|m| mode_name(m.access_mode));
            done.mount_proof = Some(if success { "present" } else { "not-proven" }.into());
            Ok(done)
        };
        let done = work().unwrap_or_else(|refusal| {
            if request.command == commands::REGISTER_IMAGE {
                return failed(codes::OPERATION_FAILED, &refusal.message);
            }
            engine.images.set_state(profile, EncryptedVolumeState::Failed);
            let code = if refusal.code == codes::OPERATION_CANCELLED { refusal.code } else { codes::OPERATION_FAILED };
            failed(code, &refusal.message)
        });
        let _ = engine.discover(&CancelToken::with_timeout(Duration::from_secs(2)));
        engine.publish_after(Vec::new());
        done
    }

    fn lock_image(&self, request: &Request, target: &ApfsControlTarget, profile: &EncryptedImageProfile, cancel: &CancelToken) -> Outcome<Report> {
        let images = &self.engine.images;
        let ended = |report: Report, state: EncryptedVolumeState| Report { encryption_state: Some(state.into()), ..report };
        if images.is_still_locked(profile) {
            let text = "Already locked. The recorded clean owner is retired and its namespace is absent.";
            let done = proven(report(true, codes::ALREADY_ACHIEVED, "already-locked", text), "absent", "proven", "not-applicable");
            return Ok(ended(done, EncryptedVolumeState::Locked));
        }
        let mounted = self.engine.exact_mount(target)?.is_some();
        images.set_state(profile, EncryptedVolumeState::Locking);
        let mut done = self.eject(request, cancel)?;
        if done.success && !mounted {
            let text = "The original host and mount absence were not fully proven. Refresh the selected session.";
            done = proven(report(false, codes::OPERATION_FAILED, "not-proven", text), "absent", "not-proven", "not-proven");
        }
        let state = if done.success { EncryptedVolumeState::Locked } else { EncryptedVolumeState::Failed };
        images.set_state(profile, state);
        if done.success {
            done.final_status = Some("locked".into());
        }
        Ok(ended(done, state))
    }


    fn stop_everything(&self) -> Report {
        if let Some((_, work)) = self.drive_work() {
            let text = format!("A drive is still being worked on: {work} Wait until that is finished, or stop the check, then quit.");
            return report(false, codes::OPERATION_CONFLICT, "drive-in-work", text);
        }
        // The marker tells the tray that the service ended on request and must not be restarted.
        let marker = quit_marker::write_marker(NetDateTime::utc_now(), Some(&self.quit_marker));
        let stop = self.engine.shut_down();
        let success = marker && stop.is_clean();
        let code = match (success, marker) {
            (true, _) => codes::OPERATION_SUCCEEDED,
            (false, true) => codes::UNSAFE_OWNERSHIP,
            (false, false) => codes::OPERATION_FAILED,
        };
        let marker_note = if marker { "" } else { "Quit marker could not be durably written." };
        let final_status = if stop.is_clean() { "shutdown-complete" } else { "shutdown-incomplete" };
        let mut done = report(success, code, final_status, join(&[marker_note, &stop.message]));
        done.quit_marker_written = marker;
        done.recovery_state = Some("inactive".into());
        done.pending_durability = !stop.durability_cleared;
        let proof = |ok: bool| if ok { "proven" } else { "not-proven" };
        let mounts = if stop.remaining.is_empty() { "no-mounts" } else { "present" };
        let done = proven(done, mounts, proof(stop.ownership_released), proof(stop.durability_cleared));
        if success {
            self.stopped(stop);
        } else {
            // The drives that are left can still be used and ejected.
            self.engine.resume();
        }
        done
    }
}

pub(crate) fn target_of(request: &Request) -> Outcome<&ApfsControlTarget> {
    match &request.target {
        Some(target) => Ok(target),
        None => refuse(codes::MISSING_VOLUME, "A non-empty DeviceId and VolumeId are required."),
    }
}
