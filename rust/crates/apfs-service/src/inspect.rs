//! Restore Full Access: a check of the drive, then a fresh mount with write access, on which the mount program
//! finishes what was interrupted. It never repairs a damaged drive.

use std::sync::Arc;

use apfs_backend::CancelToken;
use apfs_ipc::constants::codes;
use apfs_model::models::MountAccessMode;

use crate::commands::{final_status, join, observed, proven, report, target_of, Report, Request};
use crate::engine::{is_healthy_writable, refuse, Outcome};
use crate::Service;

const DAMAGED: &str = "The drive is damaged and was not changed. Copy important files elsewhere, then erase the drive.";

impl Service {
    pub(crate) fn fix(self: &Arc<Self>, request: &Request, cancel: &CancelToken) -> Outcome<Report> {
        let engine = &self.engine;
        let target = target_of(request)?;
        let volume = {
            let devices = engine.discover(cancel)?;
            engine.resolve(&devices, target)?.1.clone()
        };
        let (checked, damage) = match self.check_now(&volume.device_id, cancel) {
            Ok(job) if job.success => (job.message, job.findings.into_iter().find(|f| f.is_error)),
            Ok(job) => return refuse(codes::OPERATION_FAILED, job.message),
            Err(message) => return refuse(codes::OPERATION_FAILED, message),
        };
        if let Some(damage) = damage {
            let mount = engine.exact_mount(target)?;
            let mut failed = report(false, codes::BLOCKED_RECOVERY, "verification-not-complete", join(&[&checked, &damage.text, DAMAGED]));
            failed.recovery_state = Some("required".into());
            return Ok(proven(failed, if mount.is_some() { "present" } else { "absent" }, "not-proven", "not-proven"));
        }
        let permission = engine.begin_write_permission(&volume)?;
        let mounted = engine.mount_volume(target, MountAccessMode::ReadWrite, cancel);
        let sound = mounted.is_ok() && engine.exact_mount(target)?.as_ref().is_some_and(is_healthy_writable);
        let (success, note) = engine.settle_write_permission(permission, target, sound);
        let mount = engine.exact_mount(target)?;
        let success = success && mount.as_ref().is_some_and(is_healthy_writable);
        let cause = mounted.err().map(|refusal| refusal.message).unwrap_or_default();
        let failure = if success { "" } else { "The volume could not be mounted with write access." };
        let code = if success { codes::OPERATION_SUCCEEDED } else { codes::BLOCKED_RECOVERY };
        let done = report(success, code, final_status(mount.as_ref()), join(&[&checked, &note, failure, &cause]));
        let done = observed(done, mount.as_ref());
        Ok(proven(done, if mount.is_some() { "present" } else { "absent" }, "not-applicable", "not-applicable"))
    }
}
