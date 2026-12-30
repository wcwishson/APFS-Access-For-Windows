//! Questions to a running mount program about the volumes of its container, and changes of their size limits.
//! Nothing else ever opens a drive that is in use.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::apfs_container_status;
use crate::cancel::CancelToken;
use crate::container_control_channel::{
    self as channel, ContainerControlAction, ContainerControlResult, CODE_CHANNEL_FAILED, CODE_ENDPOINT_UNAVAILABLE,
};
use crate::error::Result;
use crate::native_apfs_backend::NativeApfsBackend;

const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// How long to keep asking a program that is still writing or busy with an earlier question.
const BUSY_TIMEOUT: Duration = Duration::from_secs(15);

impl NativeApfsBackend {
    /// Lists the snapshots of a volume in a container that is in use, whether the volume itself is mounted or not.
    pub fn live_snapshots(self: &Arc<Self>, container_uuid: &str, object_id: u64, cancel: &CancelToken) -> Result<ContainerControlResult> {
        self.ask_owner(container_uuid, object_id, ContainerControlAction::SnapshotList, None, cancel)
    }

    /// Lists the programs, by process id, that have files of a mounted volume open.
    pub fn open_programs(self: &Arc<Self>, container_uuid: &str, object_id: u64, cancel: &CancelToken) -> Result<ContainerControlResult> {
        self.ask_owner(container_uuid, object_id, ContainerControlAction::OpenPrograms, None, cancel)
    }

    /// Changes the most space a mounted volume may use; `seen` is the limit it had when the person
    /// chose the new one. Both in bytes, 0 for no limit.
    pub fn set_live_volume_limit(self: &Arc<Self>, container_uuid: &str, object_id: u64, seen: u64, limit: u64, cancel: &CancelToken) -> Result<ContainerControlResult> {
        let lines = Some(vec![seen.to_string(), limit.to_string()]);
        self.ask_owner(container_uuid, object_id, ContainerControlAction::VolumeQuota, lines, cancel)
    }

    fn ask_owner(
        self: &Arc<Self>,
        container_uuid: &str,
        object_id: u64,
        action: ContainerControlAction,
        lines: Option<Vec<String>>,
        cancel: &CancelToken,
    ) -> Result<ContainerControlResult> {
        let refused = |code: &str| Ok(ContainerControlResult::new(false, code));
        let _gate = self.gate.acquire(cancel)?;
        let same = |group: &str| apfs_model::admission::same_uuid(Some(group), Some(container_uuid));
        let Some(group) = self.container_groups.values().into_iter().find(|g| !g.is_poisoned() && same(&g.container_uuid)) else {
            return refused("ControlOwnerRefused");
        };
        // A limit is changed only where the person sees the volume.
        let is_attached = || group.members.lock().unwrap_or_else(|p| p.into_inner()).values().any(|m| m.attached && m.object_id == object_id);
        if action == ContainerControlAction::VolumeQuota && !is_attached() {
            return refused("ControlOwnerRefused");
        }
        let status = apfs_container_status::try_read(Some(group.status_file_path()), Some(&group.container_uuid), None);
        if !status.is_known || !status.lease_held || !status.volumes.iter().any(|row| row.object_id == object_id) {
            return refused("ControlOwnerRefused");
        }
        let owner = &group.owner;
        let (Some(path), Some(token)) = (owner.container_control_file_path.as_deref(), owner.container_control_token.as_deref())
        else {
            return refused(CODE_ENDPOINT_UNAVAILABLE);
        };
        let busy_until = Instant::now() + BUSY_TIMEOUT;
        loop {
            match channel::send(path, token, action, object_id, ANSWER_TIMEOUT, cancel, lines.as_deref()) {
                Ok(answer) if ["VolumeQuotaBusy", "VolumeQuotaNotReady"].contains(&answer.code.as_str()) && Instant::now() < busy_until => {
                    cancel.sleep(Duration::from_millis(100))?;
                }
                Ok(answer) => return Ok(answer),
                Err(error) if error.is_cancelled() => return Err(error),
                Err(_) => return refused(CODE_CHANNEL_FAILED),
            }
        }
    }
}
