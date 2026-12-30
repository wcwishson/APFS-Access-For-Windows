//! What the service tells its clients: the current state of all mounts, the drives it can see and
//! the texts a person should read. Publishing only wakes listeners when something really changed.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use apfs_ipc::messages::{ServiceStoppingPayload, StatusChangedPayload};
use apfs_ipc::projection;
use apfs_json::NetDateTime as DateTime;
use apfs_model::models::{
    DeviceInventory, MountAccessMode, MountedVolumeState, NativeWriteDiagnostic, NativeWriteReadiness, NativeWriteSafetyState,
    RuntimeState,
};
use apfs_model::net::{eq_ignore_case, is_null_or_white_space, to_lower_invariant};
use apfs_model::recovery_reasons::{get_priority, try_extract_reason_token};

#[derive(Default)]
struct Board {
    version: u64,
    latest: StatusChangedPayload,
    stopping: Option<ServiceStoppingPayload>,
}

/// The latest status; readers wait for the next version, so a slow reader skips stale ones.
#[derive(Default)]
pub struct StatusBoard {
    board: Mutex<Board>,
    changed: Condvar,
}

/// What a waiting reader gets.
pub enum Update {
    Status(u64, Box<StatusChangedPayload>),
    Stopping(ServiceStoppingPayload),
    /// Nothing new within the wait.
    None,
}

impl StatusBoard {
    fn lock(&self) -> std::sync::MutexGuard<'_, Board> {
        self.board.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn latest(&self) -> (u64, StatusChangedPayload) {
        let board = self.lock();
        (board.version, board.latest.clone())
    }

    pub fn publish(&self, status: StatusChangedPayload) {
        let mut board = self.lock();
        let same = StatusChangedPayload { timestamp_utc: board.latest.timestamp_utc, ..status.clone() } == board.latest;
        board.latest = status;
        if !same || board.version == 0 {
            board.version += 1;
            self.changed.notify_all();
        }
    }

    /// The last message every client gets before the service ends.
    pub fn announce_stop(&self, stopping: ServiceStoppingPayload) {
        self.lock().stopping = Some(stopping);
        self.changed.notify_all();
    }

    pub fn wait_after(&self, version: u64, timeout: Duration) -> Update {
        let deadline = Instant::now() + timeout;
        let mut board = self.lock();
        loop {
            if board.version != version {
                return Update::Status(board.version, Box::new(board.latest.clone()));
            }
            if let Some(stopping) = &board.stopping {
                return Update::Stopping(stopping.clone());
            }
            let now = Instant::now();
            if now >= deadline {
                return Update::None;
            }
            board = self.changed.wait_timeout(board, deadline - now).unwrap_or_else(|p| p.into_inner()).0;
        }
    }
}

fn text(value: Option<&String>) -> Option<&str> {
    value.map(|v| v.trim()).filter(|v| !v.is_empty())
}

fn diagnostics(mount: &MountedVolumeState) -> impl Iterator<Item = &NativeWriteDiagnostic> {
    mount.native_write_diagnostics.iter().flatten()
}

/// Why this mount needs or needed recovery, most serious reason first.
fn recovery_reason(mount: &MountedVolumeState) -> Option<String> {
    if let Some(reason) = text(mount.recovery_reason.as_ref()) {
        return Some(reason.to_string());
    }
    diagnostics(mount)
        .filter(|d| text(d.recovery_reason.as_ref()).is_some())
        .min_by_key(|d| (get_priority(d.recovery_reason.as_deref()), !d.is_fail_closed, to_lower_invariant(&d.code)))
        .and_then(|d| text(d.recovery_reason.as_ref()).map(str::to_string))
}

fn recovery_action(mount: &MountedVolumeState, reason: Option<&str>) -> Option<String> {
    if let Some(action) = text(mount.last_recovery_action.as_ref()) {
        return Some(action.to_string());
    }
    diagnostics(mount)
        .filter(|d| text(d.recovery_action.as_ref()).is_some())
        .filter(|d| reason.is_none_or(|r| d.recovery_reason.as_deref().is_some_and(|x| eq_ignore_case(x, r))))
        .min_by_key(|d| (!d.is_fail_closed, to_lower_invariant(&d.code)))
        .and_then(|d| text(d.recovery_action.as_ref()).map(str::to_string))
}

/// Plain-language explanations of the recovery reasons the mount program reports.
const EXPLANATIONS: [(&str, &str); 33] = [
    ("CommitTimedOut", "a write transaction exceeded the safety timeout"),
    ("CommitNotWritable", "the write path is not writable"),
    ("CommitModelNotCanonical", "the native commit path is not canonical and was blocked by policy"),
    ("CommitNotReady", "native metadata state is not ready for commit"),
    ("CommitAllocationFailed", "storage allocation failed during commit"),
    ("CommitInvariantFailed", "consistency checks failed before commit"),
    ("CommitPersistOrFlushFailed", "commit data could not be persisted or flushed"),
    ("CommitCheckpointWriteFailed", "checkpoint write failed"),
    ("CommitCheckpointFlushFailed", "checkpoint flush failed"),
    ("NativeWriteBootstrapFailed", "native write bootstrap failed before commit-ready state"),
    ("ContainerStateLoadFailed", "container superblock state could not be loaded for native write"),
    ("ObjectMapLoadFailed", "object-map state could not be loaded for native write"),
    ("SpacemanStateLoadFailed", "spaceman state could not be loaded for native write"),
    ("VolumeStateLoadFailed", "volume state could not be loaded for native write"),
    ("PersistentStateLoadFailed", "persistent state could not be loaded for native write"),
    ("RootStateInvalid", "root inode/path state failed validation"),
    ("IntegrityCheckFailedOnMount", "mount-time integrity checks failed"),
    ("IntegrityMissingAllocationMap", "APFS allocation map proof is missing for physical-media write mode"),
    ("PersistentStateAheadOfSuperblock", "persistent state checkpoint is ahead of superblock checkpoint and requires replay"),
    (
        "PersistentStateBehindSuperblock",
        "persistent state checkpoint is behind superblock checkpoint and requires conservative recovery",
    ),
    ("RecoveryLoadVolumeStateFailed", "recovery could not load volume state"),
    ("RecoveryPersistentStateLoadFailed", "recovery could not load persistent state"),
    ("ReplayIntegrityCheckFailed", "replay failed integrity validation"),
    ("ReplayMetadataStateMissing", "replay metadata was incomplete or missing"),
    ("ReplayXidWindowInvalid", "replay xid state was inconsistent"),
    ("ReplayCommitBlobInvalid", "replay commit metadata was invalid"),
    ("ReplayCommitBlobReadFailed", "replay commit payload could not be read"),
    ("ReplayCheckpointWriteFailed", "replay failed to write checkpoint state"),
    ("ReplayCheckpointFlushFailed", "replay failed while flushing checkpoint state"),
    ("RecoveryMarkerDirty", "a previous session ended before commit finalized"),
    ("RecoveryRequired", "native recovery is required before writes can continue"),
    ("WriteDeviceNotAllowed", "device was not allow-listed for canonical writable mode"),
    ("WriteGateBlocked", "write-gate policy no longer allows writable mode for this volume/device"),
];

fn reason_suffix(reason: Option<&str>) -> String {
    let Some(reason) = reason else { return String::new() };
    match EXPLANATIONS.iter().find(|(name, _)| *name == reason) {
        Some((_, explanation)) => format!(" (reason={reason}; {explanation})"),
        None => format!(" (reason={reason})"),
    }
}

/// Texts about mounts that are not (fully) writable, most serious first.
fn mount_warnings(mounts: &[MountedVolumeState], recovery_policy: &str) -> Vec<String> {
    let mut ordered: Vec<_> = mounts.iter().map(|m| (recovery_reason(m), m)).collect();
    ordered.sort_by_cached_key(|(reason, m)| (get_priority(reason.as_deref()), to_lower_invariant(&m.mount_point)));
    let mut warnings = Vec::new();
    for (reason, mount) in ordered {
        let at = &mount.mount_point;
        for (list, what) in [
            (&mount.write_incompatibilities, "write incompatibilities"),
            (&mount.write_unsupported_features, "unsupported write features"),
        ] {
            let details: Vec<&str> = list.iter().flatten().map(String::as_str).filter(|x| !x.trim().is_empty()).collect();
            if !details.is_empty() {
                warnings.push(format!("'{at}' has {what}: {}", details.join(" ")));
            }
        }
        let why = reason_suffix(reason.as_deref());
        let writable = mount.access_mode == MountAccessMode::ReadWrite;
        if mount.native_write_safety_state == NativeWriteSafetyState::RecoveryBlocked {
            let action = recovery_action(mount, reason.as_deref()).map(|a| format!(" (action={a})")).unwrap_or_default();
            warnings.push(format!("Native write is safety-blocked for '{at}'{why}{action}."));
        } else if mount.native_write_readiness == NativeWriteReadiness::Degraded {
            warnings.push(format!(
                "Native write is degraded for '{at}'; keeping mount read-only (recoveryPolicy={recovery_policy}){why}."
            ));
        } else if mount.native_write_readiness == NativeWriteReadiness::RecoveryMode {
            warnings.push(if writable {
                format!("Recovery is active for '{at}' in best-effort mode; native writes remain enabled{why}.")
            } else {
                format!("Recovery is active for '{at}'; native writes are blocked until recovery clears{why}.")
            });
        } else if mount.recovery_active && !writable {
            warnings.push(format!("Recovery marker is active for '{at}'; mounted read-only for safety{why}."));
        }
    }
    let mut draining: Vec<&str> = mounts.iter().filter(|m| m.shutdown_drain_active).map(|m| m.mount_point.as_str()).collect();
    if !draining.is_empty() {
        draining.sort_by_cached_key(|point| to_lower_invariant(point));
        warnings.push(format!(
            "Native shutdown drain is active for {}; new mutation callbacks are blocked until shutdown completes (in-flight={}).",
            draining.join(", "),
            mounts.iter().map(|m| m.in_flight_mutation_callbacks.max(0)).sum::<i32>()
        ));
    }
    warnings
}

fn merged(lists: impl Iterator<Item = Option<Vec<String>>>) -> Option<Vec<String>> {
    let mut all: Vec<String> = lists.flatten().flatten().filter(|x| !x.trim().is_empty()).collect();
    all.sort_by_cached_key(|x| to_lower_invariant(x));
    all.dedup_by(|a, b| eq_ignore_case(a, b));
    Some(all)
}

/// Everything besides the mounts that goes into a status.
#[derive(Clone, Default)]
pub struct Context {
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub compatibility: Vec<String>,
    pub inventory: Option<Vec<DeviceInventory>>,
    pub generation: i64,
    pub recovery_policy: String,
    pub journal_root_ready: bool,
}

/// Builds the status for the given mounts.
pub fn build(mounts: &[MountedVolumeState], context: Context) -> StatusChangedPayload {
    let writable = mounts.iter().any(|m| m.access_mode == MountAccessMode::ReadWrite);
    let state = match (&context.error, mounts.is_empty()) {
        (Some(_), _) => RuntimeState::Error,
        (None, true) => RuntimeState::Idle,
        (None, false) if writable => RuntimeState::MountedRw,
        (None, false) => RuntimeState::MountedRo,
    };
    let mut compatibility = context.compatibility;
    compatibility.extend(mount_warnings(mounts, &context.recovery_policy));
    let mut seen = std::collections::HashSet::new();
    compatibility.retain(|warning| seen.insert(to_lower_invariant(warning)));
    compatibility.sort_by_cached_key(|w| match try_extract_reason_token(Some(w)) {
        Some(token) => get_priority(Some(&token)),
        None => 4,
    });
    let mut points: Vec<String> = mounts.iter().map(|m| m.mount_point.clone()).collect();
    points.sort_by_cached_key(|p| to_lower_invariant(p));

    let mut status = StatusChangedPayload::new(
        state,
        points,
        context.error.clone(),
        DateTime::utc_now(),
        context.warnings,
        writable && context.error.is_none(),
        compatibility,
    );
    status.write_incompatibilities = merged(mounts.iter().map(|m| m.write_incompatibilities.clone()));
    status.write_unsupported_features = merged(mounts.iter().map(|m| m.write_unsupported_features.clone()));
    if !mounts.is_empty() {
        let mut backend = mounts.iter().map(|m| m.write_backend.as_str());
        let named = backend.find(|b| !is_null_or_white_space(Some(b)) && !eq_ignore_case(b, "Disabled"));
        status.write_backend = named.unwrap_or("Disabled").to_string();
        let highest = |value: fn(&MountedVolumeState) -> i32| mounts.iter().map(value).max().unwrap_or(0);
        status.commit_model = apfs_ipc::net_enum::NetEnum::from_raw(highest(|m| m.commit_model as i32));
        status.native_write_readiness = apfs_ipc::net_enum::NetEnum::from_raw(highest(|m| m.native_write_readiness as i32));
        status.native_write_engine_state =
            apfs_ipc::net_enum::NetEnum::from_raw(highest(|m| m.native_write_engine_state as i32));
        status.native_write_validation_state =
            apfs_ipc::net_enum::NetEnum::from_raw(highest(|m| m.native_write_validation_state as i32));
        status.native_write_safety_state =
            apfs_ipc::net_enum::NetEnum::from_raw(highest(|m| m.native_write_safety_state as i32));
    }
    let mut diagnostics: Vec<NativeWriteDiagnostic> =
        mounts.iter().flat_map(diagnostics).filter(|d| !d.code.trim().is_empty()).cloned().collect();
    diagnostics.sort_by_cached_key(|d| (to_lower_invariant(&d.code), to_lower_invariant(&d.scope)));
    diagnostics.dedup();
    status.native_write_diagnostics = Some(diagnostics);
    status.recovery_active = mounts.iter().any(|m| m.recovery_active);
    let primary = mounts.iter().filter_map(|m| recovery_reason(m).map(|reason| (reason, m))).min_by_key(|(reason, m)| {
        (get_priority(Some(reason)), -(m.native_write_readiness as i32), to_lower_invariant(&m.mount_point))
    });
    if let Some((reason, mount)) = primary {
        status.last_recovery_action = recovery_action(mount, Some(&reason));
        status.recovery_reason = Some(reason);
    }
    status.last_commit_xid = mounts.iter().filter_map(|m| m.last_commit_xid).max();
    status.dirty_transaction_count = mounts.iter().map(|m| m.dirty_transaction_count.max(0)).sum();
    status.shutdown_drain_active = mounts.iter().any(|m| m.shutdown_drain_active);
    status.in_flight_mutation_callbacks = mounts.iter().map(|m| m.in_flight_mutation_callbacks.max(0)).sum();
    status.mounted_volumes = Some(projection::from_mounts(mounts));
    status.connected_inventory = context.inventory;
    status.inventory_generation = Some(context.generation);
    status.volume_management_ready_images = Some(Vec::new());
    status.management_journal_root_inspected = context.journal_root_ready;
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(letter: &str, mode: MountAccessMode) -> MountedVolumeState {
        MountedVolumeState::new(format!("apfs-vol:{letter}"), format!("{letter}:"), mode)
    }

    #[test]
    fn state_and_warnings_follow_the_mounts() {
        assert!(build(&[], Context::default()).state.is(RuntimeState::Idle));
        let mut blocked = mount("X", MountAccessMode::ReadOnly);
        blocked.native_write_safety_state = NativeWriteSafetyState::RecoveryBlocked;
        blocked.recovery_reason = Some("RecoveryRequired".into());
        blocked.last_recovery_action = Some("Replay".into());
        let status = build(&[blocked, mount("W", MountAccessMode::ReadWrite)], Context::default());
        assert!(status.state.is(RuntimeState::MountedRw) && status.write_enabled);
        assert_eq!(status.mount_points, ["W:", "X:"]);
        assert_eq!(
            status.compatibility_warnings,
            ["Native write is safety-blocked for 'X:' (reason=RecoveryRequired; native recovery is required before writes can continue) (action=Replay)."]
        );
        let failed = build(&[mount("W", MountAccessMode::ReadWrite)], Context { error: Some("x".into()), ..Context::default() });
        assert!(failed.state.is(RuntimeState::Error) && !failed.write_enabled);
    }

    #[test]
    fn readers_see_each_change_once_and_the_stop_last() {
        let board = StatusBoard::default();
        board.publish(build(&[], Context::default()));
        let (version, _) = board.latest();
        board.publish(build(&[], Context::default()));
        assert!(matches!(board.wait_after(version, Duration::ZERO), Update::None));
        board.publish(build(&[mount("W", MountAccessMode::ReadOnly)], Context::default()));
        board.announce_stop(ServiceStoppingPayload::default());
        let Update::Status(next, _) = board.wait_after(version, Duration::ZERO) else { panic!("status first") };
        assert!(matches!(board.wait_after(next, Duration::ZERO), Update::Stopping(_)));
    }
}
