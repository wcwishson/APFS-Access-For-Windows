//! Stopping an FsHost
//! (graceful request, bounded grace, enforced termination), proving its exact exit, releasing
//! its resources, and the background exit observer that keeps retrying when exit is not yet
//! provable (1.0.7 ~1959-2512, 3022-3160, 3330-3353, 4375-4582 and the GracefulStop partial).
//!
//! The 1.0.7 `async` members are synchronous here: the observer runs on its own thread and the
//! waits are bounded sleeps/handle waits, exactly as the 1.0.7 delays and timeouts bound them.
//! `_disposeFinalizationSync` is [`NativeApfsBackend::finalization_lock`]; the `_NoLock`
//! members expect the caller to hold it, as in 1.0.7.

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use apfs_json::{Duplicates, ReadOptions, Value};
use apfs_model::models::{
    MountAccessMode, MountedVolumeState, NativeWriteDiagnostic, NativeWriteReadiness, NativeWriteSafetyState,
};
use apfs_win::drives::{probe_mount_point, MountNamespaceObservation, MountProbeHooks};
use apfs_win::launch::ChildProcess;

use crate::cancel::CancelToken;
use crate::container_control_channel;
use crate::native_apfs_backend::{
    HostExitObserver, NativeApfsBackend, HOST_EXIT_OBSERVER_INITIAL_RETRY_DELAY, HOST_EXIT_OBSERVER_WAIT_SLICE,
    MAX_HOST_EXIT_OBSERVER_PROOF_ATTEMPTS,
};
use crate::runtime_status::is_write_backend_mode;
use crate::state::{HostProcessState, HostStopResult};
use crate::sync::Completion;

type ProbePid<T> = Arc<dyn Fn(i32) -> Option<T> + Send + Sync>;
type ProbeProcess<T> = Arc<dyn Fn(&ChildProcess) -> T + Send + Sync>;
type WaitHook = Arc<dyn Fn(&ChildProcess, Duration) -> bool + Send + Sync>;
type MountVisibleHook = Arc<dyn Fn(&str) -> bool + Send + Sync>;
type SourceAdmissionHook = Arc<dyn Fn(&str, &apfs_model::options::ServiceHostOptions) -> Option<String> + Send + Sync>;

/// The host-lifecycle members of `HostProcessLifecycleTestHooks`. A hook that panics counts
/// as the 1.0.7 hook throwing: the observation is unavailable and ownership is retained.
#[derive(Clone, Default)]
pub struct HostLifecycleHooks {
    /// `ProbeSystemProcessPresence`: `Some(isEnumerated)` or `None` (probe unavailable).
    pub probe_system_process_presence: Option<ProbePid<bool>>,
    pub probe_fallback_system_process_presence: Option<ProbePid<bool>>,
    pub probe_exact_process_handle_exit: Option<ProbeProcess<Option<bool>>>,
    pub probe_process_creation_time: Option<ProbePid<i64>>,
    pub wait_for_exit: Option<WaitHook>,
    pub kill_process: Option<ProbeProcess<bool>>,
    /// `IsMountVisible`: replaces the mount-namespace probe (`true` = Present).
    pub is_mount_visible: Option<MountVisibleHook>,
    /// Replaces the DOS-device check behind `IsDriveVisible` (test seam; 1.0.7 had none).
    pub is_drive_visible: Option<MountVisibleHook>,
    pub before_observer_proof: Option<ProbeProcess<()>>,
    /// `SourceAdmission(device, options)`: replaces the native write-source check (`None` = admitted).
    pub source_admission: Option<SourceAdmissionHook>,
}

impl std::fmt::Debug for HostLifecycleHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostLifecycleHooks").finish_non_exhaustive()
    }
}

/// Runs a test hook; a panic is the 1.0.7 hook throwing.
pub(crate) fn guarded<T>(call: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).ok()
}

/// `Stopwatch.GetTimestamp()` as a nonzero monotonic value (0 keeps meaning "not requested").
pub(crate) fn stopwatch_timestamp() -> i64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    let base = *BASE.get_or_init(Instant::now);
    i64::try_from(base.elapsed().as_nanos()).unwrap_or(i64::MAX).max(1)
}

/// `Stopwatch.GetElapsedTime(timestamp)`.
pub(crate) fn elapsed_since(timestamp: i64) -> Duration {
    let now = stopwatch_timestamp();
    Duration::from_nanos(u64::try_from(now.saturating_sub(timestamp)).unwrap_or(0))
}

pub fn describe_host_stop_result(result: &HostStopResult) -> String {
    let code = result.exit_code.map_or_else(|| "unknown".to_string(), |code| code.to_string());
    if !result.process_exited {
        "FsHost remained alive after the bounded stop attempt; ownership was retained".to_string()
    } else if result.forced_kill {
        format!("FsHost required a forced stop (exitCode={code})")
    } else {
        format!("FsHost exited (exitCode={code})")
    }
}

/// `TryGetHostExitCode(Process)`.
fn process_exit_code(process: &ChildProcess) -> Option<i32> {
    if process.has_exited() {
        process.exit_code()
    } else {
        None
    }
}

/// `TryGetHostExitCode(HostProcessState)`.
// Callers: the mount and unmount groups (still being ported).
#[allow(dead_code)]
pub(crate) fn host_exit_code(host: &HostProcessState) -> Option<i32> {
    match &host.guardian {
        Some(guardian) => guardian.try_observe_process_exit().1,
        None => process_exit_code(&host.process),
    }
}

/// `NormalizeMountPoint(mountPoint)`: `"<LETTER>:\"` from the first character; blank stays
/// blank (trimmed).
pub fn normalize_mount_point(mount_point: &str) -> String {
    let trimmed = mount_point.trim();
    match trimmed.chars().next() {
        Some(letter) => format!("{}:\\", letter.to_uppercase()),
        None => String::new(),
    }
}

/// `NotifyShellDriveRemoved(mountPoint)`: best-effort Explorer refresh for a drive letter.
pub(crate) fn notify_shell_drive_removed(mount_point: &str) {
    let normalized = normalize_mount_point(mount_point);
    let mut chars = normalized.chars();
    let (Some(letter), Some(':')) = (chars.next(), chars.next()) else { return };
    let index = u32::from(letter.to_ascii_uppercase()).wrapping_sub(u32::from('A'));
    if index < 26 {
        apfs_win::drives::notify_drive_removed(index, &normalized);
    }
}

/// `MarkUnexpectedHostStop(mountedState, stopResult)`: the mount stays listed, read-only and
/// blocked from remounting, with a diagnostic saying pending writes were not proven durable.
pub(crate) fn mark_unexpected_host_stop(mut mount: MountedVolumeState, stop_result: &HostStopResult) -> MountedVolumeState {
    let exit_detail = match stop_result.exit_code {
        Some(code) => format!("FsHost exited with code {code}."),
        None => "FsHost exited without a readable exit code.".to_string(),
    };
    let mut diagnostic =
        NativeWriteDiagnostic::new("FsHostUnexpectedExit", format!("{exit_detail} Pending writes were not proven durable."));
    diagnostic.is_fail_closed = true;
    diagnostic.scope = "Runtime:HostStop".to_string();
    diagnostic.recovery_reason = Some("FsHostExitedUnexpectedly".to_string());
    diagnostic.recovery_action = Some("RemountBlockedUntilFix".to_string());
    mount.native_write_diagnostics.get_or_insert_with(Vec::new).push(diagnostic);
    mount.access_mode = MountAccessMode::ReadOnly;
    mount.write_backend = "Disabled".to_string();
    mount.native_write_readiness = NativeWriteReadiness::RecoveryMode;
    mount.recovery_active = true;
    mount.recovery_reason = Some("FsHostExitedUnexpectedly".to_string());
    mount.native_write_safety_state = NativeWriteSafetyState::RecoveryBlocked;
    mount.last_recovery_action = Some("RemountBlockedUntilFix".to_string());
    mount.host_process_creation_time_file_time_utc = 0;
    mount
}

/// `TrySignalHostStop(host)`: stamps the first stop request and deletes the lifetime file
/// (the graceful request; the retained sentinel handle stays open).
pub(crate) fn try_signal_host_stop(host: &HostProcessState) {
    let _ = host.stop_requested_timestamp.compare_exchange(0, stopwatch_timestamp(), Ordering::SeqCst, Ordering::SeqCst);
    delete_file_best_effort(&host.lifetime_file_path);
}

pub(crate) fn delete_file_best_effort(path: &str) {
    if !path.is_empty() && std::path::Path::new(path).is_file() {
        let _ = std::fs::remove_file(path);
    }
}

/// `TryReadHostTerminalProof(host, out durable)`: `Some(durable)` when the original launch's
/// sidecar proves a terminal (released) native state; `None` is Unknown.
pub(crate) fn try_read_host_terminal_proof(host: &HostProcessState) -> Option<bool> {
    let path = std::path::Path::new(&host.status_file_path);
    let metadata = std::fs::metadata(path).ok()?;
    let launch_time = host.process_creation_time_file_time_utc.filter(|time| *time > 0)?;
    if metadata.len() == 0 || metadata.len() > 1_048_576 {
        return None;
    }
    let written = crate::platform::system_time_to_file_time(metadata.modified().ok()?);
    if written < launch_time {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    let text = std::str::from_utf8(bytes).ok()?;
    // JsonDocument MaxDepth 32 + HasDuplicateStatusFields (ordinal, anywhere).
    let options = ReadOptions { case_insensitive: false, duplicates: Duplicates::RejectOrdinal, max_depth: 32 };
    let root = apfs_json::parse(text, &options).ok()?;
    if !matches!(root, Value::Object(_)) {
        return None;
    }
    if let Some(container_uuid) = &host.container_uuid {
        let status = crate::apfs_container_status::parse(text).ok()?;
        if status.container_uuid != *container_uuid
            || status.owner_pid != host.process_id
            || status.owner_start_file_time_utc != launch_time
            || status.lease_held
            || !status.volumes.is_empty()
        {
            return None;
        }
        // Native exit zero separately attests DrainAndStop; empty terminal peers attest release.
        return Some(!status.recovery_required);
    }
    let int32 = |name: &str| root.get(name)?.as_i64().and_then(|v| i32::try_from(v).ok());
    let uint64 = |name: &str| root.get(name)?.as_u64();
    let boolean = |name: &str| root.get(name)?.as_bool();
    if int32("hostPid")? != host.process_id || boolean("mountReady")? {
        return None;
    }
    let dirty = uint64("dirtyTransactionCount")?;
    let callbacks = uint64("inFlightMutationCallbacks")?;
    let close_deferred = boolean("closeCommitDeferred")?;
    let deferred_requested = boolean("deferredCommitRequested")?;
    let deferred_in_flight = boolean("deferredCommitInFlight")?;
    boolean("shutdownDrainActive")?;
    let wal_valid = boolean("walRecoveryStateValid")?;
    let accepted = uint64("walAcceptedSequence")?;
    let apfs_durable = uint64("walApfsDurableSequence")?;
    let cleanup = uint64("walCleanupSequence")?;
    let spool_dirty = uint64("payloadSpoolDirtyRangeCount")?;
    let spool_index_dirty = boolean("payloadSpoolIndexDirty")?;
    let spool_recovery = boolean("payloadSpoolRecoveryRequired")?;
    if cleanup > apfs_durable || apfs_durable > accepted {
        return None;
    }
    Some(
        dirty == 0
            && callbacks == 0
            && !close_deferred
            && !deferred_requested
            && !deferred_in_flight
            && wal_valid
            && accepted == apfs_durable
            && accepted == cleanup
            && spool_dirty == 0
            && !spool_index_dirty
            && !spool_recovery,
    )
}

// Several members are called only by the mount/unmount groups that are still being ported.
#[allow(dead_code)]
impl NativeApfsBackend {
    // ---- exit proof -------------------------------------------------------------------------

    /// `TryProveProcessExited(HostProcessState, out exitCode)`.
    pub(crate) fn try_prove_host_exited(&self, host: &HostProcessState) -> (bool, Option<i32>) {
        if let Some(guardian) = &host.guardian {
            return guardian.try_observe_process_exit();
        }
        self.try_prove_process_exited(&host.process, host.process_id, host.process_creation_time_file_time_utc)
    }

    /// `TryProveProcessExited(process, processId, launchCreationTime, out exitCode)`: exit is
    /// proven only when the exact handle is signaled AND Windows no longer enumerates the
    /// original process (absent PID, or the PID now belongs to a newer process).
    pub(crate) fn try_prove_process_exited(
        &self,
        process: &ChildProcess,
        process_id: i32,
        launch_creation_time_file_time_utc: Option<i64>,
    ) -> (bool, Option<i32>) {
        if !process.has_exited() {
            return (false, None);
        }
        if self.try_probe_exact_process_handle_exit(process) == Some(false) {
            // Contradictory observations fail closed.
            return (false, None);
        }
        if process_id <= 0 {
            self.write_lifecycle_diagnostic(
                "host-exit-proof-unavailable",
                None,
                None,
                Some("The exact process ID was unavailable, so handle state alone was not accepted as exit proof."),
            );
            return (false, None);
        }
        let enumerated = self
            .try_probe_system_process_presence(process_id)
            .or_else(|| self.try_probe_fallback_system_process_presence(process_id));
        let Some(enumerated) = enumerated else {
            self.write_lifecycle_diagnostic(
                "host-exit-proof-unavailable",
                None,
                None,
                Some("Both independent system process enumeration probes failed; exact handle state was not accepted as exit proof."),
            );
            return (false, None);
        };
        if !enumerated {
            return (true, process_exit_code(process));
        }
        // A live process with the same PID is not necessarily the original host: compare its
        // immutable creation time; unreadable identity fails closed.
        let current = launch_creation_time_file_time_utc.and_then(|_| self.try_probe_process_creation_time(process_id));
        let (Some(launch), Some(current)) = (launch_creation_time_file_time_utc, current) else {
            self.write_lifecycle_diagnostic(
                "host-exit-proof-unavailable",
                None,
                None,
                Some(&format!(
                    "PID {process_id} remained enumerated, but its immutable creation time could not be independently verified."
                )),
            );
            return (false, None);
        };
        if current == launch {
            // Termination limbo: the handle is signaled while Windows keeps the original row.
            return (false, None);
        }
        (true, process_exit_code(process))
    }

    fn try_probe_system_process_presence(&self, process_id: i32) -> Option<bool> {
        match &self.lifecycle_hooks.probe_system_process_presence {
            Some(probe) => guarded(|| probe(process_id)).flatten(),
            None => apfs_win::process::try_is_enumerated(process_id),
        }
    }

    fn try_probe_fallback_system_process_presence(&self, process_id: i32) -> Option<bool> {
        match &self.lifecycle_hooks.probe_fallback_system_process_presence {
            Some(probe) => guarded(|| probe(process_id)).flatten(),
            None => apfs_win::process::toolhelp_try_is_enumerated(process_id),
        }
    }

    pub(crate) fn try_probe_exact_process_handle_exit(&self, process: &ChildProcess) -> Option<bool> {
        match &self.lifecycle_hooks.probe_exact_process_handle_exit {
            Some(probe) => guarded(|| probe(process)).flatten(),
            None => apfs_win::process::try_has_exited(process.handle()),
        }
    }

    pub(crate) fn try_probe_process_creation_time(&self, process_id: i32) -> Option<i64> {
        match &self.lifecycle_hooks.probe_process_creation_time {
            Some(probe) => guarded(|| probe(process_id)).flatten(),
            None => apfs_win::process::try_get_creation_time(process_id),
        }
    }

    pub(crate) fn wait_for_process_exit(&self, process: &ChildProcess, timeout: Duration) -> bool {
        match &self.lifecycle_hooks.wait_for_exit {
            Some(wait) => guarded(|| wait(process, timeout)).unwrap_or(false),
            None => process.wait_for_exit(Some(timeout.max(Duration::from_millis(1)))),
        }
    }

    /// `TryKillProcess(process)`. Only reached without a guardian; the guardian's job owns the
    /// process tree otherwise.
    pub(crate) fn try_kill_process(&self, process: &ChildProcess) -> bool {
        match &self.lifecycle_hooks.kill_process {
            Some(kill) => guarded(|| kill(process)).unwrap_or(false),
            None => !process.has_exited() && process.kill(),
        }
    }

    pub(crate) fn is_host_guardian_settled(&self, host: &HostProcessState) -> bool {
        match &host.guardian {
            Some(guardian) => guardian.is_settled(),
            None => self.try_prove_host_exited(host).0,
        }
    }

    pub(crate) fn probe_mount_namespace_for_cleanup(&self, mount_point: &str) -> MountNamespaceObservation {
        if let Some(visible) = &self.lifecycle_hooks.is_mount_visible {
            return match guarded(|| visible(mount_point)) {
                Some(true) => MountNamespaceObservation::Present,
                Some(false) => MountNamespaceObservation::Absent,
                None => MountNamespaceObservation::Unknown,
            };
        }
        guarded(|| probe_mount_point(mount_point, &MountProbeHooks::default())).unwrap_or(MountNamespaceObservation::Unknown)
    }

    // ---- stop -------------------------------------------------------------------------------

    /// `EnforceHostTermination(host)`: never forces a native read-write writer or a host whose
    /// graceful drain was requested; otherwise terminates through the guardian (exit code 13)
    /// or, without one, the exact process handle.
    pub(crate) fn enforce_host_termination(&self, host: &HostProcessState) {
        if host.requested_access_mode == MountAccessMode::ReadWrite
            && is_write_backend_mode(host.configured_write_backend.as_deref(), "Native")
        {
            // A not-yet-published writer may already be replaying accepted WAL debt.
            host.graceful_stop_requested.store(1, Ordering::SeqCst);
        }
        if host.graceful_stop_requested.load(Ordering::SeqCst) != 0 {
            return;
        }
        host.forced_termination_requested.store(true, Ordering::SeqCst);
        match &host.guardian {
            Some(guardian) => {
                let _ = guardian.try_terminate(13);
            }
            None => {
                let _ = self.try_kill_process(&host.process);
            }
        }
    }

    fn wait_until_settled_or(&self, host: &HostProcessState, done: impl Fn() -> bool) {
        while !self.is_host_guardian_settled(host) && !done() {
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn stop_grace_elapsed(&self, host: &HostProcessState) -> bool {
        elapsed_since(host.stop_requested_timestamp.load(Ordering::SeqCst)) >= self.get_lifecycle_shutdown_timeout()
    }

    pub(crate) fn enforce_stopped_host_after_grace(&self, host: &HostProcessState) {
        try_signal_host_stop(host);
        self.wait_until_settled_or(host, || self.stop_grace_elapsed(host));
        if !self.is_host_guardian_settled(host) {
            self.enforce_host_termination(host);
        }
    }

    /// `StopHostProcessAsync(host, ct)`. The token is not consulted: once the graceful request
    /// is sent, cancellation cannot abandon enforcement.
    pub(crate) fn stop_host_process(self: &Arc<Self>, host: &Arc<HostProcessState>, _cancel: &CancelToken) -> HostStopResult {
        if host.graceful_stop_requested.load(Ordering::SeqCst) != 0 {
            return self.wait_for_graceful_host_stop(host);
        }
        try_signal_host_stop(host);
        if !self.try_prove_host_exited(host).0 {
            let _ = self.wait_for_process_exit(&host.process, self.get_lifecycle_shutdown_timeout());
        }
        self.enforce_stopped_host_after_grace(host);
        if host.forced_termination_requested.load(Ordering::SeqCst) && !self.is_host_guardian_settled(host) {
            let wait = Instant::now();
            self.wait_until_settled_or(host, || wait.elapsed() >= Duration::from_secs(2));
        }
        let result = self.capture_host_stop_result(host);
        if !result.cleanup_proven() {
            if let Some(mount_point) = host.tracked_mount_point.as_deref().filter(|p| !p.trim().is_empty()) {
                self.ensure_host_exit_observer(mount_point, host);
            }
        }
        result
    }

    /// `StopMountedHostProcessAsync(host, ct)` (GracefulStop partial): the graceful decision is
    /// recorded before signaling so observers and disposal share it.
    pub(crate) fn stop_mounted_host_process(self: &Arc<Self>, host: &Arc<HostProcessState>, cancel: &CancelToken) -> HostStopResult {
        host.graceful_stop_requested.store(1, Ordering::SeqCst);
        self.stop_host_process(host, cancel)
    }

    /// `WaitForGracefulHostStopAsync(host)`: waits without forcing; the window only re-arms a
    /// diagnostic while the original owner keeps draining.
    pub(crate) fn wait_for_graceful_host_stop(&self, host: &Arc<HostProcessState>) -> HostStopResult {
        try_signal_host_stop(host);
        let window = self.get_lifecycle_shutdown_timeout();
        let mut observation = Instant::now();
        while !self.try_prove_host_exited(host).0 || !self.is_host_guardian_settled(host) {
            if observation.elapsed() >= window {
                self.write_lifecycle_diagnostic(
                    "host-graceful-drain-pending",
                    host.tracked_mount_point.as_deref(),
                    Some(host),
                    Some("The graceful observation window elapsed; the original owner and pending durability remain retained. No forced stop was requested."),
                );
                observation = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _sync = self.finalization_lock();
        self.capture_host_stop_result(host)
    }

    // ---- stop result and cleanup ------------------------------------------------------------

    /// `CaptureHostStopResult(host)`: the completed result once released; otherwise a fresh
    /// observation of exit, guardian settlement, mount namespace absence and terminal sidecar.
    pub(crate) fn capture_host_stop_result(&self, host: &Arc<HostProcessState>) -> HostStopResult {
        if let Some(completed) = host.completed_stop_result() {
            return completed;
        }
        let (exited, code) = self.try_prove_host_exited(host);
        let settled = exited && self.is_host_guardian_settled(host);
        let mut points: Vec<String> = if !host.original_mount_points.is_empty() {
            host.original_mount_points.clone()
        } else {
            host.tracked_mount_point.iter().filter(|p| !p.trim().is_empty()).cloned().collect()
        };
        if let Some(group) = self.container_groups.values().into_iter().find(|g| Arc::ptr_eq(&g.owner, host)) {
            let members = group.members.lock().unwrap_or_else(|p| p.into_inner());
            for key in members.keys() {
                if !points.iter().any(|p| apfs_win::ordinal::equals_ignore_case(p, &key.0)) {
                    points.push(key.0.clone());
                }
            }
        }
        let mount_absent = !points.is_empty()
            && points.iter().all(|point| self.probe_mount_namespace_for_cleanup(point) == MountNamespaceObservation::Absent);
        let terminal = if settled && mount_absent { try_read_host_terminal_proof(host) } else { None };
        let forced = host.forced_termination_requested.load(Ordering::SeqCst);
        HostStopResult {
            guardian_settled: settled,
            mount_absent,
            pending_durability_cleared: terminal == Some(true) && code == Some(0) && !forced,
            ..HostStopResult::new(exited, forced, if exited { code } else { None })
        }
    }

    /// `CleanupHostResources(host)`: releases everything tied to the exact launch once its
    /// cleanup is proven (or it never started). Returns whether ownership is released.
    pub(crate) fn cleanup_host_resources(&self, host: &Arc<HostProcessState>) -> bool {
        if host.completed_stop_result().is_some_and(|r| r.ownership_released) {
            return true;
        }
        let stop_requested = host.stop_requested_timestamp.load(Ordering::SeqCst);
        if self.try_prove_host_exited(host).0
            && !self.is_host_guardian_settled(host)
            && (stop_requested == 0 || elapsed_since(stop_requested) >= self.get_lifecycle_shutdown_timeout())
        {
            self.enforce_host_termination(host);
        }
        let proof = self.capture_host_stop_result(host);
        // No process was ever launched: there is no mount/native owner to settle.
        let never_started = host.process_id == 0 && host.guardian.is_none();
        if !never_started && !proof.cleanup_proven() {
            return false;
        }
        if let Some(guardian) = &host.guardian {
            guardian.dispose();
            if !guardian.ownership_released().is_released() {
                return false;
            }
        }
        if !host.try_claim_resource_cleanup() {
            return host.completed_stop_result().is_some_and(|r| r.ownership_released);
        }
        if let Some(sentinel) = &host.lifetime_sentinel {
            let _ = guarded(|| sentinel.dispose());
        }
        // The process handle and startup stderr reader close when their last reference drops.
        // The original guardian has settled before any lifetime/image lease is released.
        let leases_released = guarded(|| {
            if let Some(launch) = &host.ordinary_image_launch {
                launch.dispose();
            }
        });
        if leases_released.is_none() {
            host.reset_resource_cleanup_claim();
            return false;
        }
        delete_file_best_effort(&host.lifetime_file_path);
        delete_file_best_effort(&host.status_file_path);
        delete_file_best_effort(&host.startup_gate_file_path);
        container_control_channel::cleanup_endpoint(host.container_control_file_path.as_deref());
        if let Some(manifest) = &host.container_manifest_path {
            delete_file_best_effort(manifest);
        }
        host.set_completed_stop_result(Some(HostStopResult { ownership_released: true, ..proof }));
        true
    }

    // ---- exited-host sweep ------------------------------------------------------------------

    /// `IsDriveVisible(mountPoint)`: Mount Manager's DOS-device mapping, which never enters a
    /// (possibly unhealthy) file system provider.
    pub(crate) fn is_drive_visible(&self, mount_point: &str) -> bool {
        let normalized = normalize_mount_point(mount_point);
        match &self.lifecycle_hooks.is_drive_visible {
            Some(visible) => guarded(|| visible(&normalized)).unwrap_or(true),
            None => apfs_win::drives::has_dos_device(&normalized),
        }
    }

    /// `CleanupExitedHosts_NoLock()`: releases hosts whose exact exit is proven, marks mounts
    /// whose pending writes were not proven durable, then sweeps detached mounts and drained
    /// poisoned groups.
    pub(crate) fn cleanup_exited_hosts_no_lock(&self) {
        let _sync = self.finalization_lock();
        for (mount_point, host) in self.hosts.snapshot() {
            if !self.try_prove_host_exited(&host).0 {
                continue;
            }
            let retained_stop = self.capture_host_stop_result(&host);
            if !retained_stop.pending_durability_cleared {
                if let Some(mount) = self.mounts.get(&mount_point) {
                    if mount.access_mode == MountAccessMode::ReadWrite
                        || mount.recovery_reason.as_deref() != Some("FsHostExitedUnexpectedly")
                    {
                        self.mounts.insert(&mount_point, mark_unexpected_host_stop(mount, &retained_stop));
                        self.mount_state_version.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            if self.is_host_exit_observer_owned_no_lock(&host) {
                continue;
            }
            if self.cleanup_host_resources(&host) && self.try_remove_host(&mount_point, &host) {
                self.mount_state_version.fetch_add(1, Ordering::SeqCst);
                if self.mounts.contains_key(&mount_point) {
                    self.completed_host_stops.insert(&mount_point, self.capture_host_stop_result(&host));
                }
                let _ = self.cleanup_host_resources(&host);
            }
        }
        for (_, host) in self.retained_startup_hosts.snapshot() {
            if self.is_host_exit_observer_owned_no_lock(&host) || !self.try_prove_host_exited(&host).0 {
                continue;
            }
            if self.cleanup_host_resources(&host) && self.try_remove_retained_startup_host(&host) {
                self.mount_state_version.fetch_add(1, Ordering::SeqCst);
                let _ = self.cleanup_host_resources(&host);
            }
        }
        self.cleanup_detached_mounts_no_lock();
        self.reap_drained_poisoned_container_groups_no_lock();
    }

    /// `CleanupDetachedMounts_NoLock()`: forgets listed mounts nothing owns any more and whose
    /// drive letter is gone.
    pub(crate) fn cleanup_detached_mounts_no_lock(&self) {
        for mount_point in self.mounts.keys() {
            if self.hosts.contains_key(&mount_point)
                || self.has_retained_startup_host_no_lock(&mount_point)
                || self.completed_host_stops.contains_key(&mount_point)
                || self.is_container_group_mount_no_lock(&mount_point)
                || self.is_drive_visible(&mount_point)
            {
                continue;
            }
            if self.mounts.remove(&mount_point).is_some() {
                self.mount_state_version.fetch_add(1, Ordering::SeqCst);
                notify_shell_drive_removed(&mount_point);
            }
        }
    }

    // ---- tracking ---------------------------------------------------------------------------

    /// `TryRemoveHost(mountPoint, expectedHost)`: removes only that exact owner.
    pub(crate) fn try_remove_host(&self, mount_point: &str, expected: &Arc<HostProcessState>) -> bool {
        self.hosts.remove_if(mount_point, |current| Arc::ptr_eq(current, expected)).is_some()
    }

    pub(crate) fn try_remove_tracked_host(&self, mount_point: &str, expected: &Arc<HostProcessState>) -> bool {
        self.try_remove_host(mount_point, expected) || self.try_remove_retained_startup_host(expected)
    }

    pub(crate) fn try_remove_retained_startup_host(&self, expected: &Arc<HostProcessState>) -> bool {
        self.retained_startup_hosts
            .remove_if(&expected.tracking_key, |current| Arc::ptr_eq(current, expected))
            .is_some()
    }

    pub(crate) fn has_retained_startup_host_no_lock(&self, mount_point: &str) -> bool {
        self.retained_startup_hosts.values().iter().any(|host| {
            host.tracked_mount_point.as_deref().is_some_and(|p| apfs_win::ordinal::equals_ignore_case(p, mount_point))
        })
    }

    // ---- shutdown and finalization ------------------------------------------------------------

    pub(crate) fn try_finalize_proven_host_no_lock(&self, mount_point: &str, host: &Arc<HostProcessState>) -> bool {
        if self.is_host_exit_observer_owned_no_lock(host) {
            return false;
        }
        if !self.cleanup_host_resources(host) || !self.try_remove_tracked_host(mount_point, host) {
            return false;
        }
        self.finalize_removed_host(mount_point, host);
        true
    }

    /// The shared tail of every successful removal: bump the state version, drop cached
    /// status and keep the stop result for the still-listed mount.
    fn finalize_removed_host(&self, mount_point: &str, removed: &Arc<HostProcessState>) {
        self.mount_state_version.fetch_add(1, Ordering::SeqCst);
        if self.mounts.contains_key(mount_point) {
            self.completed_host_stops.insert(mount_point, self.capture_host_stop_result(removed));
        }
    }

    // ---- exit observer ----------------------------------------------------------------------

    pub(crate) fn is_host_exit_observer_owned_no_lock(&self, host: &HostProcessState) -> bool {
        self.host_exit_observers.contains_key(&host.tracking_key)
    }

    pub(crate) fn ensure_host_exit_observer(self: &Arc<Self>, mount_point: &str, host: &Arc<HostProcessState>) {
        let _sync = self.finalization_lock();
        self.ensure_host_exit_observer_no_lock(mount_point, host);
    }

    /// `EnsureHostExitObserver_NoLock(mountPoint, host)`: at most one observer per owner.
    pub(crate) fn ensure_host_exit_observer_no_lock(self: &Arc<Self>, mount_point: &str, host: &Arc<HostProcessState>) {
        let observer = Arc::new(HostExitObserver { tracking_key: host.tracking_key.clone(), finished: Completion::new() });
        if !self.host_exit_observers.try_add(&host.tracking_key, Arc::clone(&observer)) {
            return;
        }
        let backend = Arc::clone(self);
        let host = Arc::clone(host);
        let mount_point = mount_point.to_string();
        let running = Arc::clone(&observer);
        let spawned = std::thread::Builder::new()
            .name("apfs-host-exit-observer".into())
            .spawn(move || backend.run_host_exit_observer(&mount_point, &host, &running));
        if spawned.is_err() {
            // Without an observer thread ownership simply stays retained; free exactly this
            // slot so a later stop or disposal can try again.
            observer.finished.complete();
            self.remove_host_exit_observer_no_lock(&observer);
        }
    }

    /// `RunHostExitObserverAsync`: bounded proof attempts with exponential backoff (unbounded
    /// while a graceful drain is pending); finalizes the owner as soon as exit is proven.
    fn run_host_exit_observer(self: &Arc<Self>, mount_point: &str, host: &Arc<HostProcessState>, observer: &Arc<HostExitObserver>) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.observe_host_exit(mount_point, host, observer)));
        if outcome.is_err() {
            self.enforce_stopped_host_after_grace(host);
            self.write_lifecycle_diagnostic(
                "host-exit-observer-terminal",
                Some(mount_point),
                Some(host),
                Some("Observer stopped after an unexpected Panic; ownership remains retained."),
            );
        }
        observer.finished.complete();
        let _sync = self.finalization_lock();
        self.remove_host_exit_observer_no_lock(observer);
    }

    fn observe_host_exit(self: &Arc<Self>, mount_point: &str, host: &Arc<HostProcessState>, observer: &Arc<HostExitObserver>) {
        let mut proof_attempts = 0;
        let mut last_wait_failure: Option<&str> = None;
        let graceful = || host.graceful_stop_requested.load(Ordering::SeqCst) != 0;
        while graceful() || proof_attempts < MAX_HOST_EXIT_OBSERVER_PROOF_ATTEMPTS {
            proof_attempts = (proof_attempts + 1).min(MAX_HOST_EXIT_OBSERVER_PROOF_ATTEMPTS);
            if !host.process.wait_for_exit(Some(HOST_EXIT_OBSERVER_WAIT_SLICE)) {
                last_wait_failure = Some("TaskCanceledException");
            }
            if let Some(before) = &self.lifecycle_hooks.before_observer_proof {
                if guarded(|| before(&host.process)).is_none() {
                    self.write_lifecycle_diagnostic(
                        "host-exit-observer-terminal",
                        Some(mount_point),
                        Some(host),
                        Some(&format!("Observer proof callback failed after {proof_attempts} attempt(s): Panic.")),
                    );
                }
            }
            if host.stop_requested_timestamp.load(Ordering::SeqCst) != 0
                && self.stop_grace_elapsed(host)
                && !self.is_host_guardian_settled(host)
            {
                self.enforce_host_termination(host);
            }
            if self.try_prove_host_exited(host).0 {
                let _sync = self.finalization_lock();
                let released = self.cleanup_host_resources(host);
                let finalized = if released && self.try_remove_tracked_host(mount_point, host) {
                    self.finalize_removed_host(mount_point, host);
                    true
                } else {
                    let (reaped, retry_for_namespace) = self.try_reap_exited_container_group_by_owner_no_lock(host);
                    reaped || (!retry_for_namespace && released)
                };
                if finalized {
                    self.remove_host_exit_observer_no_lock(observer);
                    return;
                }
                last_wait_failure = Some("ContainerMountNamespaceStillPresent");
            }
            if proof_attempts >= MAX_HOST_EXIT_OBSERVER_PROOF_ATTEMPTS && !graceful() {
                let suffix = last_wait_failure.map(|f| format!(" Last wait failure: {f}.")).unwrap_or_default();
                self.write_lifecycle_diagnostic(
                    "host-exit-observer-terminal",
                    Some(mount_point),
                    Some(host),
                    Some(&format!(
                        "Exact process exit remained unproven after {proof_attempts} bounded observer attempt(s).{suffix}"
                    )),
                );
                return;
            }
            let factor = 2u32.saturating_pow(u32::try_from(proof_attempts - 1).unwrap_or(0));
            let delay = HOST_EXIT_OBSERVER_INITIAL_RETRY_DELAY.saturating_mul(factor).min(Duration::from_millis(2000));
            std::thread::sleep(delay);
        }
    }

    /// `RemoveHostExitObserver_NoLock(observerKey, completion)`: removes only that observer.
    pub(crate) fn remove_host_exit_observer_no_lock(&self, observer: &Arc<HostExitObserver>) {
        let _ = self.host_exit_observers.remove_if(&observer.tracking_key, |current| Arc::ptr_eq(current, observer));
    }
}

#[cfg(test)]
pub(crate) mod tests;
