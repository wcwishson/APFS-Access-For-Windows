//! Host lifecycle: stop results, terminal sidecar proof, exact exit proof, enforced
//! termination, finalization and the exit observer. Probes are injected through
//! [`HostLifecycleHooks`] so the outcomes are deterministic; the processes are real
//! short-lived `cmd.exe` children.

use std::os::windows::io::OwnedHandle;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfs_model::models::MountAccessMode;
use apfs_win::launch::ChildProcess;

use super::*;
use crate::native_apfs_backend::BackendSeams;
use crate::state::{HostProcessInit, HostProcessState, HostStopResult};
use crate::test_support::TempDir;

pub(crate) fn spawn(command: &str) -> Arc<ChildProcess> {
    let child = std::process::Command::new("cmd.exe")
        .args(["/c", command])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn cmd.exe");
    let pid = child.id();
    Arc::new(ChildProcess::from_handle(OwnedHandle::from(child), pid))
}

pub(crate) fn exited(code: i32) -> Arc<ChildProcess> {
    let process = spawn(&format!("exit {code}"));
    assert!(process.wait_for_exit(Some(Duration::from_secs(10))));
    process
}

/// Probes that prove an exited child gone and report every mount point absent.
pub(crate) fn proving_hooks() -> HostLifecycleHooks {
    HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| Some(false))),
        is_mount_visible: Some(Arc::new(|_| false)),
        ..Default::default()
    }
}

pub(crate) fn backend(dir: &TempDir, hooks: HostLifecycleHooks) -> Arc<NativeApfsBackend> {
    let options = apfs_model::options::ServiceHostOptions {
        native_auto_discover_physical_drives: false,
        native_host_stop_timeout_seconds: 1,
        ..Default::default()
    };
    let seams = BackendSeams {
        write_diagnostics_root: Some(dir.join("diag")),
        lifecycle_hooks: Some(hooks),
        ..Default::default()
    };
    NativeApfsBackend::with_seams(options, seams).expect("backend")
}

pub(crate) struct HostFiles {
    pub(crate) lifetime: String,
    pub(crate) gate: String,
    pub(crate) status: String,
}

pub(crate) fn host_files(dir: &TempDir, name: &str) -> HostFiles {
    let files = HostFiles {
        lifetime: dir.join(&format!("{name}.lifetime")),
        gate: dir.join(&format!("{name}.gate")),
        status: dir.join(&format!("{name}.status.json")),
    };
    std::fs::write(&files.lifetime, b"").unwrap();
    std::fs::write(&files.gate, b"").unwrap();
    files
}

pub(crate) fn host(process: Arc<ChildProcess>, files: &HostFiles, mode: MountAccessMode, backend: Option<&str>) -> Arc<HostProcessState> {
    Arc::new(HostProcessState::new(
        process,
        None,
        None,
        files.lifetime.clone(),
        files.gate.clone(),
        files.status.clone(),
        mode,
        backend.map(str::to_string),
        HostProcessInit::default(),
    ))
}

/// A single-host terminal sidecar for `pid`; `dirty` makes it terminal but not durable.
pub(crate) fn sidecar(pid: i32, dirty: u64) -> String {
    format!(
        concat!(
            "{{\"hostPid\":{},\"mountReady\":false,\"dirtyTransactionCount\":{},",
            "\"inFlightMutationCallbacks\":0,\"closeCommitDeferred\":false,\"deferredCommitRequested\":false,",
            "\"deferredCommitInFlight\":false,\"shutdownDrainActive\":false,\"walRecoveryStateValid\":true,",
            "\"walAcceptedSequence\":7,\"walApfsDurableSequence\":7,\"walCleanupSequence\":7,",
            "\"payloadSpoolDirtyRangeCount\":0,\"payloadSpoolIndexDirty\":false,\"payloadSpoolRecoveryRequired\":false}}"
        ),
        pid, dirty
    )
}

#[test]
fn stop_results_are_described_for_people() {
    assert_eq!(
        describe_host_stop_result(&HostStopResult::new(false, false, None)),
        "FsHost remained alive after the bounded stop attempt; ownership was retained"
    );
    assert_eq!(describe_host_stop_result(&HostStopResult::new(true, true, None)), "FsHost required a forced stop (exitCode=unknown)");
    assert_eq!(describe_host_stop_result(&HostStopResult::new(true, false, Some(0))), "FsHost exited (exitCode=0)");
}

#[test]
fn terminal_proof_reads_only_the_original_launch_sidecar() {
    let dir = TempDir::new("host-terminal-proof");
    let files = host_files(&dir, "h");
    let host = host(exited(0), &files, MountAccessMode::ReadOnly, None);
    let pid = host.process_id;
    let write = |text: &str| std::fs::write(&files.status, text).unwrap();

    write(&sidecar(pid, 0));
    assert_eq!(try_read_host_terminal_proof(&host), Some(true), "settled, durable sidecar");
    write(&sidecar(pid, 2));
    assert_eq!(try_read_host_terminal_proof(&host), Some(false), "terminal, but durability still pending");
    write(&sidecar(pid + 1, 0));
    assert_eq!(try_read_host_terminal_proof(&host), None, "another process's sidecar");
    write(&sidecar(pid, 0).replace("\"mountReady\":false", "\"mountReady\":true"));
    assert_eq!(try_read_host_terminal_proof(&host), None, "still mounted");
    write(&sidecar(pid, 0).replace("\"walCleanupSequence\":7", "\"walCleanupSequence\":8"));
    assert_eq!(try_read_host_terminal_proof(&host), None, "cleanup ahead of durability is incoherent");
    write(&sidecar(pid, 0).replace(",\"payloadSpoolRecoveryRequired\":false", ""));
    assert_eq!(try_read_host_terminal_proof(&host), None, "a missing field is Unknown");
    write(&sidecar(pid, 0).replace("{\"hostPid\"", "{\"mountReady\":false,\"hostPid\""));
    assert_eq!(try_read_host_terminal_proof(&host), None, "a duplicate field is Unknown");
    write("");
    assert_eq!(try_read_host_terminal_proof(&host), None, "an empty file is Unknown");

    write(&sidecar(pid, 0));
    let launch = host.process_creation_time_file_time_utc.unwrap();
    let before_launch = std::time::SystemTime::UNIX_EPOCH + Duration::from_nanos((launch - 10_000_000 - 116_444_736_000_000_000) as u64 * 100);
    std::fs::File::options().write(true).open(&files.status).unwrap().set_modified(before_launch).unwrap();
    assert_eq!(try_read_host_terminal_proof(&host), None, "a sidecar older than the launch is stale");
}

#[test]
fn exit_proof_needs_a_signaled_handle_and_a_gone_or_reused_pid() {
    let dir = TempDir::new("host-exit-proof");
    let process = exited(3);
    let pid = i32::try_from(process.id()).unwrap();
    let launch = process.start_time_file_time_utc();
    let prove = |hooks: HostLifecycleHooks| backend(&dir, hooks).try_prove_process_exited(&process, pid, launch);

    let gone = HostLifecycleHooks { probe_system_process_presence: Some(Arc::new(|_| Some(false))), ..Default::default() };
    assert_eq!(prove(gone), (true, Some(3)));

    let fallback = HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| None)),
        probe_fallback_system_process_presence: Some(Arc::new(|_| Some(false))),
        ..Default::default()
    };
    assert_eq!(prove(fallback), (true, Some(3)), "the toolhelp fallback is independent proof");

    let blind = HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| None)),
        probe_fallback_system_process_presence: Some(Arc::new(|_| panic!("probe failed"))),
        ..Default::default()
    };
    assert_eq!(prove(blind), (false, None), "no enumeration proof retains ownership");

    let same = launch.unwrap();
    let limbo = HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| Some(true))),
        probe_process_creation_time: Some(Arc::new(move |_| Some(same))),
        ..Default::default()
    };
    assert_eq!(prove(limbo), (false, None), "the original row is still enumerated");

    let reused = HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| Some(true))),
        probe_process_creation_time: Some(Arc::new(move |_| Some(same + 1))),
        ..Default::default()
    };
    assert_eq!(prove(reused), (true, Some(3)), "a newer process reused the PID");

    let contradictory = HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| Some(false))),
        probe_exact_process_handle_exit: Some(Arc::new(|_| Some(false))),
        ..Default::default()
    };
    assert_eq!(prove(contradictory), (false, None), "contradictory handle observations fail closed");

    let backend = backend(&dir, proving_hooks());
    assert_eq!(backend.try_prove_process_exited(&process, 0, launch), (false, None), "no PID, no proof");
    let running = spawn("ping -n 30 127.0.0.1");
    let running_pid = i32::try_from(running.id()).unwrap();
    assert_eq!(backend.try_prove_process_exited(&running, running_pid, running.start_time_file_time_utc()), (false, None));
    assert!(running.kill());
}

#[test]
fn enforcement_never_forces_a_native_writer() {
    let dir = TempDir::new("host-enforce");
    let kills = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&kills);
    let hooks = HostLifecycleHooks {
        kill_process: Some(Arc::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            true
        })),
        ..Default::default()
    };
    let backend = backend(&dir, hooks);
    let files = host_files(&dir, "h");

    let writer = host(exited(0), &files, MountAccessMode::ReadWrite, Some("native"));
    backend.enforce_host_termination(&writer);
    assert_eq!(writer.graceful_stop_requested.load(Ordering::SeqCst), 1, "a native writer may be replaying WAL debt");
    assert!(!writer.forced_termination_requested.load(Ordering::SeqCst));
    assert_eq!(kills.load(Ordering::SeqCst), 0);

    let reader = host(exited(0), &files, MountAccessMode::ReadOnly, None);
    backend.enforce_host_termination(&reader);
    assert!(reader.forced_termination_requested.load(Ordering::SeqCst));
    assert_eq!(kills.load(Ordering::SeqCst), 1);
}

#[test]
fn stop_signal_is_stamped_once_and_deletes_the_lifetime_file() {
    let dir = TempDir::new("host-signal");
    let files = host_files(&dir, "h");
    let host = host(exited(0), &files, MountAccessMode::ReadOnly, None);
    try_signal_host_stop(&host);
    let first = host.stop_requested_timestamp.load(Ordering::SeqCst);
    assert!(first > 0);
    assert!(!std::path::Path::new(&files.lifetime).exists());
    std::thread::sleep(Duration::from_millis(5));
    try_signal_host_stop(&host);
    assert_eq!(host.stop_requested_timestamp.load(Ordering::SeqCst), first);
    assert!(elapsed_since(first) >= Duration::from_millis(5));
}

#[test]
fn tracked_copy_keeps_every_member_and_evolves_alone() {
    let dir = TempDir::new("host-copy");
    let files = host_files(&dir, "h");
    let original = host(exited(0), &files, MountAccessMode::ReadOnly, None);
    original.stop_requested_timestamp.store(42, Ordering::SeqCst);
    let copy = original.with_tracked_mount_point("Q:");
    assert_eq!(copy.tracked_mount_point.as_deref(), Some("Q:"));
    assert_eq!(copy.tracking_key, original.tracking_key);
    assert_eq!(copy.process_id, original.process_id);
    assert_eq!(copy.stop_requested_timestamp.load(Ordering::SeqCst), 42);
    assert!(Arc::ptr_eq(&copy.process, &original.process));
    copy.graceful_stop_requested.store(1, Ordering::SeqCst);
    assert_eq!(original.graceful_stop_requested.load(Ordering::SeqCst), 0);
}

/// Stops a mount program that runs but was not listed yet.
fn stop_as(backend: &Arc<NativeApfsBackend>, mount_point: &str, started: &HostProcessState) -> HostStopResult {
    let host = Arc::new(started.with_tracked_mount_point(mount_point));
    backend.hosts.insert(mount_point, Arc::clone(&host));
    let result = backend.stop_host_process(&host, &CancelToken::new());
    if result.process_exited {
        let _sync = backend.finalization_lock();
        backend.try_finalize_proven_host_no_lock(mount_point, &host);
    } else {
        backend.ensure_host_exit_observer(mount_point, &host);
    }
    result
}

#[test]
fn a_proven_stop_releases_every_resource_once() {
    let dir = TempDir::new("host-stop-proven");
    let backend = backend(&dir, proving_hooks());
    let files = host_files(&dir, "h");
    let started = host(exited(0), &files, MountAccessMode::ReadOnly, None);
    std::fs::write(&files.status, sidecar(started.process_id, 0)).unwrap();

    let result = stop_as(&backend, "Q:", &started);
    assert!(result.process_exited && !result.forced_kill && result.cleanup_proven(), "{result:?}");
    assert!(result.pending_durability_cleared);
    assert!(!backend.hosts.contains_key("Q:"), "the finalized owner is no longer tracked");
    assert!(backend.host_exit_observers.is_empty());
    for path in [&files.lifetime, &files.gate, &files.status] {
        assert!(!std::path::Path::new(path).exists(), "{path} was released");
    }
    assert!(!backend.completed_host_stops.contains_key("Q:"), "no stop result kept for an unlisted mount");
}

#[test]
fn a_mount_that_is_still_visible_keeps_its_owner() {
    let dir = TempDir::new("host-stop-retained");
    let visible = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let seen = Arc::clone(&visible);
    let hooks = HostLifecycleHooks { is_mount_visible: Some(Arc::new(move |_| seen.load(Ordering::SeqCst))), ..proving_hooks() };
    let backend = backend(&dir, hooks);
    let files = host_files(&dir, "h");
    let started = host(exited(0), &files, MountAccessMode::ReadOnly, None);
    let result = stop_as(&backend, "Q:", &started);
    assert!(result.process_exited && !result.cleanup_proven());
    let tracked = backend.hosts.get("Q:").expect("ownership retained");
    assert!(tracked.completed_stop_result().is_none());
    assert!(std::path::Path::new(&files.gate).exists(), "resources are kept with the owner");
    assert_eq!(backend.host_exit_observers.len(), 1, "the unproven owner is handed to the exit observer");

    // Once the drive letter is gone, the observer lets go of the owner, also without a last word from it.
    visible.store(false, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !backend.hosts.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(backend.hosts.is_empty());
    assert!(!std::path::Path::new(&files.gate).exists());
}

#[test]
fn the_exit_observer_finalizes_a_host_once_it_exits() {
    let dir = TempDir::new("host-observer");
    let backend = backend(&dir, proving_hooks());
    let files = host_files(&dir, "h");
    let running = spawn("ping -n 2 127.0.0.1");
    let started = Arc::new(host(running, &files, MountAccessMode::ReadOnly, None).with_tracked_mount_point("Q:"));
    std::fs::write(&files.status, sidecar(started.process_id, 0)).unwrap();
    backend.hosts.insert("Q:", Arc::clone(&started));

    backend.ensure_host_exit_observer("Q:", &started);
    backend.ensure_host_exit_observer("Q:", &started);
    assert_eq!(backend.host_exit_observers.len(), 1, "one observer per owner");
    let deadline = Instant::now() + Duration::from_secs(20);
    while (backend.hosts.contains_key("Q:") || !backend.host_exit_observers.is_empty()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!backend.hosts.contains_key("Q:"), "the observer released the exited owner");
    assert!(backend.host_exit_observers.is_empty());
    assert!(started.completed_stop_result().is_some_and(|r| r.ownership_released));
}

#[test]
fn the_exit_observer_gives_up_without_releasing_ownership() {
    let dir = TempDir::new("host-observer-bounded");
    let hooks = HostLifecycleHooks {
        probe_system_process_presence: Some(Arc::new(|_| None)),
        probe_fallback_system_process_presence: Some(Arc::new(|_| None)),
        ..proving_hooks()
    };
    let backend = backend(&dir, hooks);
    let files = host_files(&dir, "h");
    let started = Arc::new(host(exited(0), &files, MountAccessMode::ReadOnly, None).with_tracked_mount_point("Q:"));
    backend.hosts.insert("Q:", Arc::clone(&started));

    backend.ensure_host_exit_observer("Q:", &started);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !backend.host_exit_observers.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(backend.host_exit_observers.is_empty(), "the bounded observer ended");
    assert!(backend.hosts.contains_key("Q:"), "unproven exit keeps the owner tracked");
    assert!(std::path::Path::new(&files.gate).exists());
}

#[test]
fn mount_points_normalize_to_a_drive_root() {
    assert_eq!(normalize_mount_point(" q:"), "Q:\\");
    assert_eq!(normalize_mount_point("R:\\folder"), "R:\\");
    assert_eq!(normalize_mount_point("   "), "");
}

fn listed_mount(mount_point: &str) -> apfs_model::models::MountedVolumeState {
    let mut mount = apfs_model::models::MountedVolumeState::new("vol", mount_point, MountAccessMode::ReadWrite);
    mount.mount_ready = true;
    mount.write_backend = "Native".to_string();
    mount
}

#[test]
fn the_sweep_marks_an_unproven_exit_and_lets_go_of_it() {
    let dir = TempDir::new("host-sweep-unproven");
    let backend = backend(&dir, proving_hooks());
    let files = host_files(&dir, "h");
    let owner = Arc::new(host(exited(7), &files, MountAccessMode::ReadWrite, None).with_tracked_mount_point("Q:\\"));
    backend.hosts.insert("Q:\\", Arc::clone(&owner));
    backend.mounts.insert("Q:\\", listed_mount("Q:\\"));

    backend.cleanup_exited_hosts_no_lock();
    assert!(!backend.hosts.contains_key("Q:\\"), "nothing can write any more");
    let mount = backend.mounts.get("Q:\\").unwrap();
    assert_eq!(mount.access_mode, MountAccessMode::ReadOnly);
    assert_eq!(mount.write_backend, "Disabled");
    assert_eq!(mount.recovery_reason.as_deref(), Some("FsHostExitedUnexpectedly"));
    assert_eq!(mount.native_write_safety_state, apfs_model::models::NativeWriteSafetyState::RecoveryBlocked);
    let diagnostic = mount.native_write_diagnostics.as_ref().and_then(|d| d.last()).cloned().unwrap();
    assert_eq!(diagnostic.code, "FsHostUnexpectedExit");
    assert_eq!(diagnostic.message, "FsHost exited with code 7. Pending writes were not proven durable.");
    assert!(diagnostic.is_fail_closed);

    // A second sweep does not stack another diagnostic on an already read-only mount.
    backend.cleanup_exited_hosts_no_lock();
    assert_eq!(backend.mounts.get("Q:\\").unwrap().native_write_diagnostics.unwrap().len(), 1);
}

#[test]
fn the_sweep_releases_a_proven_exit_and_forgets_detached_mounts() {
    let dir = TempDir::new("host-sweep-proven");
    let hooks = HostLifecycleHooks { is_drive_visible: Some(Arc::new(|_| false)), ..proving_hooks() };
    let backend = backend(&dir, hooks);
    let files = host_files(&dir, "h");
    let owner = Arc::new(host(exited(0), &files, MountAccessMode::ReadWrite, None).with_tracked_mount_point("Q:\\"));
    std::fs::write(&files.status, sidecar(owner.process_id, 0)).unwrap();
    backend.hosts.insert("Q:\\", Arc::clone(&owner));
    backend.mounts.insert("Q:\\", listed_mount("Q:\\"));
    backend.mounts.insert("R:\\", listed_mount("R:\\"));

    backend.cleanup_exited_hosts_no_lock();
    assert!(backend.hosts.is_empty());
    let stop = backend.completed_host_stops.get("Q:\\").expect("stop result kept for the listed mount");
    assert!(stop.ownership_released && stop.pending_durability_cleared);
    assert_eq!(backend.mounts.get("Q:\\").unwrap().access_mode, MountAccessMode::ReadWrite, "durable stop is not marked");
    assert!(!backend.mounts.contains_key("R:\\"), "nothing owns R: and its drive letter is gone");
}
