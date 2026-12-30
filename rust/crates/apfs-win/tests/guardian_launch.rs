//! Port of the guardian-level `HostProcessGuardianTests` (the backend-level ones need
//! `NativeApfsBackend` and move with it), plus real-launch checks of the guarded
//! `CreateProcessW` path: job assignment, handle list, environment block, exit codes and
//! ownership release.

mod common;

use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apfs_win::guardian::{terminate_job, terminate_process, GuardianProbe, STARTUP_FAILED_CLEANUP_UNPROVEN};
use apfs_win::process::wait_signaled;
use apfs_win::sentinels::{HostLifetimeSentinel, HostStartupGate, ObjectDisposedError};
use apfs_win::{
    BoxError, GuardianCleanupHooks, HostLaunch, HostLaunchError, HostLauncher, HostProcessGuardian, HostStartInfo, NeverCancelled, StartupGate, ToolRunner,
    Win32HostLauncher,
};
use common::{child_exe, descendants_of, pid_absent, spin_until, system_exe, TestDir};

const FIVE_SECONDS: Duration = Duration::from_secs(5);

/// `DedicatedGuardianChild(root, descendant)`: writes `ready.txt`, then sleeps 30 s.
fn dedicated_child(root: &TestDir, descendant: bool) -> HostStartInfo {
    let mut start = HostStartInfo::new(child_exe());
    start.create_no_window = true;
    start.working_directory = root.path().to_string();
    start.argument_list = vec!["--ready".into(), root.join("ready.txt"), "--sleep".into(), "30000".into()];
    if descendant {
        start.environment.set("GUARDIAN_CHILD_DESCENDANT", Some("1"));
    }
    start
}

/// The first of several startup errors.
fn original(error: &HostLaunchError) -> &HostLaunchError {
    match error {
        HostLaunchError::CleanupUnproven { error, .. } => original(error),
        other => other,
    }
}

fn launcher(hooks: GuardianCleanupHooks) -> Win32HostLauncher {
    Win32HostLauncher { hooks: Some(Arc::new(hooks)) }
}

fn guardian(launch: &HostLaunch) -> &HostProcessGuardian {
    launch.guardian.as_ref().expect("guardian")
}

/// The `finally` blocks: release every hold, dispose, and wait for the keeper.
fn finish(launch: &HostLaunch) {
    let guardian = guardian(launch);
    guardian.dispose();
    assert!(guardian.ownership_released().wait(Some(FIVE_SECONDS)));
}

fn cmd(root: &TestDir, command: &str) -> HostStartInfo {
    let mut start = HostStartInfo::new(system_exe("CMD.EXE"));
    start.create_no_window = true;
    start.working_directory = root.path().to_string();
    start.argument_list = vec!["/d".into(), "/c".into(), command.into()];
    start
}

/// Covers both 1.0.7 theory rows: a hook that threw is modelled by `false` (the 1.0.7 call site
/// swallowed the exception into exactly that result).
#[test]
fn guardian_keeper_retries_failed_termination_without_dropping_original_handles() {
    let root = TestDir::new("keeper-retry");
    let fail = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicU32::new(0));
    let (fail_job, fail_process, counter) = (fail.clone(), fail.clone(), attempts.clone());
    let hooks = GuardianCleanupHooks {
        terminate_job: Some(Box::new(move |job, code| {
            counter.fetch_add(1, Ordering::SeqCst);
            !fail_job.load(Ordering::SeqCst) && terminate_job(job, code)
        })),
        terminate_process: Some(Box::new(move |process, code| !fail_process.load(Ordering::SeqCst) && terminate_process(process, code))),
        ..Default::default()
    };
    let gate = HostStartupGate::create(root.path()).unwrap();
    let launch = launcher(hooks).start(&dedicated_child(&root, false), &gate, None).unwrap();
    let guardian = guardian(&launch);
    let probe = guardian.probe();
    let started = Instant::now();
    guardian.dispose();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(spin_until(FIVE_SECONDS, || attempts.load(Ordering::SeqCst) >= 3));
    assert!(!launch.process.has_exited());
    assert!(probe.holds_process_handle());
    assert!(probe.holds_job_handle());
    assert!(!guardian.ownership_released().is_released());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| guardian.dispose());
        }
    });
    fail.store(false, Ordering::SeqCst);
    assert!(guardian.ownership_released().wait(Some(FIVE_SECONDS)));
    assert!(launch.process.wait_for_exit(Some(Duration::ZERO)));
    assert!(!probe.holds_process_handle());
    assert!(!probe.holds_job_handle());
    finish(&launch);
}

#[test]
fn guardian_keeper_continues_requested_termination_without_caller_disposal() {
    let root = TestDir::new("keeper-continue");
    let fail = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicU32::new(0));
    let exit_codes = Arc::new(Mutex::new(Vec::<u32>::new()));
    let (fail_job, fail_process, counter, codes) = (fail.clone(), fail.clone(), attempts.clone(), exit_codes.clone());
    let hooks = GuardianCleanupHooks {
        terminate_job: Some(Box::new(move |job, code| {
            counter.fetch_add(1, Ordering::SeqCst);
            codes.lock().unwrap().push(code);
            !fail_job.load(Ordering::SeqCst) && terminate_job(job, code)
        })),
        terminate_process: Some(Box::new(move |process, code| !fail_process.load(Ordering::SeqCst) && terminate_process(process, code))),
        ..Default::default()
    };
    let gate = HostStartupGate::create(root.path()).unwrap();
    let launch = launcher(hooks).start(&dedicated_child(&root, false), &gate, None).unwrap();
    let guardian = guardian(&launch);
    let probe = guardian.probe();
    assert!(!guardian.try_terminate(13));
    assert!(spin_until(FIVE_SECONDS, || attempts.load(Ordering::SeqCst) >= 3));
    assert!(!launch.process.has_exited());
    assert!(probe.holds_process_handle());
    assert!(probe.holds_job_handle());
    fail.store(false, Ordering::SeqCst);
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)));
    assert!(guardian.wait_for_empty(Some(FIVE_SECONDS)));
    assert!(exit_codes.lock().unwrap().iter().all(|code| *code == 13));
    assert_eq!(probe.process_exit_code(), Some(13));
    assert_eq!(launch.process.exit_code(), Some(13));
    assert!(probe.holds_process_handle());
    assert!(probe.holds_job_handle());
    guardian.dispose();
    assert!(guardian.ownership_released().wait(Some(FIVE_SECONDS)));
    assert!(!probe.holds_process_handle());
    assert!(!probe.holds_job_handle());
}

/// `GuardianKeeperRequiresEveryOwnershipProofBeforeReleasingHandles(unavailableProof)`. The 1.0.7
/// "-exception" rows are modelled as `None` (what the 1.0.7 call site turned the exception into).
fn requires_every_ownership_proof(unavailable_proof: &'static str) {
    let root = TestDir::new("keeper-proof");
    let hold = Arc::new(AtomicBool::new(true));
    let probes = Arc::new(AtomicU32::new(0));
    let (hold_signal, hold_identity, hold_job, counter) = (hold.clone(), hold.clone(), hold.clone(), probes.clone());
    let hooks = GuardianCleanupHooks {
        original_handle_signaled: Some(Box::new(move |process| {
            !(hold_signal.load(Ordering::SeqCst) && unavailable_proof == "unsignaled-handle")
                && wait_signaled(process, Some(Duration::ZERO))
        })),
        original_identity_absent: Some(Box::new(move |pid, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            if hold_identity.load(Ordering::SeqCst) {
                match unavailable_proof {
                    "present" => return Some(false),
                    "unknown-identity" | "identity-exception" => return None,
                    _ => {}
                }
            }
            Some(pid_absent(pid))
        })),
        active_process_count: Some(Box::new(move |job| {
            if hold_job.load(Ordering::SeqCst) {
                match unavailable_proof {
                    "nonempty-job" => return Some(1),
                    "unknown-job" | "job-exception" => return None,
                    _ => {}
                }
            }
            apfs_win::guardian::query_job_active_processes(job)
        })),
        ..Default::default()
    };
    let gate = HostStartupGate::create(root.path()).unwrap();
    let launch = launcher(hooks).start(&dedicated_child(&root, false), &gate, None).unwrap();
    let guardian = guardian(&launch);
    let probe = guardian.probe();
    assert!(guardian.try_terminate(19));
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)));
    assert!(spin_until(FIVE_SECONDS, || probe.job_active_processes() == Some(0) && pid_absent(guardian.process_id())));
    assert!(!guardian.wait_for_empty(Some(Duration::from_millis(30))));
    guardian.dispose();
    if unavailable_proof != "unsignaled-handle" {
        assert!(spin_until(FIVE_SECONDS, || probes.load(Ordering::SeqCst) >= 3));
    }
    assert!(probe.holds_process_handle());
    assert!(probe.holds_job_handle());
    assert!(!guardian.ownership_released().is_released());
    hold.store(false, Ordering::SeqCst);
    assert!(guardian.ownership_released().wait(Some(FIVE_SECONDS)));
    assert!(!probe.holds_process_handle());
    assert!(!probe.holds_job_handle());
}

#[test]
fn guardian_keeper_requires_proof_present() {
    requires_every_ownership_proof("present");
}

#[test]
fn guardian_keeper_requires_proof_unknown_identity() {
    requires_every_ownership_proof("unknown-identity");
}

#[test]
fn guardian_keeper_requires_proof_identity_exception() {
    requires_every_ownership_proof("identity-exception");
}

#[test]
fn guardian_keeper_requires_proof_nonempty_job() {
    requires_every_ownership_proof("nonempty-job");
}

#[test]
fn guardian_keeper_requires_proof_unknown_job() {
    requires_every_ownership_proof("unknown-job");
}

#[test]
fn guardian_keeper_requires_proof_job_exception() {
    requires_every_ownership_proof("job-exception");
}

#[test]
fn guardian_keeper_requires_proof_unsignaled_handle() {
    requires_every_ownership_proof("unsignaled-handle");
}

#[test]
fn guardian_keeper_enforces_surviving_descendant_after_original_host_exit() {
    let root = TestDir::new("keeper-descendant");
    let hold = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicU32::new(0));
    let (hold_job, counter) = (hold.clone(), attempts.clone());
    let hooks = GuardianCleanupHooks {
        terminate_job: Some(Box::new(move |job, code| {
            counter.fetch_add(1, Ordering::SeqCst);
            !hold_job.load(Ordering::SeqCst) && terminate_job(job, code)
        })),
        ..Default::default()
    };
    let gate = HostStartupGate::create(root.path()).unwrap();
    let launch = launcher(hooks).start(&dedicated_child(&root, true), &gate, None).unwrap();
    let guardian = guardian(&launch);
    let probe = guardian.probe();
    let ready = root.join("ready.txt");
    assert!(spin_until(FIVE_SECONDS, || std::path::Path::new(&ready).exists() && probe.job_active_processes() >= Some(2)));
    let descendant_pid: u32 = std::fs::read_to_string(&ready).unwrap().parse().unwrap();
    assert!(terminate_process(launch.process.handle(), 19));
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)));
    assert!(!guardian.wait_for_empty(Some(Duration::from_millis(30))));
    guardian.dispose();
    assert!(spin_until(FIVE_SECONDS, || attempts.load(Ordering::SeqCst) >= 3));
    assert!(probe.job_active_processes() >= Some(1));
    assert!(probe.holds_process_handle());
    assert!(probe.holds_job_handle());
    assert!(!guardian.ownership_released().is_released());
    hold.store(false, Ordering::SeqCst);
    assert!(guardian.ownership_released().wait(Some(FIVE_SECONDS)));
    assert!(pid_absent(guardian.process_id()));
    assert!(spin_until(FIVE_SECONDS, || pid_absent(descendant_pid)));
    assert!(!probe.holds_process_handle());
    assert!(!probe.holds_job_handle());
}

fn retains_timed_out_suspended_startup(before_job_assignment: bool) {
    let root = TestDir::new("keeper-startup");
    let fail = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(AtomicU32::new(0));
    let captured: Arc<Mutex<Option<GuardianProbe>>> = Arc::new(Mutex::new(None));
    let (fail_job, fail_process, counter, capture) = (fail.clone(), fail.clone(), attempts.clone(), captured.clone());
    let hooks = GuardianCleanupHooks {
        startup_cleanup_timeout: Some(Duration::from_millis(30)),
        terminate_job: Some(Box::new(move |job, code| !fail_job.load(Ordering::SeqCst) && terminate_job(job, code))),
        terminate_process: Some(Box::new(move |process, code| {
            counter.fetch_add(1, Ordering::SeqCst);
            !fail_process.load(Ordering::SeqCst) && terminate_process(process, code)
        })),
        on_guardian: Some(Box::new(move |probe| *capture.lock().unwrap() = Some(probe))),
        ..Default::default()
    };
    let gate = HostStartupGate::create(root.path()).unwrap();
    if !before_job_assignment {
        gate.dispose();
    }
    let created_pid = AtomicU32::new(0);
    let created = |pid: u32| -> Result<(), BoxError> {
        created_pid.store(pid, Ordering::SeqCst);
        if before_job_assignment {
            return Err("Injected pre-assignment failure.".into());
        }
        Ok(())
    };
    let error = launcher(hooks).start(&dedicated_child(&root, false), &gate, Some(&created)).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("cleanup could not"), "{text}");
    assert!(text.starts_with(STARTUP_FAILED_CLEANUP_UNPROVEN));
    match original(&error) {
        HostLaunchError::ProcessCreated(inner) if before_job_assignment => {
            assert!(inner.to_string().contains("Injected pre-assignment failure"))
        }
        HostLaunchError::Gate(inner) if !before_job_assignment => assert!(inner.is::<ObjectDisposedError>()),
        other => panic!("unexpected original error {other:?}"),
    }
    let pid = created_pid.load(Ordering::SeqCst);
    assert!(pid > 0);
    assert!(spin_until(FIVE_SECONDS, || attempts.load(Ordering::SeqCst) >= 3));
    let probe = captured.lock().unwrap().clone().expect("startup guardian probe");
    assert_eq!(probe.process_id(), pid);
    assert!(probe.holds_process_handle());
    assert_eq!(probe.process_has_exited(), Some(false));
    assert!(!pid_absent(pid));
    assert!(!std::path::Path::new(&root.join("ready.txt")).exists());
    if !before_job_assignment {
        assert!(probe.holds_job_handle());
    }
    fail.store(false, Ordering::SeqCst);
    assert!(spin_until(FIVE_SECONDS, || !probe.holds_process_handle() && !probe.holds_job_handle()));
    assert!(pid_absent(pid));
    assert!(!std::path::Path::new(&root.join("ready.txt")).exists());
}

#[test]
fn guardian_keeper_retains_timed_out_suspended_startup_before_job_assignment() {
    retains_timed_out_suspended_startup(true);
}

#[test]
fn guardian_keeper_retains_timed_out_suspended_startup_after_job_assignment() {
    retains_timed_out_suspended_startup(false);
}

/// Starts a child that would go on for 30 seconds.
fn running_child(root: &TestDir) -> HostLaunch {
    let gate = HostStartupGate::create(root.path()).unwrap();
    let launch = Win32HostLauncher::new().start(&dedicated_child(root, false), &gate, None).unwrap();
    gate.dispose();
    launch
}

#[test]
fn closing_guardian_terminates_live_host_process() {
    let root = TestDir::new("closing");
    let launch = running_child(&root);
    assert!(!launch.process.wait_for_exit(Some(Duration::ZERO)));
    guardian(&launch).dispose();
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)), "closing the guardian ends the child");
    finish(&launch);
}

#[test]
fn wait_for_empty_returns_only_after_every_assigned_process_has_exited() {
    let root = TestDir::new("empty");
    let launch = running_child(&root);
    let guardian = guardian(&launch);
    assert!(!guardian.wait_for_empty(Some(Duration::from_millis(50))));
    assert!(guardian.try_terminate(1));
    assert!(guardian.wait_for_empty(Some(FIVE_SECONDS)), "non-empty job after bounded termination");
    assert!(launch.process.wait_for_exit(Some(Duration::ZERO)), "job empty before the exact handle was signaled");
    finish(&launch);
}

#[test]
fn suspended_launch_assigns_job_before_descendant_can_run() {
    let root = TestDir::new("suspended-descendant");
    let gate = HostStartupGate::create(root.path()).unwrap();
    let gate_path = gate.file_path().to_string();
    let start = cmd(&root, "start /b cmd.exe /d /c ping -t 127.0.0.1 & ping -t 127.0.0.1");
    let launch = Win32HostLauncher::new().start(&start, &gate, None).unwrap();
    let guardian = guardian(&launch);
    assert_eq!(launch.process.id(), guardian.process_id());
    assert!(guardian.creation_time_file_time_utc() > 0);
    assert!(spin_until(FIVE_SECONDS, || guardian.try_get_active_process_count() >= Some(3)));
    let descendants = descendants_of(launch.process.id());
    assert!(descendants.len() >= 2, "descendants {descendants:?}");
    assert!(descendants.iter().any(|(_, name)| name.eq_ignore_ascii_case("cmd.exe")), "{descendants:?}");
    assert!(guardian.try_terminate(19));
    assert!(guardian.wait_for_empty(Some(FIVE_SECONDS)));
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)));
    assert!(spin_until(FIVE_SECONDS, || descendants.iter().all(|(pid, _)| pid_absent(*pid))), "a descendant survived");
    finish(&launch);
    gate.dispose();
    let _ = std::fs::remove_file(&gate_path);
}

#[test]
fn suspended_launch_captures_stderr_without_waiting_for_pipe_eof() {
    let root = TestDir::new("suspended-stderr");
    let gate = HostStartupGate::create(root.path()).unwrap();
    let start = cmd(&root, "echo [FsHost] startup failure 1>&2 & ping -n 4 127.0.0.1 >nul");
    let launch = Win32HostLauncher::new().start(&start, &gate, None).unwrap();
    let stderr = launch.startup_stderr.as_ref().expect("startup stderr");
    std::thread::sleep(Duration::from_millis(200));
    let started = Instant::now();
    let detail = stderr.last_line().unwrap_or_default();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(detail.contains("[FsHost] startup failure"), "{detail:?}");
    assert!(!launch.process.has_exited());
    guardian(&launch).try_terminate(19);
    guardian(&launch).wait_for_empty(Some(FIVE_SECONDS));
    finish(&launch);
}

#[test]
fn suspended_startup_failure_reaps_created_process_before_resume() {
    let root = TestDir::new("suspended-reap");
    let gate = HostStartupGate::create(root.path()).unwrap();
    let gate_path = gate.file_path().to_string();
    gate.dispose();
    let created_pid = AtomicU32::new(0);
    let created = |pid: u32| -> Result<(), BoxError> {
        created_pid.store(pid, Ordering::SeqCst);
        Ok(())
    };
    let error = Win32HostLauncher::new().start(&cmd(&root, "ping -t 127.0.0.1"), &gate, Some(&created)).unwrap_err();
    // Exactly ObjectDisposedException: cleanup was proven, so no aggregate.
    match &error {
        HostLaunchError::Gate(inner) => assert!(inner.is::<ObjectDisposedError>(), "{inner}"),
        other => panic!("expected the gate error itself, got {other:?}"),
    }
    let pid = created_pid.load(Ordering::SeqCst);
    assert!(pid > 0);
    assert!(spin_until(FIVE_SECONDS, || pid_absent(pid)), "the exact created process was not reaped");
    assert!(descendants_of(pid).is_empty(), "the suspended payload ran");
    let _ = std::fs::remove_file(&gate_path);
    assert!(!std::path::Path::new(&gate_path).exists());
}

#[test]
fn lifetime_sentinel_disappears_when_parent_ownership_ends() {
    let root = TestDir::new("sentinel");
    let path = root.join("host.alive");
    {
        let sentinel = HostLifetimeSentinel::create(&path).unwrap();
        assert!(std::path::Path::new(&path).exists());
        let _held = &sentinel;
    }
    assert!(!std::path::Path::new(&path).exists());
}

#[test]
fn startup_gate_requires_explicit_authorization_and_cleans_failed_launch() {
    let root = TestDir::new("gate");
    let failed_path;
    {
        let failed = HostStartupGate::create(root.path()).unwrap();
        failed_path = failed.file_path().to_string();
        assert!(std::path::Path::new(&failed_path).exists());
        assert_ne!(failed.authorization_token(), std::fs::read_to_string(&failed_path).unwrap());
    }
    assert!(!std::path::Path::new(&failed_path).exists());
    let (authorized_path, token);
    {
        let gate = HostStartupGate::create(root.path()).unwrap();
        authorized_path = gate.file_path().to_string();
        token = gate.authorization_token().to_string();
        StartupGate::authorize(&gate).unwrap();
    }
    assert!(std::path::Path::new(&authorized_path).exists());
    assert_eq!(std::fs::read_to_string(&authorized_path).unwrap(), token);
    std::fs::remove_file(&authorized_path).unwrap();
}

// ---- Rust additions: what the guarded CreateProcessW hands the child ----------------------

fn run_to_exit(start: &HostStartInfo) -> HostLaunch {
    let root = TestDir::new("gate-dir");
    let gate = HostStartupGate::create(root.path()).unwrap();
    let launch = Win32HostLauncher::new().start(start, &gate, None).unwrap();
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)));
    assert!(guardian(&launch).wait_for_empty(Some(FIVE_SECONDS)));
    launch
}

#[test]
fn guarded_child_receives_exact_environment_block_command_line_and_directory() {
    let root = TestDir::new("child-view");
    let mut start = HostStartInfo::new(child_exe());
    start.create_no_window = true;
    start.working_directory = root.path().to_string();
    start.environment.set("zz_apfs_last", Some("1"));
    start.environment.set("Apfs_Mixed", Some("a b=c"));
    start.environment.set("APFS_MIXED_", Some("2"));
    start.environment.set("_apfs", Some(""));
    start.environment.set("apfs_removed", Some("x"));
    start.environment.set("APFS_REMOVED", None);
    start.argument_list = vec![
        "--env-dump".into(),
        root.join("env.bin"),
        "--cwd-dump".into(),
        root.join("cwd.txt"),
        "--cmdline-dump".into(),
        root.join("cmdline.txt"),
        "--exit".into(),
        "0".into(),
    ];
    let launch = run_to_exit(&start);
    assert_eq!(launch.process.exit_code(), Some(0));
    let expected: Vec<u8> = start.environment_block().encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
    assert_eq!(std::fs::read(root.join("env.bin")).unwrap(), expected);
    assert_eq!(std::fs::read_to_string(root.join("cwd.txt")).unwrap(), root.path());
    assert_eq!(std::fs::read_to_string(root.join("cmdline.txt")).unwrap(), start.command_line());
    finish(&launch);
}

#[test]
fn guarded_child_exit_code_and_ownership_release_are_observable() {
    let root = TestDir::new("exit-code");
    let mut start = HostStartInfo::new(child_exe());
    start.create_no_window = true;
    start.argument_list = vec!["--stderr".into(), "bye".into(), "--exit".into(), "7".into()];
    start.working_directory = root.path().to_string();
    let launch = run_to_exit(&start);
    let guardian = guardian(&launch);
    let probe = guardian.probe();
    assert_eq!(launch.process.exit_code(), Some(7));
    assert_eq!(probe.process_exit_code(), Some(7));
    assert_eq!(guardian.try_observe_process_exit(), (true, Some(7)));
    assert_eq!(launch.startup_stderr.as_ref().unwrap().last_line().as_deref(), Some("bye"));
    assert!(probe.holds_process_handle());
    guardian.dispose();
    assert!(guardian.ownership_released().wait(Some(FIVE_SECONDS)));
    assert!(!probe.holds_process_handle());
    assert!(!probe.holds_job_handle());
    assert!(guardian.is_settled());
}

#[test]
fn guarded_launch_passes_only_the_listed_handles() {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL};

    let root = TestDir::new("handle-list");
    let marker = root.join("inheritable.bin");
    let wide: Vec<u16> = marker.encode_utf16().chain(Some(0)).collect();
    let attributes =
        SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: std::ptr::null_mut(), bInheritHandle: 1 };
    // SAFETY: `wide` is NUL-terminated; `attributes` marks the handle inheritable.
    let raw = unsafe { CreateFileW(wide.as_ptr(), GENERIC_READ | GENERIC_WRITE, 7, &attributes, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, std::ptr::null_mut()) };
    assert_ne!(raw, windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE);
    // SAFETY: CreateFileW returned a fresh handle owned here.
    let inheritable = unsafe { OwnedHandle::from_raw_handle(raw) };
    let value = (inheritable.as_raw_handle() as isize).to_string();

    let mut start = HostStartInfo::new(child_exe());
    start.create_no_window = true;
    start.working_directory = root.path().to_string();
    start.argument_list =
        vec!["--probe-handle".into(), value.clone(), root.join("guarded.txt"), "--std-types".into(), root.join("std.txt")];
    let launch = run_to_exit(&start);
    let guarded = std::fs::read_to_string(root.join("guarded.txt")).unwrap();
    assert!(!guarded.contains("inheritable.bin"), "the guarded child inherited an unlisted handle: {guarded}");
    // stdin/stdout absent, stderr is the startup-stderr pipe (FILE_TYPE_PIPE = 3).
    let types: Vec<String> = std::fs::read_to_string(root.join("std.txt")).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(types[2], "3", "{types:?}");
    assert_ne!(types[0], "3");
    assert_ne!(types[1], "3");
    finish(&launch);

    // Control: Process.Start semantics (bInheritHandles without a list) do pass it.
    let runner = apfs_win::ProcessToolRunner::new();
    let result =
        runner.run(&child_exe(), &["--probe-handle".into(), value, root.join("runner.txt"), "--exit".into(), "0".into()], &NeverCancelled).unwrap();
    assert_eq!(result.exit_code, 0);
    let control = std::fs::read_to_string(root.join("runner.txt")).unwrap();
    assert!(control.ends_with("inheritable.bin"), "control child did not inherit: {control}");
    drop(inheritable);
}

#[test]
fn start_refuses_shell_execute_and_redirected_streams() {
    let root = TestDir::new("refusals");
    let gate = HostStartupGate::create(root.path()).unwrap();
    let mut start = HostStartInfo::new(child_exe());
    start.use_shell_execute = true;
    let error = Win32HostLauncher::new().start(&start, &gate, None).unwrap_err();
    assert_eq!(error.to_string(), apfs_win::launch::SHELL_EXECUTE_REFUSED);
    let mut start = HostStartInfo::new(child_exe());
    start.redirect_standard_output = true;
    let error = Win32HostLauncher::new().start(&start, &gate, None).unwrap_err();
    assert_eq!(error.to_string(), apfs_win::launch::REDIRECTED_STREAMS_REFUSED);
}

#[test]
fn start_with_credential_feeds_stdin_and_keeps_stdout_closed() {
    let root = TestDir::new("credential");
    let gate = HostStartupGate::create(root.path()).unwrap();
    let mut read: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let mut write: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // The caller's credential pipe: the child's read end inheritable (handle lists only take
    // inheritable handles), the parent's write end not.
    let attributes = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: both out-pointers and the attributes are valid; the handles are wrapped below.
    assert_ne!(unsafe { windows_sys::Win32::System::Pipes::CreatePipe(&mut read, &mut write, &attributes, 0) }, 0);
    // SAFETY: `write` is a live handle; clearing HANDLE_FLAG_INHERIT (1) keeps it in the parent.
    assert_ne!(unsafe { windows_sys::Win32::Foundation::SetHandleInformation(write, 1, 0) }, 0);
    // SAFETY: fresh handles owned here.
    let (read, write) = unsafe { (OwnedHandle::from_raw_handle(read), OwnedHandle::from_raw_handle(write)) };
    let mut start = HostStartInfo::new(child_exe());
    start.create_no_window = true;
    start.working_directory = root.path().to_string();
    start.argument_list =
        vec!["--stdin-to-file".into(), root.join("stdin.bin"), "--std-types".into(), root.join("std.txt"), "--exit".into(), "3".into()];
    let launch = Win32HostLauncher::new().start_with_credential(&start, &gate, Some(read.as_handle())).unwrap();
    drop(read);
    {
        use std::io::Write;
        let mut writer = std::fs::File::from(write);
        writer.write_all(b"secret").unwrap();
    }
    assert!(launch.process.wait_for_exit(Some(FIVE_SECONDS)));
    assert_eq!(launch.process.exit_code(), Some(3));
    let types = std::fs::read_to_string(root.join("std.txt")).unwrap();
    assert_eq!(types, "3,0,0", "stdin is the credential pipe; stdout and stderr are absent");
    assert_eq!(std::fs::read(root.join("stdin.bin")).unwrap(), b"secret");
    finish(&launch);
}
