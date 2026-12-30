//! `HostProcessGuardian`: a kill-on-close job plus the *original* process handle of a guarded
//! host, released only after exact ownership is proven (the original handle is signaled,
//! the PID is gone from a complete enumeration or now names a process with another creation
//! time, and the job has no active processes).
//!
//! Termination that cannot be proven is retried by an "APFS host ownership keeper" thread
//! every 100 ms. .NET kept that thread in the foreground so the service could not exit
//! while enforcement was unresolved; Rust cannot keep a process alive from a thread, so
//! service/CLI `main` must call [`wait_for_ownership_keepers`] before returning.

use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{ResumeThread, TerminateProcess};

use crate::error::Win32Error;
use crate::launch::{HostLaunchError, StartupGate};
use crate::process::{exit_code, observe_creation_time, process_creation_time, try_has_exited, try_observe_pid_absence};

pub const STARTUP_FAILURE_EXIT_CODE: u32 = 0xE1;
pub const STARTUP_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll interval of `AbortStartup` and `WaitForEmpty`.
pub const PROOF_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Poll interval of the ownership keeper.
pub const KEEPER_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Name of the keeper thread.
pub const KEEPER_THREAD_NAME: &str = "APFS host ownership keeper";

pub const STARTUP_FAILED_CLEANUP_UNPROVEN: &str =
    "Native mount host startup failed and exact process cleanup could not be proven.";
pub const STARTUP_CLEANUP_UNPROVEN: &str =
    "Native mount host startup cleanup could not prove the exact process and job were empty.";
pub const NO_SUSPENDED_THREAD: &str = "The guarded host process has no suspended primary thread.";

/// A hook over a borrowed handle (`Func<SafeHandle, R>`).
pub type HandleHook<R> = Box<dyn Fn(BorrowedHandle<'_>) -> R + Send + Sync>;
/// `Func<SafeHandle, uint, bool>`: terminate a job or process with an exit code.
pub type TerminateHook = Box<dyn Fn(BorrowedHandle<'_>, u32) -> bool + Send + Sync>;
/// `Func<uint, long, bool?>`: `(pid, creation FILETIME) -> absent?`.
pub type IdentityAbsentHook = Box<dyn Fn(u32, i64) -> Option<bool> + Send + Sync>;
/// `Func<uint, long?>`: `pid -> creation FILETIME of whatever process owns the PID now`.
pub type CreationTimeHook = Box<dyn Fn(u32) -> Option<i64> + Send + Sync>;

/// `HostGuardianCleanupTestHooks`: replacements for the Win32 probes the guardian uses to
/// enforce and prove ownership. A 1.0.7 hook that threw is modelled by returning `false`/`None`
/// (every 1.0.7 call site swallowed the exception into exactly that result).
#[derive(Default)]
pub struct GuardianCleanupHooks {
    /// Replaces `TerminateJobObject(job, code)`.
    pub terminate_job: Option<TerminateHook>,
    /// Replaces `TerminateProcess(process, code)`.
    pub terminate_process: Option<TerminateHook>,
    /// Replaces `WaitForSingleObject(process, 0) == WAIT_OBJECT_0`.
    pub original_handle_signaled: Option<HandleHook<bool>>,
    /// Replaces the EnumProcesses PID-absence proof `(pid, creationTime) -> absent?`.
    pub original_identity_absent: Option<IdentityAbsentHook>,
    /// Replaces the query-only creation-time observation of whatever process owns `pid` now.
    pub current_process_creation_time: Option<CreationTimeHook>,
    /// Replaces `QueryInformationJobObject(JobObjectBasicAccountingInformation).ActiveProcesses`.
    pub active_process_count: Option<HandleHook<Option<u32>>>,
    /// Replaces the 5 s startup-cleanup bound.
    pub startup_cleanup_timeout: Option<Duration>,
    /// Rust addition (replaces the 1.0.7 tests' reflection): called with a probe of every
    /// guardian created under these hooks, including the temporary guardian that reaps a
    /// suspended process whose startup failed before job assignment.
    pub on_guardian: Option<Box<dyn Fn(GuardianProbe) + Send + Sync>>,
}

impl std::fmt::Debug for GuardianCleanupHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardianCleanupHooks").finish_non_exhaustive()
    }
}

// ---- job helpers -------------------------------------------------------------------------

/// `CreateConfiguredJob()`: an unnamed job with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub fn create_kill_on_close_job() -> Result<OwnedHandle, Win32Error> {
    // SAFETY: null security attributes and a null name are permitted.
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw.is_null() {
        return Err(Win32Error::last_operation("CreateJobObjectW"));
    }
    // SAFETY: CreateJobObjectW returned a fresh handle owned only here.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is plain data; all-zero means "no limits".
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `limits` is a valid JOBOBJECT_EXTENDED_LIMIT_INFORMATION whose exact size is passed.
    let ok = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(Win32Error::last_operation("SetInformationJobObject"));
    }
    Ok(job)
}

/// An unnamed job with no limits: the tool runner's tree-termination scope
/// ([`crate::tool_runner`]). Closing it does not terminate anything.
pub fn create_job_without_limits() -> Result<OwnedHandle, Win32Error> {
    // SAFETY: null security attributes and a null name are permitted.
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw.is_null() {
        return Err(Win32Error::last_operation("CreateJobObjectW"));
    }
    // SAFETY: CreateJobObjectW returned a fresh handle owned only here.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// `AssignProcessToJobObject(job, process)`.
pub fn assign_process_to_job(job: BorrowedHandle<'_>, process: BorrowedHandle<'_>) -> Result<(), Win32Error> {
    // SAFETY: both handles are live for the duration of the borrows.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        return Err(Win32Error::last_operation("AssignProcessToJobObject"));
    }
    Ok(())
}

/// `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION.ActiveProcesses`.
pub fn query_job_active_processes(job: BorrowedHandle<'_>) -> Option<u32> {
    // SAFETY: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION is plain data; all-zero is a valid value.
    let mut accounting: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: `accounting` is writable and its exact size is passed; `returned` is writable.
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicAccountingInformation,
            (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            &mut returned,
        )
    };
    (ok != 0).then_some(accounting.ActiveProcesses)
}

/// `TerminateJobObject(job, code)`.
pub fn terminate_job(job: BorrowedHandle<'_>, exit_code: u32) -> bool {
    // SAFETY: `job` is live for the duration of the borrow.
    unsafe { TerminateJobObject(job.as_raw_handle(), exit_code) != 0 }
}

pub fn terminate_process(process: BorrowedHandle<'_>, exit_code: u32) -> bool {
    // SAFETY: `process` is live for the duration of the borrow.
    unsafe { TerminateProcess(process.as_raw_handle(), exit_code) != 0 }
}

// ---- keeper accounting ---------------------------------------------------------------------

static KEEPERS: Mutex<usize> = Mutex::new(0);
static KEEPERS_CHANGED: Condvar = Condvar::new();

struct KeeperCount;

impl KeeperCount {
    fn enter() -> Self {
        *KEEPERS.lock().unwrap_or_else(|poison| poison.into_inner()) += 1;
        KeeperCount
    }
}

impl Drop for KeeperCount {
    fn drop(&mut self) {
        let mut count = KEEPERS.lock().unwrap_or_else(|poison| poison.into_inner());
        *count -= 1;
        KEEPERS_CHANGED.notify_all();
    }
}

// ---- release signal ------------------------------------------------------------------------

#[derive(Default)]
struct ReleaseSignal {
    released: Mutex<bool>,
    changed: Condvar,
}

/// `HostProcessGuardian.OwnershipReleased`: completes once every owned handle is closed.
#[derive(Clone)]
pub struct OwnershipReleased(Arc<ReleaseSignal>);

impl OwnershipReleased {
    pub fn is_released(&self) -> bool {
        *self.0.released.lock().unwrap_or_else(|poison| poison.into_inner())
    }
}

impl std::fmt::Debug for OwnershipReleased {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OwnershipReleased").field(&self.is_released()).finish()
    }
}

// ---- guardian ------------------------------------------------------------------------------

struct State {
    job: Option<OwnedHandle>,
    process: Option<OwnedHandle>,
    suspended_thread: Option<OwnedHandle>,
    creation_time: i64,
    dispose_requested: bool,
    keeper_running: bool,
    termination_exit_code: u32,
    observed_exit_code: Option<i32>,
    released: bool,
}

struct Inner {
    pid: u32,
    hooks: Option<Arc<GuardianCleanupHooks>>,
    state: Mutex<State>,
    released: Arc<ReleaseSignal>,
}

/// What the keeper must do after the state lock is released.
#[must_use]
enum KeeperStart {
    Started,
    RunInline,
}

impl Inner {
    fn new(
        hooks: Option<Arc<GuardianCleanupHooks>>,
        process: Option<OwnedHandle>,
        suspended_thread: Option<OwnedHandle>,
        pid: u32,
        creation_time: i64,
    ) -> Arc<Self> {
        let inner = Arc::new(Self {
            pid,
            hooks,
            state: Mutex::new(State {
                job: None,
                process,
                suspended_thread,
                creation_time,
                dispose_requested: false,
                keeper_running: false,
                termination_exit_code: STARTUP_FAILURE_EXIT_CODE,
                observed_exit_code: None,
                released: false,
            }),
            released: Arc::new(ReleaseSignal::default()),
        });
        if let Some(observe) = inner.hooks.as_ref().and_then(|hooks| hooks.on_guardian.as_ref()) {
            observe(GuardianProbe(Arc::clone(&inner)));
        }
        inner
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn read_active_process_count(&self, state: &State) -> Option<u32> {
        let job = state.job.as_ref()?.as_handle();
        match self.hooks.as_ref().and_then(|hooks| hooks.active_process_count.as_ref()) {
            Some(query) => query(job),
            None => query_job_active_processes(job),
        }
    }

    fn observe_process_exit(&self, state: &mut State) -> (bool, Option<i32>) {
        let mut code = state.observed_exit_code;
        if state.released {
            return (true, code);
        }
        let Some(process) = state.process.as_ref().map(AsHandle::as_handle) else { return (false, code) };
        if self.pid == 0 {
            return (false, code);
        }
        let signaled = match self.hooks.as_ref().and_then(|hooks| hooks.original_handle_signaled.as_ref()) {
            Some(probe) => probe(process),
            None => try_has_exited(process) == Some(true),
        };
        if !signaled {
            return (false, code);
        }
        if let Some(native) = exit_code(process) {
            state.observed_exit_code = Some(native as i32);
            code = state.observed_exit_code;
        }
        let absent = match self.hooks.as_ref().and_then(|hooks| hooks.original_identity_absent.as_ref()) {
            Some(probe) => probe(self.pid, state.creation_time),
            None => try_observe_pid_absence(self.pid),
        };
        if absent == Some(true) {
            return (true, code);
        }
        if absent != Some(false) || state.creation_time <= 0 {
            return (false, code);
        }
        let current = match self.hooks.as_ref().and_then(|hooks| hooks.current_process_creation_time.as_ref()) {
            Some(probe) => probe(self.pid),
            None => observe_creation_time(self.pid),
        };
        (current.is_some_and(|current| current > 0 && current != state.creation_time), code)
    }

    fn try_prove(&self, state: &mut State) -> bool {
        if !self.observe_process_exit(state).0 {
            return false;
        }
        state.job.is_none() || self.read_active_process_count(state) == Some(0)
    }

    fn try_terminate_once(&self, state: &State, exit_code: u32) -> bool {
        let mut terminated = false;
        if let Some(job) = state.job.as_ref().map(AsHandle::as_handle) {
            terminated = match self.hooks.as_ref().and_then(|hooks| hooks.terminate_job.as_ref()) {
                Some(hook) => hook(job, exit_code),
                None => terminate_job(job, exit_code),
            };
        }
        if let Some(process) = state.process.as_ref().map(AsHandle::as_handle) {
            terminated |= match self.hooks.as_ref().and_then(|hooks| hooks.terminate_process.as_ref()) {
                Some(hook) => hook(process, exit_code),
                None => terminate_process(process, exit_code),
            };
        }
        terminated
    }

    fn release(&self, state: &mut State) {
        state.job = None;
        state.suspended_thread = None;
        state.process = None;
        state.released = true;
        let mut released = self.released.released.lock().unwrap_or_else(|poison| poison.into_inner());
        *released = true;
        self.released.changed.notify_all();
    }

    fn start_keeper(self: &Arc<Self>, state: &mut State) -> Option<KeeperStart> {
        if state.keeper_running {
            return None;
        }
        state.keeper_running = true;
        let inner = Arc::clone(self);
        let count = KeeperCount::enter();
        let spawned = std::thread::Builder::new().name(KEEPER_THREAD_NAME.into()).spawn(move || {
            let _count = count;
            inner.keep_ownership_until_proven();
        });
        Some(match spawned {
            Ok(_) => KeeperStart::Started,
            Err(_) => KeeperStart::RunInline,
        })
    }

    fn run_keeper_if_needed(self: &Arc<Self>, start: Option<KeeperStart>) {
        if let Some(KeeperStart::RunInline) = start {
            // The 1.0.7 fallback ran inline under its re-entrant lock; here it runs right after
            // the lock is released, on the calling thread.
            let _count = KeeperCount::enter();
            self.keep_ownership_until_proven();
        }
    }

    fn keep_ownership_until_proven(&self) {
        loop {
            {
                let mut state = self.lock();
                if state.released {
                    state.keeper_running = false;
                    return;
                }
                let code = state.termination_exit_code;
                self.try_terminate_once(&state, code);
                if self.try_prove(&mut state) {
                    state.keeper_running = false;
                    if state.dispose_requested {
                        self.release(&mut state);
                    }
                    return;
                }
            }
            std::thread::sleep(KEEPER_POLL_INTERVAL);
        }
    }

    fn try_terminate(self: &Arc<Self>, exit_code: u32) -> bool {
        let (terminated, keeper) = {
            let mut state = self.lock();
            state.termination_exit_code = exit_code;
            let terminated = self.try_terminate_once(&state, exit_code);
            let keeper = if !state.released && !self.try_prove(&mut state) { self.start_keeper(&mut state) } else { None };
            (terminated, keeper)
        };
        self.run_keeper_if_needed(keeper);
        terminated
    }

    fn dispose(self: &Arc<Self>) {
        let keeper = {
            let mut state = self.lock();
            if state.dispose_requested {
                return;
            }
            state.dispose_requested = true;
            if self.try_prove(&mut state) {
                self.release(&mut state);
                return;
            }
            let code = state.termination_exit_code;
            self.try_terminate_once(&state, code);
            if self.try_prove(&mut state) {
                self.release(&mut state);
                return;
            }
            self.start_keeper(&mut state)
        };
        self.run_keeper_if_needed(keeper);
    }

    fn abort_startup(self: &Arc<Self>) -> Result<(), HostLaunchError> {
        self.try_terminate(STARTUP_FAILURE_EXIT_CODE);
        let timeout = self.hooks.as_ref().and_then(|hooks| hooks.startup_cleanup_timeout).unwrap_or(STARTUP_CLEANUP_TIMEOUT);
        let started = Instant::now();
        let mut proven;
        loop {
            proven = {
                let mut state = self.lock();
                self.try_prove(&mut state)
            };
            if proven {
                break;
            }
            std::thread::sleep(PROOF_POLL_INTERVAL);
            if started.elapsed() >= timeout {
                break;
            }
        }
        self.dispose();
        if proven {
            Ok(())
        } else {
            Err(HostLaunchError::InvalidOperation(STARTUP_CLEANUP_UNPROVEN))
        }
    }

    /// `AbortFailedStartup(error)`: the original error when cleanup is proven, otherwise the
    /// `AggregateException` pairing it with the cleanup failure.
    fn abort_failed_startup(self: &Arc<Self>, error: HostLaunchError) -> HostLaunchError {
        match self.abort_startup() {
            Ok(()) => error,
            Err(cleanup) => HostLaunchError::cleanup_unproven(error, cleanup),
        }
    }
}

/// The guarded host's job and original handles. Dropping it is `Dispose()`.
pub struct HostProcessGuardian {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for HostProcessGuardian {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostProcessGuardian").field("pid", &self.inner.pid).finish_non_exhaustive()
    }
}

impl HostProcessGuardian {
    /// `Create(SuspendedProcess, HostStartupGate)`: takes the suspended process and thread
    /// handles, records the creation time, assigns the job and authorizes the gate while the
    /// primary thread is still suspended.
    pub(crate) fn create_suspended(
        process: OwnedHandle,
        thread: OwnedHandle,
        pid: u32,
        gate: &dyn StartupGate,
        hooks: Option<Arc<GuardianCleanupHooks>>,
    ) -> Result<Self, HostLaunchError> {
        let inner = Inner::new(hooks, Some(process), Some(thread), pid, 0);
        let created = (|| {
            {
                let mut state = inner.lock();
                let creation = state
                    .process
                    .as_ref()
                    .and_then(|process| process_creation_time(process.as_handle()))
                    .ok_or_else(|| HostLaunchError::Win32(Win32Error::last_operation("GetProcessTimes")))?;
                state.creation_time = creation;
                state.job = Some(create_kill_on_close_job().map_err(HostLaunchError::Win32)?);
                let (job, process) = (state.job.as_ref().unwrap(), state.process.as_ref().unwrap());
                assign_process_to_job(job.as_handle(), process.as_handle()).map_err(HostLaunchError::Win32)?;
            }
            gate.authorize().map_err(HostLaunchError::Gate)
        })();
        match created {
            Ok(()) => Ok(Self { inner }),
            Err(error) => Err(inner.abort_failed_startup(error)),
        }
    }

    /// `SuspendedProcess.AbortStartup()`: a job-less guardian that reaps a created process
    /// whose startup failed before the guardian proper existed.
    pub(crate) fn abort_suspended(
        process: OwnedHandle,
        thread: Option<OwnedHandle>,
        pid: u32,
        hooks: Option<Arc<GuardianCleanupHooks>>,
    ) -> Result<(), HostLaunchError> {
        let creation = process_creation_time(process.as_handle()).unwrap_or(0);
        let inner = Inner::new(hooks, Some(process), thread, pid, creation);
        inner.abort_startup()
    }

    pub(crate) fn resume_suspended_process(&self) -> Result<(), HostLaunchError> {
        let mut state = self.inner.lock();
        let Some(thread) = state.suspended_thread.as_ref() else {
            return Err(HostLaunchError::InvalidOperation(NO_SUSPENDED_THREAD));
        };
        // SAFETY: `thread` is the live primary-thread handle from CreateProcessW.
        if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            return Err(HostLaunchError::Win32(Win32Error::last_operation("ResumeThread")));
        }
        state.suspended_thread = None;
        Ok(())
    }

    /// `AbortStartup()` for a launch that failed after the guardian existed.
    pub(crate) fn abort_startup(&self) -> Result<(), HostLaunchError> {
        self.inner.abort_startup()
    }

    pub fn process_id(&self) -> u32 {
        self.inner.pid
    }

    pub fn creation_time_file_time_utc(&self) -> i64 {
        self.inner.lock().creation_time
    }

    pub fn ownership_released(&self) -> OwnershipReleased {
        OwnershipReleased(Arc::clone(&self.inner.released))
    }

    /// `TryObserveProcessExit(out exitCode)`: whether the original process has provably
    /// exited (or ownership was already released), and the exit code observed so far.
    pub fn try_observe_process_exit(&self) -> (bool, Option<i32>) {
        let mut state = self.inner.lock();
        self.inner.observe_process_exit(&mut state)
    }

    pub fn is_settled(&self) -> bool {
        let mut state = self.inner.lock();
        state.released || self.inner.try_prove(&mut state)
    }

    /// `TryTerminate(exitCode)`: terminates the job and the original process with
    /// `exit_code`; unless ownership is then proven, the keeper keeps enforcing it.
    pub fn try_terminate(&self, exit_code: u32) -> bool {
        self.inner.try_terminate(exit_code)
    }

    /// `Dispose()`: releases at once when ownership is proven, otherwise terminates once and
    /// leaves the keeper to finish (and release) in the background.
    pub fn dispose(&self) {
        self.inner.dispose();
    }
}

impl Drop for HostProcessGuardian {
    fn drop(&mut self) {
        self.inner.dispose();
    }
}

impl std::fmt::Debug for GuardianProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardianProbe").field("pid", &self.0.pid).finish_non_exhaustive()
    }
}

/// Read-only view of a guardian's ownership state (diagnostics and tests). Holding a probe
/// does not keep any handle open past release.
#[derive(Clone)]
pub struct GuardianProbe(Arc<Inner>);

#[cfg(feature = "test-support")]
#[path = "guardian_for_tests.rs"]
mod for_tests;
#[cfg(feature = "test-support")]
pub use for_tests::*;
