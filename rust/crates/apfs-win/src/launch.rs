//! Guarded host launch: `HostProcessGuardian.Start / StartWithCredential / StartWithStreams`
//! (`StartCore`), `SuspendedProcess.Create` and `CreateRestrictedProcess`
//!
//! Sequence (spec 3.2 A), all inside one suspended transaction:
//! 1. refuse `UseShellExecute` and redirected streams;
//! 2. build the command line ([`build_host_command_line`]) and the environment block
//!    ([`build_environment_block`]);
//! 3. create the inheritable stderr pipe unless only a credential input is given;
//! 4. `CreateProcessW(FileName, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED |
//!    CREATE_UNICODE_ENVIRONMENT [| CREATE_NO_WINDOW] | EXTENDED_STARTUPINFO_PRESENT, env,
//!    WorkingDirectory, STARTUPINFOEXW)` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` naming exactly
//!    the non-null std handles (input, output, stderr);
//! 5. `processCreated(pid)`, take the caller's process handle, read the creation time, assign
//!    the kill-on-close job, authorize the startup gate, `ResumeThread`.
//!
//! Any failure after `CreateProcessW` terminates the exact process with `0xE1` and proves
//! cleanup within 5 s; an unproven cleanup is reported as the 1.0.7 `AggregateException`.

use std::fmt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, SetHandleInformation, DUPLICATE_SAME_ACCESS, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, InitializeProcThreadAttributeList,
    TerminateProcess, UpdateProcThreadAttribute, PROCESS_INFORMATION, STARTUPINFOEXW,
};

use crate::command_line::build_host_command_line;
use crate::environment::{build_environment_block, EnvironmentVariables};
use crate::error::{last_error, BoxError, Win32Error};
use crate::guardian::{GuardianCleanupHooks, HostProcessGuardian, STARTUP_FAILED_CLEANUP_UNPROVEN};
use crate::process::{exit_code, process_creation_time, try_has_exited, wait_signaled};
use crate::stderr_tail::HostStartupStderr;
use crate::wide::to_wide_nul;

pub const CREATE_SUSPENDED: u32 = 0x0000_0004;
pub const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
pub const STARTF_USESTDHANDLES: u32 = 0x100;
pub const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;

pub const SHELL_EXECUTE_REFUSED: &str = "Suspended native host startup requires UseShellExecute=false.";
pub const REDIRECTED_STREAMS_REFUSED: &str =
    "Suspended native host startup does not support redirected standard streams.";
pub const INCOMPLETE_PROCESS_HANDLES: &str = "CreateProcessW returned incomplete process handles.";
pub const STREAM_ENDPOINT_REQUIRED: &str = "A native stream endpoint is required.";
/// Operation label of every `CreateRestrictedProcess` attribute-list failure.
pub const HANDLE_LIST_OPERATION: &str = "Credential handle list";

/// Serializes "create inheritable handles -> CreateProcessW -> close the child's copies" for
/// every launch in this crate (the .NET `Process.s_createProcessLock` discipline), so one
/// child never inherits another launch's pipe ends.
pub(crate) static CREATE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

/// `HostStartupGate` as the launch sees it: `Authorize()` writes the token. Called while the
/// host is still suspended and after job assignment.
pub trait StartupGate: Sync {
    fn authorize(&self) -> Result<(), BoxError>;
}

/// `ProcessStartInfo` fields the guarded launch reads.
#[derive(Clone, Debug)]
pub struct HostStartInfo {
    /// `FileName` (passed as `lpApplicationName` and quoted as argv[0]).
    pub file_name: String,
    /// `ArgumentList` (wins over [`Self::arguments`] when non-empty).
    pub argument_list: Vec<String>,
    /// `Arguments` (raw, used only when the list is empty).
    pub arguments: String,
    /// `WorkingDirectory` (`""` by default, passed through verbatim like the 1.0.7 P/Invoke).
    pub working_directory: String,
    pub create_no_window: bool,
    pub use_shell_execute: bool,
    pub redirect_standard_input: bool,
    pub redirect_standard_output: bool,
    pub redirect_standard_error: bool,
    /// `Environment`: the inherited environment plus overrides.
    pub environment: EnvironmentVariables,
}

impl HostStartInfo {
    /// `new ProcessStartInfo(fileName)` with the environment materialized from this process.
    pub fn new(file_name: impl Into<String>) -> Self {
        Self {
            file_name: file_name.into(),
            argument_list: Vec::new(),
            arguments: String::new(),
            working_directory: String::new(),
            create_no_window: false,
            use_shell_execute: false,
            redirect_standard_input: false,
            redirect_standard_output: false,
            redirect_standard_error: false,
            environment: EnvironmentVariables::inherited(),
        }
    }

    /// `HostProcessGuardian.SuspendedProcess.BuildCommandLine(startInfo)`.
    pub fn command_line(&self) -> String {
        build_host_command_line(&self.file_name, &self.argument_list, &self.arguments)
    }

    /// `BuildEnvironmentBlock(startInfo.Environment)`.
    pub fn environment_block(&self) -> String {
        build_environment_block(&self.environment)
    }
}

/// The caller's own handle to the launched process (the 1.0.7 `Process` object of `LaunchResult`).
/// Independent of the guardian's original handle, which the guardian alone may close.
#[derive(Debug)]
pub struct ChildProcess {
    handle: OwnedHandle,
    pid: u32,
}

impl ChildProcess {
    /// Wraps a process handle (fakes may wrap e.g. a `std::process::Child` handle).
    pub fn from_handle(handle: OwnedHandle, pid: u32) -> Self {
        Self { handle, pid }
    }

    pub fn id(&self) -> u32 {
        self.pid
    }

    pub fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    /// `Process.HasExited` (a failed wait reads as not exited).
    pub fn has_exited(&self) -> bool {
        try_has_exited(self.handle.as_handle()) == Some(true)
    }

    /// `Process.WaitForExit(timeout)`; `None` waits forever.
    pub fn wait_for_exit(&self, timeout: Option<Duration>) -> bool {
        wait_signaled(self.handle.as_handle(), timeout)
    }

    /// `Process.ExitCode` once exited.
    pub fn exit_code(&self) -> Option<i32> {
        if !self.has_exited() {
            return None;
        }
        exit_code(self.handle.as_handle()).map(|code| code as i32)
    }

    /// `Process.StartTime.ToFileTimeUtc()` (the raw creation FILETIME).
    pub fn start_time_file_time_utc(&self) -> Option<i64> {
        process_creation_time(self.handle.as_handle())
    }

    /// `Process.Kill()`: `TerminateProcess(handle, -1)`.
    pub fn kill(&self) -> bool {
        // SAFETY: the handle is live for the lifetime of `self`.
        unsafe { TerminateProcess(self.handle.as_raw_handle(), u32::MAX) != 0 }
    }
}

/// `HostProcessGuardian.LaunchResult`.
#[derive(Debug)]
pub struct HostLaunch {
    pub process: ChildProcess,
    /// Always `Some` from [`Win32HostLauncher`]; fakes may omit it (the 1.0.7 non-Windows path).
    pub guardian: Option<HostProcessGuardian>,
    /// Present unless the launch had a credential input and no stdout endpoint.
    pub startup_stderr: Option<HostStartupStderr>,
}

/// Failures of a guarded launch, mirroring the 1.0.7 exception types and messages.
#[derive(Debug)]
pub enum HostLaunchError {
    /// `InvalidOperationException(message)`.
    InvalidOperation(&'static str),
    /// `ArgumentException(message)`.
    Argument(&'static str),
    /// `Win32Exception` (`LastWin32Error(operation)` or a system message).
    Win32(Win32Error),
    /// The startup gate's `Authorize()` failed (e.g. `ObjectDisposedException`).
    Gate(BoxError),
    /// The `processCreated` callback failed.
    ProcessCreated(BoxError),
    /// Starting the stderr drain failed.
    Io(std::io::Error),
    /// `AggregateException("Native mount host startup failed and exact process cleanup could
    /// not be proven.", error, cleanup)`.
    CleanupUnproven { error: Box<HostLaunchError>, cleanup: Box<HostLaunchError> },
}

impl HostLaunchError {
    pub(crate) fn cleanup_unproven(error: HostLaunchError, cleanup: HostLaunchError) -> Self {
        Self::CleanupUnproven { error: Box::new(error), cleanup: Box::new(cleanup) }
    }
}

impl fmt::Display for HostLaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOperation(message) | Self::Argument(message) => f.write_str(message),
            Self::Win32(error) => error.fmt(f),
            Self::Gate(error) | Self::ProcessCreated(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
            // AggregateException.Message: "{message} ({inner1}) ({inner2})".
            Self::CleanupUnproven { error, cleanup } => {
                write!(f, "{STARTUP_FAILED_CLEANUP_UNPROVEN} ({error}) ({cleanup})")
            }
        }
    }
}

impl std::error::Error for HostLaunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Win32(error) => Some(error),
            Self::Gate(error) | Self::ProcessCreated(error) => Some(error.as_ref()),
            Self::Io(error) => Some(error),
            Self::CleanupUnproven { error, .. } => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// Callback invoked with the PID while the process is still suspended
/// (`Action<uint>? processCreated`).
pub type ProcessCreated<'a> = &'a dyn Fn(u32) -> Result<(), BoxError>;

/// The guarded-launch seam. Higher crates take `&dyn HostLauncher` so tests can inject fakes.
pub trait HostLauncher: Send + Sync {
    fn start(
        &self,
        start_info: &HostStartInfo,
        gate: &dyn StartupGate,
        process_created: Option<ProcessCreated<'_>>,
    ) -> Result<HostLaunch, HostLaunchError>;

    /// `HostProcessGuardian.StartWithCredential(startInfo, gate, input)`: `input` becomes the
    /// child's stdin (the credential pipe reader); with an input there is no stderr capture.
    fn start_with_credential(
        &self,
        start_info: &HostStartInfo,
        gate: &dyn StartupGate,
        input: Option<BorrowedHandle<'_>>,
    ) -> Result<HostLaunch, HostLaunchError>;
}

/// The production [`HostLauncher`] (`CreateProcessW` + job object).
#[derive(Clone, Debug, Default)]
pub struct Win32HostLauncher {
    /// `HostProcessGuardian.CleanupTestHooks` for every guardian this launcher creates.
    pub hooks: Option<Arc<GuardianCleanupHooks>>,
}

impl Win32HostLauncher {
    pub fn new() -> Self {
        Self::default()
    }
}

impl HostLauncher for Win32HostLauncher {
    fn start(
        &self,
        start_info: &HostStartInfo,
        gate: &dyn StartupGate,
        process_created: Option<ProcessCreated<'_>>,
    ) -> Result<HostLaunch, HostLaunchError> {
        start_core(start_info, gate, process_created, None, None, self.hooks.clone())
    }

    fn start_with_credential(
        &self,
        start_info: &HostStartInfo,
        gate: &dyn StartupGate,
        input: Option<BorrowedHandle<'_>>,
    ) -> Result<HostLaunch, HostLaunchError> {
        start_core(start_info, gate, None, input, None, self.hooks.clone())
    }

}

/// An anonymous pipe whose write end is inheritable and whose read end is not
/// (`new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable)`).
pub(crate) struct InheritablePipe {
    pub(crate) read: OwnedHandle,
    pub(crate) write: OwnedHandle,
}

/// Creates a pipe whose `child_end` (read or write) is inheritable; the parent end is not.
///
/// The pipe is created non-inheritable and only the child end is then marked inheritable, so
/// the parent end is never inheritable, not even momentarily: a concurrent unrelated spawn
/// (e.g. `std::process::Command`, which inherits every inheritable handle) can never pick it
/// up and hold the pipe open past the end of the child.
pub(crate) fn create_pipe(child_reads: bool) -> Result<InheritablePipe, Win32Error> {
    let mut read: RawHandle = std::ptr::null_mut();
    let mut write: RawHandle = std::ptr::null_mut();
    // SAFETY: both out pointers are writable; null attributes give non-inheritable handles;
    // size 0 selects the default buffer size, as .NET does.
    if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) } == 0 {
        return Err(Win32Error::last());
    }
    // SAFETY: CreatePipe returned two fresh handles owned only here.
    let pipe = unsafe { InheritablePipe { read: OwnedHandle::from_raw_handle(read), write: OwnedHandle::from_raw_handle(write) } };
    let child_end = if child_reads { pipe.read.as_raw_handle() } else { pipe.write.as_raw_handle() };
    // SAFETY: `child_end` is one of the live handles just created.
    if unsafe { SetHandleInformation(child_end, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(Win32Error::last());
    }
    Ok(pipe)
}

/// RAII owner of an initialized `PROC_THREAD_ATTRIBUTE_LIST` and the handle array it points to.
struct AttributeList {
    buffer: Vec<usize>,
    _handles: Box<[RawHandle]>,
    initialized: bool,
}

impl AttributeList {
    fn as_ptr(&mut self) -> *mut core::ffi::c_void {
        self.buffer.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: the list was initialized by InitializeProcThreadAttributeList and is
            // deleted exactly once, before its buffer is freed.
            unsafe { DeleteProcThreadAttributeList(self.buffer.as_mut_ptr().cast()) };
        }
    }
}

/// `CreateRestrictedProcess`.
fn create_restricted_process(
    start_info: &HostStartInfo,
    command_line: &mut [u16],
    environment: &[u16],
    flags: u32,
    input: Option<RawHandle>,
    stderr: Option<RawHandle>,
    output: Option<RawHandle>,
) -> Result<PROCESS_INFORMATION, HostLaunchError> {
    let mut size = 0usize;
    // SAFETY: a null list with a size out pointer is the documented size query.
    unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
    if size == 0 {
        return Err(HostLaunchError::Win32(Win32Error::last_operation(HANDLE_LIST_OPERATION)));
    }
    let endpoints: Vec<RawHandle> = [input, output, stderr].into_iter().flatten().collect();
    if endpoints.is_empty() {
        return Err(HostLaunchError::Argument(STREAM_ENDPOINT_REQUIRED));
    }
    let mut list = AttributeList {
        buffer: vec![0usize; size.div_ceil(std::mem::size_of::<usize>())],
        _handles: endpoints.into_boxed_slice(),
        initialized: false,
    };
    // SAFETY: the buffer holds at least `size` writable, pointer-aligned bytes.
    if unsafe { InitializeProcThreadAttributeList(list.as_ptr(), 1, 0, &mut size) } == 0 {
        return Err(HostLaunchError::Win32(Win32Error::last_operation(HANDLE_LIST_OPERATION)));
    }
    list.initialized = true;
    let handles_ptr = list._handles.as_ptr();
    let handles_size = std::mem::size_of_val(&*list._handles);
    // SAFETY: the list is initialized; the handle array lives in `list` until after
    // CreateProcessW returns (the attribute list stores the pointer, not a copy).
    let updated = unsafe {
        UpdateProcThreadAttribute(
            list.as_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles_ptr.cast(),
            handles_size,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if updated == 0 {
        return Err(HostLaunchError::Win32(Win32Error::last_operation(HANDLE_LIST_OPERATION)));
    }
    // SAFETY: STARTUPINFOEXW is plain data; all-zero is a valid starting value.
    let mut info: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    info.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    info.StartupInfo.hStdInput = input.unwrap_or(INVALID_HANDLE_VALUE);
    info.StartupInfo.hStdOutput = output.unwrap_or(INVALID_HANDLE_VALUE);
    info.StartupInfo.hStdError = stderr.unwrap_or(INVALID_HANDLE_VALUE);
    info.lpAttributeList = list.as_ptr();
    let application = to_wide_nul(&start_info.file_name);
    let directory = to_wide_nul(&start_info.working_directory);
    // SAFETY: PROCESS_INFORMATION is plain data filled by CreateProcessW.
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every string is NUL-terminated and outlives the call; `command_line` is a
    // writable buffer as CreateProcessW requires; `environment` is a double-NUL-terminated
    // UTF-16 block; `info` and its attribute list (with the handle array) are live.
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            flags | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &info.StartupInfo,
            &mut process,
        )
    };
    if created == 0 {
        return Err(HostLaunchError::Win32(Win32Error::last_operation("CreateProcessW")));
    }
    Ok(process)
}

/// `SuspendedProcess`: the created, still-suspended host.
struct SuspendedProcess {
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
    startup_stderr: Option<HostStartupStderr>,
}

/// `SuspendedProcess.Create(startInfo, credentialInput, standardOutput)`.
fn create_suspended(
    start_info: &HostStartInfo,
    credential_input: Option<RawHandle>,
    standard_output: Option<RawHandle>,
    hooks: &Option<Arc<GuardianCleanupHooks>>,
) -> Result<SuspendedProcess, HostLaunchError> {
    if start_info.use_shell_execute {
        return Err(HostLaunchError::InvalidOperation(SHELL_EXECUTE_REFUSED));
    }
    if start_info.redirect_standard_input || start_info.redirect_standard_output || start_info.redirect_standard_error {
        return Err(HostLaunchError::InvalidOperation(REDIRECTED_STREAMS_REFUSED));
    }
    let mut command_line = to_wide_nul(&start_info.command_line());
    // Marshal.StringToHGlobalUni(block) copies the block plus one more NUL.
    let environment = to_wide_nul(&start_info.environment_block());

    let guard = CREATE_PROCESS_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let stderr_pipe = if credential_input.is_none() || standard_output.is_some() {
        Some(create_pipe(false).map_err(HostLaunchError::Win32)?)
    } else {
        None
    };
    let mut flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    if start_info.create_no_window {
        flags |= CREATE_NO_WINDOW;
    }
    let information = create_restricted_process(
        start_info,
        &mut command_line,
        &environment,
        flags,
        credential_input,
        stderr_pipe.as_ref().map(|pipe| pipe.write.as_raw_handle()),
        standard_output,
    )?;
    // DisposeLocalCopyOfClientHandle(): only the child keeps the write end.
    let stderr_read = stderr_pipe.map(|pipe| pipe.read);
    drop(guard);

    if information.hProcess.is_null() || information.hThread.is_null() {
        // SAFETY: each non-null handle came from CreateProcessW and is closed exactly once.
        unsafe {
            if !information.hProcess.is_null() {
                CloseHandle(information.hProcess);
            }
            if !information.hThread.is_null() {
                CloseHandle(information.hThread);
            }
        }
        return Err(HostLaunchError::InvalidOperation(INCOMPLETE_PROCESS_HANDLES));
    }
    // SAFETY: CreateProcessW returned fresh, non-null process and thread handles owned here.
    let (process, thread) =
        unsafe { (OwnedHandle::from_raw_handle(information.hProcess), OwnedHandle::from_raw_handle(information.hThread)) };
    let pid = information.dwProcessId;
    let startup_stderr = match stderr_read.map(HostStartupStderr::start).transpose() {
        Ok(stderr) => stderr,
        Err(error) => {
            HostProcessGuardian::abort_suspended(process, Some(thread), pid, hooks.clone())?;
            return Err(HostLaunchError::Io(error));
        }
    };
    Ok(SuspendedProcess { process, thread, pid, startup_stderr })
}

/// `DuplicateHandle(current, process, current, out, 0, FALSE, DUPLICATE_SAME_ACCESS)`: the
/// caller's own handle (the 1.0.7 `Process.GetProcessById(pid).SafeHandle`, taken while the
/// process is suspended; a duplicate cannot race with PID reuse at all).
fn duplicate_process_handle(process: BorrowedHandle<'_>) -> Result<OwnedHandle, Win32Error> {
    let mut duplicate: RawHandle = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess is a pseudo handle; `process` is live; `duplicate` is writable.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            process.as_raw_handle(),
            GetCurrentProcess(),
            &mut duplicate,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(Win32Error::system(last_error()));
    }
    // SAFETY: DuplicateHandle produced a new handle owned only here.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

fn start_core(
    start_info: &HostStartInfo,
    gate: &dyn StartupGate,
    process_created: Option<ProcessCreated<'_>>,
    credential_input: Option<BorrowedHandle<'_>>,
    standard_output: Option<BorrowedHandle<'_>>,
    hooks: Option<Arc<GuardianCleanupHooks>>,
) -> Result<HostLaunch, HostLaunchError> {
    let suspended = create_suspended(
        start_info,
        credential_input.map(|handle| handle.as_raw_handle()),
        standard_output.map(|handle| handle.as_raw_handle()),
        &hooks,
    )?;
    let SuspendedProcess { process, thread, pid, startup_stderr } = suspended;

    // Steps that fail before the guardian exists are reaped by a job-less guardian.
    let prepared = (|| {
        if let Some(callback) = process_created {
            callback(pid).map_err(HostLaunchError::ProcessCreated)?;
        }
        let child = duplicate_process_handle(process.as_handle()).map_err(HostLaunchError::Win32)?;
        Ok(ChildProcess::from_handle(child, pid))
    })();
    let child = match prepared {
        Ok(child) => child,
        Err(error) => {
            drop(startup_stderr);
            return Err(match HostProcessGuardian::abort_suspended(process, Some(thread), pid, hooks) {
                Ok(()) => error,
                Err(cleanup) => HostLaunchError::cleanup_unproven(error, cleanup),
            });
        }
    };

    // `Create(suspended, gate)` aborts and reports its own failures.
    let guardian = HostProcessGuardian::create_suspended(process, thread, pid, gate, hooks)?;
    if let Err(error) = guardian.resume_suspended_process() {
        drop(startup_stderr);
        return Err(match guardian.abort_startup() {
            Ok(()) => error,
            Err(cleanup) => HostLaunchError::cleanup_unproven(error, cleanup),
        });
    }
    Ok(HostLaunch { process: child, guardian: Some(guardian), startup_stderr })
}
