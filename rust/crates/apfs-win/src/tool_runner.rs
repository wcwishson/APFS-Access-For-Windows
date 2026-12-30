//! `ProcessObserverRunner`: runs ApfsObserver.exe and every
//! observer-style management tool with redirected stdout/stderr (and stdin only when a
//! credential/input is supplied), working directory = the tool's directory, a deadline, a
//! per-stream byte cap, strict UTF-8 decoding, and owned-tree termination on failure.
//!
//! Process creation mirrors `System.Diagnostics.Process.Start` for `UseShellExecute = false`:
//! `CreateProcessW(NULL, BuildCommandLine(...), NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL
//! (inherited environment), WorkingDirectory or NULL, STARTF_USESTDHANDLES)` with anonymous
//! pipes whose parent ends are not inheritable, and stdin = the parent's stdin when not
//! redirected. Creation is serialized with every other launch in this crate.
//!
//! Tree termination (documented choice): the 1.0.7 runner calls `Process.Kill(entireProcessTree:
//! true)`, which walks a toolhelp snapshot of descendants. This port instead starts the tool
//! suspended, assigns it to a private job object *before* it runs, and terminates the job.
//! That reaches every descendant (including re-parented orphans) without walking PIDs that
//! may have been reused. The job is created without `KILL_ON_JOB_CLOSE`, so a successful run
//! leaves surviving descendants alone exactly as the 1.0.7 runner did. The termination code is
//! `-1` (`0xFFFFFFFF`), what `Process.Kill` passes to `TerminateProcess`. If the job cannot be
//! assigned (a parent job forbidding nesting), the root process alone is terminated.

use std::fmt;
use std::io::Write;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_OPERATION_ABORTED};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
use windows_sys::Win32::System::Threading::{CreateProcessW, ResumeThread, PROCESS_INFORMATION, STARTUPINFOW};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

use crate::cancel::CancellationSignal;
use crate::command_line::build_process_command_line;
use crate::dotnet::get_directory_name;
use crate::error::{last_error, BoxError, Win32Error, OPERATION_CANCELED};
use crate::guardian::{assign_process_to_job, terminate_job, terminate_process};
use crate::launch::{create_pipe, CREATE_NO_WINDOW, CREATE_PROCESS_LOCK, CREATE_SUSPENDED, STARTF_USESTDHANDLES};
use crate::ordinal::is_white_space_only;
use crate::process::{exit_code, try_has_exited, wait_signaled};
use crate::tool_location::app_base_directory;
use crate::wide::to_wide_nul;

/// `ProcessObserverRunner.Timeout` default.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// `ProcessObserverRunner.MaxOutputBytes` default (64 MiB per stream).
pub const DEFAULT_MAX_OUTPUT_BYTES: i64 = 64 * 1024 * 1024;
/// `ProcessObserverRunner.KillGracePeriod` default.
pub const DEFAULT_KILL_GRACE_PERIOD: Duration = Duration::from_secs(2);
/// Read chunk of each drain (`new byte[16 * 1024]`).
pub const DRAIN_CHUNK_BYTES: usize = 16 * 1024;
/// Poll interval of the blocking waits that stand in for the 1.0.7 awaits.
const WAIT_SLICE: Duration = Duration::from_millis(5);
/// `ERROR_NOT_ENOUGH_MEMORY` (a drain thread could not be created).
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

/// `InvalidDataException` for non-UTF-8 output.
pub const OUTPUT_NOT_UTF8: &str = "Observer output is not valid UTF-8.";
/// `IObserverRunner.RunWithCredential` default.
pub const NO_CREDENTIAL_TRANSPORT: &str = "This observer runner has no credential-pipe transport.";
/// `ArgumentException.ThrowIfNullOrWhiteSpace(observerPath)`.
pub const OBSERVER_PATH_BLANK: &str =
    "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'observerPath')";
/// `ArgumentOutOfRangeException(nameof(MaxOutputBytes))`.
pub const MAX_OUTPUT_BYTES_OUT_OF_RANGE: &str =
    "Specified argument was out of the range of valid values. (Parameter 'MaxOutputBytes')";
/// `ArgumentOutOfRangeException(nameof(KillGracePeriod))`.
pub const KILL_GRACE_OUT_OF_RANGE: &str =
    "Specified argument was out of the range of valid values. (Parameter 'KillGracePeriod')";
pub const ERROR_STARTING_PROCESS: &str = "An error occurred trying to start process '{0}' with working directory '{1}'. {2}";

/// `ObserverRunResult(ExitCode, StandardOutput, StandardError)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolRunResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// `ProcessObserverRunner` init properties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolRunOptions {
    pub timeout: Duration,
    pub max_output_bytes: i64,
    pub kill_grace_period: Duration,
}

impl Default for ToolRunOptions {
    fn default() -> Self {
        Self { timeout: DEFAULT_TIMEOUT, max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES, kill_grace_period: DEFAULT_KILL_GRACE_PERIOD }
    }
}

/// What is written to the tool's stdin before it is closed (`SupervisedCredential.SendAsync`).
/// Implementations write synchronously and should poll `cancel` between frames; a blocked
/// write is released when the owned process is terminated.
pub trait ToolInput: Sync {
    fn send(&self, stdin: &mut dyn Write, cancel: &dyn CancellationSignal) -> Result<(), BoxError>;
}

impl ToolInput for [u8] {
    fn send(&self, stdin: &mut dyn Write, _cancel: &dyn CancellationSignal) -> Result<(), BoxError> {
        stdin.write_all(self)?;
        stdin.flush()?;
        Ok(())
    }
}

impl ToolInput for Vec<u8> {
    fn send(&self, stdin: &mut dyn Write, cancel: &dyn CancellationSignal) -> Result<(), BoxError> {
        self.as_slice().send(stdin, cancel)
    }
}

/// Failures of a tool run (the 1.0.7 exception types and texts).
#[derive(Debug)]
pub enum ToolRunError {
    /// `ArgumentException` / `ArgumentOutOfRangeException` before the start.
    Argument(&'static str),
    /// `NotSupportedException` (runner without an input transport).
    NotSupported(&'static str),
    /// `OperationCanceledException`: `"The operation was canceled."` before the start, or
    /// `"ApfsObserver.exe (pid {pid}) cancelled; owned process exit confirmed."`.
    Canceled(String),
    /// `Win32Exception` from `Process.Start`.
    Start { code: u32, message: String },
    /// `TimeoutException`: `"ApfsObserver.exe (pid {pid}) did not complete within {s} seconds;
    /// owned process exit confirmed."`.
    Timeout(String),
    /// `InvalidOperationException`: `"ApfsObserver.exe (pid {pid}) exceeded MaxOutputBytes
    /// ({n} bytes); owned process stopped."` (inner: [`OUTPUT_LIMIT_EXCEEDED`]).
    OutputLimit(String),
    /// `InvalidDataException(OUTPUT_NOT_UTF8)`.
    InvalidData(&'static str),
    /// `ObserverCleanupException`: `"ApfsObserver.exe (pid {pid}) cleanup was not confirmed
    /// within {s} seconds."`.
    Cleanup { message: String, inner: Option<Win32Error> },
    /// The input writer failed (rethrown as-is).
    Input(BoxError),
    /// A pipe read failed with something other than end-of-stream.
    Io(Win32Error),
}

impl fmt::Display for ToolRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(message) | Self::NotSupported(message) | Self::InvalidData(message) => f.write_str(message),
            Self::Canceled(message) | Self::Timeout(message) | Self::OutputLimit(message) => f.write_str(message),
            Self::Start { message, .. } => f.write_str(message),
            Self::Cleanup { message, .. } => f.write_str(message),
            Self::Input(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ToolRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Input(error) => Some(error.as_ref()),
            Self::Io(error) => Some(error),
            Self::Cleanup { inner: Some(error), .. } => Some(error),
            _ => None,
        }
    }
}

/// `IObserverRunner`: the tool-running seam higher crates take as `&dyn ToolRunner`.
pub trait ToolRunner: Send + Sync {
    fn run(&self, tool: &str, arguments: &[String], cancel: &dyn CancellationSignal) -> Result<ToolRunResult, ToolRunError>;

    /// `RunWithCredential(observerPath, arguments, credential, cancellationToken)`.
    fn run_with_input(
        &self,
        _tool: &str,
        _arguments: &[String],
        _input: &dyn ToolInput,
        _cancel: &dyn CancellationSignal,
    ) -> Result<ToolRunResult, ToolRunError> {
        Err(ToolRunError::NotSupported(NO_CREDENTIAL_TRANSPORT))
    }
}

/// The production [`ToolRunner`] (`ProcessObserverRunner`).
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessToolRunner {
    pub options: ToolRunOptions,
}

impl ProcessToolRunner {
    pub fn new() -> Self {
        Self::default()
    }

}

impl ToolRunner for ProcessToolRunner {
    fn run(&self, tool: &str, arguments: &[String], cancel: &dyn CancellationSignal) -> Result<ToolRunResult, ToolRunError> {
        run_tool(&self.options, tool, arguments, None, cancel)
    }

    fn run_with_input(
        &self,
        tool: &str,
        arguments: &[String],
        input: &dyn ToolInput,
        cancel: &dyn CancellationSignal,
    ) -> Result<ToolRunResult, ToolRunError> {
        run_tool(&self.options, tool, arguments, Some(input), cancel)
    }
}

/// `TimeSpan.TotalSeconds` as .NET prints a double (`2`, `60`, `0.5`).
fn seconds_text(duration: Duration) -> String {
    format!("{}", duration.as_secs_f64())
}

/// The owned process: handle, job (when assignment succeeded) and pid.
struct Owned {
    process: OwnedHandle,
    job: Option<OwnedHandle>,
    pid: u32,
}

impl Owned {
    fn has_exited(&self) -> bool {
        try_has_exited(self.process.as_handle()) == Some(true)
    }

    /// `Kill(entireProcessTree: true)`.
    fn kill_tree(&self) -> Result<(), Win32Error> {
        let killed = match &self.job {
            Some(job) => terminate_job(job.as_handle(), u32::MAX),
            None => terminate_process(self.process.as_handle(), u32::MAX),
        };
        if killed || self.has_exited() {
            Ok(())
        } else {
            Err(Win32Error::system(last_error()))
        }
    }
}

/// A started tool before its threads exist.
struct Started {
    owned: Owned,
    stdin: Option<OwnedHandle>,
    stdout: OwnedHandle,
    stderr: OwnedHandle,
}

fn start_process(tool: &str, arguments: &[String], working_directory: &str, redirect_input: bool) -> Result<Started, ToolRunError> {
    let command_line = build_process_command_line(tool, arguments, "");
    let mut command_line = to_wide_nul(&command_line);
    let directory = (!working_directory.is_empty()).then(|| to_wide_nul(working_directory));
    let start_error = |code: u32| {
        let shown_directory = if working_directory.is_empty() {
            std::env::current_dir().map(|path| path.display().to_string()).unwrap_or_default()
        } else {
            working_directory.to_string()
        };
        ToolRunError::Start {
            code,
            message: ERROR_STARTING_PROCESS
                .replace("{0}", tool)
                .replace("{1}", &shown_directory)
                .replace("{2}", &Win32Error::system(code).to_string()),
        }
    };
    let pipe_error = |error: Win32Error| ToolRunError::Start { code: error.code, message: error.to_string() };

    let guard = CREATE_PROCESS_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
    let stdin_pipe = if redirect_input { Some(create_pipe(true).map_err(pipe_error)?) } else { None };
    let stdout_pipe = create_pipe(false).map_err(pipe_error)?;
    let stderr_pipe = create_pipe(false).map_err(pipe_error)?;
    // SAFETY: STARTUPINFOW is plain data; all-zero is a valid starting value.
    let mut info: STARTUPINFOW = unsafe { std::mem::zeroed() };
    info.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    info.dwFlags = STARTF_USESTDHANDLES;
    info.hStdInput = match &stdin_pipe {
        Some(pipe) => pipe.read.as_raw_handle(),
        // SAFETY: GetStdHandle only reads the process parameter block.
        None => unsafe { GetStdHandle(STD_INPUT_HANDLE) },
    };
    info.hStdOutput = stdout_pipe.write.as_raw_handle();
    info.hStdError = stderr_pipe.write.as_raw_handle();
    // SAFETY: PROCESS_INFORMATION is plain data filled by CreateProcessW.
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the command line is a writable NUL-terminated buffer; the optional directory is
    // NUL-terminated; `info` holds live handles; a null environment inherits ours.
    let created = unsafe {
        CreateProcessW(
            std::ptr::null(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            std::ptr::null(),
            directory.as_ref().map_or(std::ptr::null(), |directory| directory.as_ptr()),
            &info,
            &mut process,
        )
    };
    let code = last_error();
    // The child's ends are closed right after creation, still under the lock.
    let stdin = stdin_pipe.map(|pipe| pipe.write);
    let stdout = stdout_pipe.read;
    let stderr = stderr_pipe.read;
    drop(guard);
    if created == 0 {
        return Err(start_error(code));
    }
    // SAFETY: CreateProcessW returned fresh process and thread handles owned here.
    let (process_handle, thread) =
        unsafe { (OwnedHandle::from_raw_handle(process.hProcess), OwnedHandle::from_raw_handle(process.hThread)) };
    let job = crate::guardian::create_job_without_limits()
        .ok()
        .filter(|job| assign_process_to_job(job.as_handle(), process_handle.as_handle()).is_ok());
    // SAFETY: `thread` is the live, suspended primary thread.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let code = last_error();
        terminate_process(process_handle.as_handle(), u32::MAX);
        return Err(start_error(code));
    }
    Ok(Started { owned: Owned { process: process_handle, job, pid: process.dwProcessId }, stdin, stdout, stderr })
}

/// The deadline linked to the caller's token and to an output overrun.
struct Deadline<'a> {
    expires: Instant,
    caller: &'a dyn CancellationSignal,
    overrun: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
}

impl Deadline<'_> {
    fn is_cancelled(&self) -> bool {
        if self.cancelled.load(Ordering::SeqCst) {
            return true;
        }
        if Instant::now() >= self.expires || self.caller.is_cancelled() || self.overrun.load(Ordering::SeqCst) {
            self.cancelled.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

/// Outcome of one drain.
type DrainResult = Result<Vec<u8>, DrainError>;

#[derive(Debug)]
enum DrainError {
    Overrun,
    Canceled,
    Io(Win32Error),
}

struct Drain {
    thread: JoinHandle<DrainResult>,
}

impl Drain {
    fn start(pipe: OwnedHandle, limit: i64, overrun: Arc<AtomicBool>, cancelled: Arc<AtomicBool>) -> std::io::Result<Self> {
        let thread = std::thread::Builder::new().name("APFS tool output drain".into()).spawn(move || {
            let mut buffer = Vec::new();
            let mut chunk = vec![0u8; DRAIN_CHUNK_BYTES];
            loop {
                if cancelled.load(Ordering::SeqCst) {
                    return Err(DrainError::Canceled);
                }
                let mut read = 0u32;
                // SAFETY: the pipe handle is owned by this thread; `chunk` is writable for its
                // length; no OVERLAPPED is used on this synchronous anonymous pipe.
                let ok = unsafe {
                    ReadFile(pipe.as_raw_handle(), chunk.as_mut_ptr(), chunk.len() as u32, &mut read, std::ptr::null_mut())
                };
                if ok == 0 {
                    let code = last_error();
                    if code == ERROR_BROKEN_PIPE {
                        return Ok(buffer);
                    }
                    if code == ERROR_OPERATION_ABORTED || cancelled.load(Ordering::SeqCst) {
                        return Err(DrainError::Canceled);
                    }
                    return Err(DrainError::Io(Win32Error::system(code)));
                }
                if read == 0 {
                    return Ok(buffer);
                }
                if buffer.len() as i64 + i64::from(read) > limit {
                    overrun.store(true, Ordering::SeqCst);
                    cancelled.store(true, Ordering::SeqCst);
                    return Err(DrainError::Overrun);
                }
                buffer.extend_from_slice(&chunk[..read as usize]);
            }
        })?;
        Ok(Self { thread })
    }

    fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Cancels a blocked read (the 1.0.7 read was registered with the deadline token).
    fn cancel_io(&self) {
        if !self.thread.is_finished() {
            // SAFETY: the JoinHandle keeps the thread handle open; cancelling synchronous I/O
            // of a thread that is not blocked is a harmless no-op.
            unsafe { CancelSynchronousIo(self.thread.as_raw_handle()) };
        }
    }

    fn join(self) -> DrainResult {
        self.thread.join().unwrap_or(Err(DrainError::Canceled))
    }
}

/// A `Write` over the stdin pipe.
struct PipeWriter(OwnedHandle);

impl Write for PipeWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut written = 0u32;
        let length = bytes.len().min(u32::MAX as usize) as u32;
        // SAFETY: the handle is live; `bytes` is readable for `length` bytes; synchronous I/O.
        let ok = unsafe { WriteFile(self.0.as_raw_handle(), bytes.as_ptr(), length, &mut written, std::ptr::null_mut()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Waits until `done()` or the deadline is cancelled; returns whether `done()` held.
fn wait_until(deadline: &Deadline<'_>, mut done: impl FnMut() -> bool) -> bool {
    loop {
        if done() {
            return true;
        }
        if deadline.is_cancelled() {
            return false;
        }
        std::thread::sleep(WAIT_SLICE);
    }
}

/// What ended the happy path.
enum Failure {
    Canceled,
    Overrun,
    Input(BoxError),
    Io(Win32Error),
    InvalidData,
}

fn run_tool(
    options: &ToolRunOptions,
    tool: &str,
    arguments: &[String],
    input: Option<&dyn ToolInput>,
    cancel: &dyn CancellationSignal,
) -> Result<ToolRunResult, ToolRunError> {
    if is_white_space_only(tool) {
        return Err(ToolRunError::Argument(OBSERVER_PATH_BLANK));
    }
    if options.max_output_bytes < 1 {
        return Err(ToolRunError::Argument(MAX_OUTPUT_BYTES_OUT_OF_RANGE));
    }
    if options.kill_grace_period.is_zero() {
        return Err(ToolRunError::Argument(KILL_GRACE_OUT_OF_RANGE));
    }
    if cancel.is_cancelled() {
        return Err(ToolRunError::Canceled(OPERATION_CANCELED.to_string()));
    }
    let working_directory = get_directory_name(tool).unwrap_or_else(app_base_directory);
    let overrun = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    // `deadline.CancelAfter(Timeout)` is armed before `process.Start()`.
    let deadline = Deadline { expires: Instant::now() + options.timeout, caller: cancel, overrun: Arc::clone(&overrun), cancelled: Arc::clone(&cancelled) };
    let Started { owned, stdin, stdout, stderr } = start_process(tool, arguments, &working_directory, input.is_some())?;
    let pid = owned.pid;

    let spawn = |pipe| Drain::start(pipe, options.max_output_bytes, Arc::clone(&overrun), Arc::clone(&cancelled));
    let (stdout_drain, stderr_drain) = match (spawn(stdout), spawn(stderr)) {
        (Ok(out), Ok(err)) => (out, err),
        _ => {
            let _ = owned.kill_tree();
            return Err(ToolRunError::Io(Win32Error::system(ERROR_NOT_ENOUGH_MEMORY)));
        }
    };
    let drains = [stdout_drain, stderr_drain];

    let mut failure: Option<Failure> = None;
    // Credential frames, then stdin closed (`finally { process.StandardInput.Close(); }`).
    if let (Some(input), Some(stdin)) = (input, stdin) {
        let error_slot: Arc<Mutex<Option<BoxError>>> = Arc::new(Mutex::new(None));
        let writer_cancel = Arc::clone(&cancelled);
        let slot = Arc::clone(&error_slot);
        let sent = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let mut pipe = PipeWriter(stdin);
                let signal = AtomicFlag(writer_cancel);
                if let Err(error) = input.send(&mut pipe, &signal) {
                    *slot.lock().unwrap_or_else(|poison| poison.into_inner()) = Some(error);
                }
                drop(pipe);
            });
            let finished = wait_until(&deadline, || writer.is_finished());
            if !finished {
                // A blocked write is released by terminating the owned tree below.
                deadline.cancel();
                let _ = owned.kill_tree();
            }
            let _ = writer.join();
            finished
        });
        let input_error = error_slot.lock().unwrap_or_else(|poison| poison.into_inner()).take();
        failure = match (sent, input_error) {
            (_, Some(error)) if !deadline.is_cancelled() => Some(Failure::Input(error)),
            (true, None) => None,
            _ => Some(Failure::Canceled),
        };
    }
    if failure.is_none() && !wait_until(&deadline, || owned.has_exited()) {
        failure = Some(Failure::Canceled);
    }
    // Pipe draining is part of the execution deadline (inherited handles included).
    if failure.is_none() && !wait_until(&deadline, || drains.iter().all(Drain::is_finished)) {
        failure = Some(Failure::Canceled);
    }
    if failure.is_none() {
        let [out, err] = drains;
        let mut outputs: Vec<DrainResult> = vec![out.join(), err.join()];
        // `Task.WhenAll(...).WaitAsync` surfaces the first faulted drain.
        for output in &outputs {
            match output {
                Err(DrainError::Overrun) => failure = Some(Failure::Overrun),
                Err(DrainError::Io(error)) => failure = Some(Failure::Io(error.clone())),
                Err(DrainError::Canceled) => failure = Some(Failure::Canceled),
                Ok(_) => continue,
            }
            break;
        }
        if failure.is_none() && cancel.is_cancelled() {
            failure = Some(Failure::Canceled);
        }
        if failure.is_none() {
            let mut texts = outputs.drain(..).map(|output| output.ok().and_then(|bytes| String::from_utf8(bytes).ok()));
            match (texts.next().flatten(), texts.next().flatten()) {
                (Some(stdout), Some(stderr)) => {
                    let code = exit_code(owned.process.as_handle()).unwrap_or(0) as i32;
                    return Ok(ToolRunResult { exit_code: code, stdout, stderr });
                }
                _ => failure = Some(Failure::InvalidData),
            }
        }
        return Err(finish_failure(options, &owned, None, failure.unwrap_or(Failure::Canceled), &overrun, cancel, pid));
    }
    Err(finish_failure(options, &owned, Some(drains), failure.unwrap_or(Failure::Canceled), &overrun, cancel, pid))
}

/// A `CancellationSignal` over the shared deadline flag (handed to the input writer).
struct AtomicFlag(Arc<AtomicBool>);

impl CancellationSignal for AtomicFlag {
    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// The 1.0.7 `catch (Exception failure)` block: cancel the deadline, stop the owned tree, wait
/// `KillGracePeriod` for exit and drains, then pick the exception.
fn finish_failure(
    options: &ToolRunOptions,
    owned: &Owned,
    drains: Option<[Drain; 2]>,
    failure: Failure,
    overrun: &AtomicBool,
    cancel: &dyn CancellationSignal,
    pid: u32,
) -> ToolRunError {
    let mut cleanup_error: Option<Option<Win32Error>> = None;
    if !owned.has_exited() {
        if let Err(error) = owned.kill_tree() {
            cleanup_error = Some(Some(error));
        }
    }
    let grace_end = Instant::now() + options.kill_grace_period;
    if cleanup_error.is_none() {
        let remaining = grace_end.saturating_duration_since(Instant::now());
        if !wait_signaled(owned.process.as_handle(), Some(remaining)) && !owned.has_exited() {
            cleanup_error = Some(None);
        }
    }
    if let Some(drains) = drains {
        // deadline.Cancel() cancelled the pending reads.
        loop {
            drains.iter().for_each(Drain::cancel_io);
            if drains.iter().all(Drain::is_finished) || Instant::now() >= grace_end {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if cleanup_error.is_none() && !drains.iter().all(Drain::is_finished) {
            cleanup_error = Some(None);
        }
        if drains.iter().all(Drain::is_finished) {
            for drain in drains {
                let _ = drain.join();
            }
        }
        // Unfinished drains are detached; their pipe handles close when they return.
    }
    if let Some(inner) = cleanup_error {
        return ToolRunError::Cleanup {
            message: format!(
                "ApfsObserver.exe (pid {pid}) cleanup was not confirmed within {} seconds.",
                seconds_text(options.kill_grace_period)
            ),
            inner,
        };
    }
    if overrun.load(Ordering::SeqCst) {
        return ToolRunError::OutputLimit(format!(
            "ApfsObserver.exe (pid {pid}) exceeded MaxOutputBytes ({} bytes); owned process stopped.",
            options.max_output_bytes
        ));
    }
    if cancel.is_cancelled() {
        return ToolRunError::Canceled(format!("ApfsObserver.exe (pid {pid}) cancelled; owned process exit confirmed."));
    }
    match failure {
        Failure::Canceled | Failure::Overrun => ToolRunError::Timeout(format!(
            "ApfsObserver.exe (pid {pid}) did not complete within {} seconds; owned process exit confirmed.",
            seconds_text(options.timeout)
        )),
        Failure::Input(error) => ToolRunError::Input(error),
        Failure::Io(error) => ToolRunError::Io(error),
        Failure::InvalidData => ToolRunError::InvalidData(OUTPUT_NOT_UTF8),
    }
}
