//! The Win32 pieces behind the pipe API: an overlapped named-pipe handle with blocking,
//! cancellable reads/writes/connects ([`Win32Pipe`]), security descriptors built from SDDL, and the
//! token and process queries endpoint authentication needs.
//!
//! Every overlapped operation is waited to completion before its `OVERLAPPED` leaves scope:
//! cancellation (signal, deadline or [`Win32Pipe::close`]) issues `CancelIoEx` and then waits for
//! the aborted operation, so no kernel write can land in freed memory.

use crate::cancel::CancellationSignal;
use apfs_model::error::{Error, Result};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_INFORMATION_CLASS,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, WaitForMultipleObjects,
};

/// How often a blocked operation re-checks its cancellation signal and deadline.
const POLL_MILLISECONDS: u32 = 15;

pub(crate) fn last_error() -> u32 {
    // SAFETY: GetLastError only reads the calling thread's last-error slot.
    unsafe { GetLastError() }
}

/// `Win32Exception(code)` text.
pub(crate) fn system_message(code: u32) -> String {
    apfs_win::error::system_message(code)
}

pub(crate) fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle() as HANDLE
}

/// A manual-reset event.
pub(crate) struct Event(OwnedHandle);

impl Event {
    pub(crate) fn new() -> Result<Event> {
        // SAFETY: no pointer arguments are dereferenced (null attributes and name).
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() {
            return Err(Error::Io(system_message(last_error())));
        }
        // SAFETY: CreateEventW returned a fresh handle owned by nobody else.
        Ok(Event(unsafe { OwnedHandle::from_raw_handle(handle as _) }))
    }

    fn raw(&self) -> HANDLE {
        raw(&self.0)
    }

    fn set(&self) {
        // SAFETY: a live event handle owned by `self`.
        unsafe { windows_sys::Win32::System::Threading::SetEvent(self.raw()) };
    }
}

/// The result of one overlapped operation.
enum Completion {
    Done(u32),
    Failed(u32),
    Cancelled,
}

/// An overlapped pipe handle (either end) with blocking operations.
pub(crate) struct Win32Pipe {
    handle: OwnedHandle,
    closed: AtomicBool,
    /// Set by [`Win32Pipe::close`] so a blocked wait wakes at once.
    closing: Event,
    /// Cancels every operation after this instant (`CancelAfter` on a linked token).
    deadline: Option<Instant>,
}

// SAFETY: the handle is only used through thread-safe Win32 calls; each operation owns its own
// OVERLAPPED and event.
unsafe impl Send for Win32Pipe {}
// SAFETY: as above; concurrent ReadFile/WriteFile/CancelIoEx on one overlapped handle are allowed.
unsafe impl Sync for Win32Pipe {}

impl Win32Pipe {
    /// Takes ownership of a pipe handle opened with `FILE_FLAG_OVERLAPPED`.
    pub(crate) fn new(handle: OwnedHandle) -> Result<Win32Pipe> {
        Ok(Win32Pipe { handle, closed: AtomicBool::new(false), closing: Event::new()?, deadline: None })
    }

    /// Every operation on this pipe ends with `OperationCanceled` after `deadline`.
    pub(crate) fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub(crate) fn raw(&self) -> HANDLE {
        raw(&self.handle)
    }

    /// The pipe handle, borrowed for as long as this pipe lives.
    pub(crate) fn handle(&self) -> BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    fn stop_requested(&self, cancel: &dyn CancellationSignal) -> bool {
        self.closed.load(Ordering::SeqCst)
            || cancel.is_cancelled()
            || self.deadline.is_some_and(|at| Instant::now() >= at)
    }

    /// Starts one overlapped operation and waits for it, cancelling it when asked to stop.
    fn run(
        &self,
        cancel: &dyn CancellationSignal,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
        immediate_success: &[u32],
    ) -> Result<Completion> {
        if self.stop_requested(cancel) {
            return Ok(Completion::Cancelled);
        }
        let event = Event::new()?;
        // SAFETY: OVERLAPPED is plain data; all-zero is its documented initial state.
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.raw();
        let started = start(self.raw(), &mut overlapped);
        if started == 0 {
            let code = last_error();
            if immediate_success.contains(&code) {
                return Ok(Completion::Done(0));
            }
            if code != ERROR_IO_PENDING {
                return Ok(Completion::Failed(code));
            }
        }
        let handles = [event.raw(), self.closing.raw()];
        loop {
            // SAFETY: both handles are live events owned by this frame or `self`.
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, POLL_MILLISECONDS) };
            if wait == WAIT_OBJECT_0 {
                break;
            }
            if self.stop_requested(cancel) {
                // SAFETY: `overlapped` belongs to the operation started above on this handle.
                unsafe { CancelIoEx(self.raw(), &overlapped) };
                let mut transferred = 0u32;
                // SAFETY: waits for the (cancelled or completed) operation; `overlapped` and its
                // event stay alive until this returns.
                let ok = unsafe { GetOverlappedResult(self.raw(), &overlapped, &mut transferred, 1) };
                if ok != 0 {
                    return Ok(Completion::Done(transferred));
                }
                let code = last_error();
                return Ok(if code == ERROR_OPERATION_ABORTED { Completion::Cancelled } else { Completion::Failed(code) });
            }
        }
        let mut transferred = 0u32;
        // SAFETY: the operation completed (its event is signaled); `overlapped` is still alive.
        let ok = unsafe { GetOverlappedResult(self.raw(), &overlapped, &mut transferred, 0) };
        if ok != 0 {
            Ok(Completion::Done(transferred))
        } else {
            let code = last_error();
            Ok(if code == ERROR_OPERATION_ABORTED { Completion::Cancelled } else { Completion::Failed(code) })
        }
    }

    pub(crate) fn wait_for_connection(&self, cancel: &dyn CancellationSignal) -> Result<()> {
        // SAFETY: `h` is this pipe's live handle and `o` a live OVERLAPPED for the call.
        match self.run(cancel, |h, o| unsafe { ConnectNamedPipe(h, o) }, &[ERROR_PIPE_CONNECTED])? {
            Completion::Done(_) => Ok(()),
            Completion::Cancelled => Err(Error::OperationCanceled),
            Completion::Failed(code) => Err(Error::Io(system_message(code))),
        }
    }

    /// `Stream.ReadAsync`: 0 at end of stream (`ERROR_BROKEN_PIPE` / `ERROR_PIPE_NOT_CONNECTED`).
    pub(crate) fn read_some(&self, buffer: &mut [u8], cancel: &dyn CancellationSignal) -> Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let length = buffer.len().min(u32::MAX as usize) as u32;
        let pointer = buffer.as_mut_ptr();
        // SAFETY: `pointer` addresses `length` writable bytes that outlive the operation (run
        // waits for completion before returning); `h`/`o` are live.
        let outcome = self.run(cancel, |h, o| unsafe { ReadFile(h, pointer, length, std::ptr::null_mut(), o) }, &[])?;
        match outcome {
            Completion::Done(n) => Ok(n as usize),
            Completion::Cancelled => Err(Error::OperationCanceled),
            Completion::Failed(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => Ok(0),
            Completion::Failed(code) => Err(Error::Io(system_message(code))),
        }
    }

    /// `Stream.WriteAsync` of every byte.
    pub(crate) fn write_all_bytes(&self, mut bytes: &[u8], cancel: &dyn CancellationSignal) -> Result<()> {
        while !bytes.is_empty() {
            let length = bytes.len().min(1 << 30) as u32;
            let pointer = bytes.as_ptr();
            // SAFETY: `pointer` addresses `length` readable bytes that outlive the operation.
            let outcome = self.run(cancel, |h, o| unsafe { WriteFile(h, pointer, length, std::ptr::null_mut(), o) }, &[])?;
            match outcome {
                Completion::Done(n) if n > 0 => bytes = &bytes[n as usize..],
                Completion::Done(_) => return Err(Error::Io("Pipe is broken.".into())),
                Completion::Cancelled => return Err(Error::OperationCanceled),
                Completion::Failed(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED) => {
                    return Err(Error::Io("Pipe is broken.".into()))
                }
                Completion::Failed(code) => return Err(Error::Io(system_message(code))),
            }
        }
        Ok(())
    }

    /// Stops every pending and later operation; the handle closes when the pipe is dropped.
    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.closing.set();
            // SAFETY: cancels every pending operation on this live handle (any thread).
            unsafe { CancelIoEx(self.raw(), std::ptr::null()) };
        }
    }
}

impl crate::peer::PipeIo for Win32Pipe {
    fn read(&self, buffer: &mut [u8], cancel: &dyn CancellationSignal) -> Result<usize> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::ObjectDisposed("Cannot access a closed pipe.".into()));
        }
        self.read_some(buffer, cancel)
    }

    fn write_all(&self, bytes: &[u8], cancel: &dyn CancellationSignal) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::ObjectDisposed("Cannot access a closed pipe.".into()));
        }
        self.write_all_bytes(bytes, cancel)
    }

    fn close(&self) {
        Win32Pipe::close(self);
    }
}

// ------------------------------------------------------------------ security descriptors

/// A self-relative security descriptor from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> Result<SecurityDescriptor> {
        let text = wide_nul(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `text` is NUL-terminated; `descriptor` receives a LocalAlloc'd block freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), 1, &mut descriptor, std::ptr::null_mut())
        };
        if ok == 0 || descriptor.is_null() {
            return Err(Error::InvalidOperation(system_message(last_error())));
        }
        Ok(SecurityDescriptor(descriptor))
    }

    /// Non-inheritable attributes pointing at this descriptor (valid while `self` lives).
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the block was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0 as _) };
    }
}

// ------------------------------------------------------------------ tokens and processes

pub(crate) const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
pub(crate) const TOKEN_USER: TOKEN_INFORMATION_CLASS = 1;
pub(crate) const TOKEN_OWNER: TOKEN_INFORMATION_CLASS = 4;
pub(crate) const TOKEN_SESSION_ID: TOKEN_INFORMATION_CLASS = 12;
pub(crate) const TOKEN_INTEGRITY_LEVEL: TOKEN_INFORMATION_CLASS = 25;

/// `Win32Exception(code, text)`: the 1.0.7 message is the fixed text.
pub(crate) fn win32(code: u32, text: impl Into<String>) -> Error {
    let _ = code;
    Error::Io(text.into())
}

/// `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)`.
pub(crate) fn open_process_query(pid: u32) -> std::result::Result<OwnedHandle, u32> {
    // SAFETY: no pointer arguments; a null result is checked.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(last_error());
    }
    // SAFETY: a fresh handle owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as _) })
}

/// `OpenProcessToken(process, TOKEN_QUERY)`.
pub(crate) fn open_token(process: HANDLE) -> std::result::Result<OwnedHandle, u32> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is live for the call; `token` is a valid out pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error());
    }
    // SAFETY: a fresh token handle owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(token as _) })
}

/// The current process token (the pseudo-handle needs no close).
pub(crate) fn current_process_token() -> std::result::Result<OwnedHandle, u32> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for this process.
    open_token(unsafe { GetCurrentProcess() })
}

/// `QueryTokenInformation`: sized query then the real one (8-byte aligned buffer).
pub(crate) fn token_information(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>> {
    let mut required = 0u32;
    // SAFETY: a size query: null buffer of length 0, `required` is a valid out pointer.
    let _ = unsafe { GetTokenInformation(raw(token), class, std::ptr::null_mut(), 0, &mut required) };
    let error = last_error();
    if required == 0 || error != ERROR_INSUFFICIENT_BUFFER {
        return Err(win32(error, "Could not size pipe endpoint token information."));
    }
    let mut buffer = vec![0u64; (required as usize).div_ceil(8)];
    // SAFETY: `buffer` holds at least `required` writable bytes.
    let ok = unsafe { GetTokenInformation(raw(token), class, buffer.as_mut_ptr().cast(), required, &mut required) };
    if ok == 0 {
        return Err(win32(last_error(), "Could not query pipe endpoint token information."));
    }
    Ok(buffer)
}

/// The SID string of a `SID_AND_ATTRIBUTES`-led (TokenUser) or `TOKEN_OWNER` buffer: both
/// start with the SID pointer.
pub(crate) fn sid_at_start(buffer: &[u64], missing: &str) -> Result<String> {
    let sid = buffer[0] as usize as PSID;
    if sid.is_null() {
        return Err(Error::InvalidOperation(missing.into()));
    }
    sid_string(sid)
}

/// `new SecurityIdentifier(sid).Value`.
pub(crate) fn sid_string(sid: PSID) -> Result<String> {
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points into a live token-information buffer; `text` receives a LocalAlloc'd
    // string freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return Err(Error::Argument(system_message(last_error())));
    }
    // SAFETY: `text` is a NUL-terminated UTF-16 string owned by us until LocalFree.
    let value = unsafe {
        let mut length = 0usize;
        while *text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, length))
    };
    // SAFETY: frees the string allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(text as _) };
    Ok(value)
}

/// The last sub-authority (RID) of the integrity SID in a `TOKEN_MANDATORY_LABEL` buffer.
pub(crate) fn integrity_rid(buffer: &[u64]) -> Result<i32> {
    let sid = buffer[0] as usize as PSID;
    if sid.is_null() {
        return Err(Error::InvalidOperation("The pipe endpoint token has no integrity SID.".into()));
    }
    // SAFETY: `sid` points to a valid SID inside the live token-information buffer.
    let count_pointer = unsafe { GetSidSubAuthorityCount(sid) };
    if count_pointer.is_null() {
        return Err(win32(last_error(), "Could not read the pipe endpoint integrity SID."));
    }
    // SAFETY: GetSidSubAuthorityCount returned a pointer into the SID.
    let count = unsafe { *count_pointer };
    if count == 0 {
        return Err(Error::InvalidOperation("The pipe endpoint integrity SID is invalid.".into()));
    }
    // SAFETY: `count - 1` is a valid sub-authority index of this SID.
    let rid_pointer = unsafe { GetSidSubAuthority(sid, u32::from(count) - 1) };
    if rid_pointer.is_null() {
        return Err(win32(last_error(), "Could not read the pipe endpoint integrity level."));
    }
    // SAFETY: GetSidSubAuthority returned a pointer into the SID.
    Ok(unsafe { *rid_pointer } as i32)
}

/// The session id in a `TokenSessionId` buffer.
pub(crate) fn session_id(buffer: &[u64]) -> i32 {
    (buffer[0] & 0xFFFF_FFFF) as u32 as i32
}

/// `QueryFullProcessImageNameW(process, 0, ...)`, 1024 units doubling to 32768 on
/// `ERROR_INSUFFICIENT_BUFFER`.
pub(crate) fn process_image_name(process: &OwnedHandle, process_id: i32) -> Result<String> {
    let mut capacity = 1024usize;
    while capacity <= 32_768 {
        let mut buffer = vec![0u16; capacity];
        let mut length = capacity as u32;
        // SAFETY: `buffer` holds `length` writable units; `length` is a valid in/out pointer.
        let ok = unsafe { QueryFullProcessImageNameW(raw(process), 0, buffer.as_mut_ptr(), &mut length) };
        if ok != 0 {
            return Ok(String::from_utf16_lossy(&buffer[..length as usize]));
        }
        let error = last_error();
        if error != ERROR_INSUFFICIENT_BUFFER {
            return Err(win32(error, format!("Could not query pipe endpoint process image {process_id}.")));
        }
        capacity *= 2;
    }
    Err(Error::InvalidOperation("The pipe endpoint process image path is too long.".into()))
}

/// `Process.GetProcessById(pid).StartTime.ToUniversalTime().Ticks`.
pub(crate) fn process_start_time_utc_ticks(pid: i32) -> Result<i64> {
    let file_time = u32::try_from(pid)
        .ok()
        .and_then(apfs_win::process::observe_creation_time)
        .ok_or_else(|| Error::Argument(format!("Process with an Id of {pid} is not running.")))?;
    Ok(file_time + apfs_json::datetime::FILETIME_EPOCH_TICKS)
}

/// The current process token's TokenUser SID string.
pub(crate) fn current_user_sid() -> Result<String> {
    let token = current_process_token().map_err(|code| Error::Io(system_message(code)))?;
    sid_at_start(&token_information(&token, TOKEN_USER)?, "The current token has no user SID.")
}

/// The current process token's default owner SID string (`WindowsIdentity.Owner`).
pub(crate) fn current_owner_sid() -> Result<String> {
    let token = current_process_token().map_err(|code| Error::Io(system_message(code)))?;
    sid_at_start(&token_information(&token, TOKEN_OWNER)?, "The current token has no owner SID.")
}
