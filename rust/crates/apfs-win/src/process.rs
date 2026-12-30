//! Process identity probes and small process/handle helpers.
//!
//! | 1.0.7 | Rust |
//! |---|---|
//! | `HostProcessGuardian.ObserveCurrentProcessCreationTime` (OpenProcess 0x1000) | [`observe_creation_time`] |
//! | `HostProcessGuardian.TryObserveOriginalPidAbsence` | [`try_observe_pid_absence`] |
//! | `HostProcessGuardian.TryGetProcessCreationTime` / `Win32ProcessIdentityProbe.TryGetCreationTime(Process)` | [`process_creation_time`] |
//! | `Win32ProcessIdentityProbe.TryGetCreationTime(int)` (OpenProcess 0x1000 \| SYNCHRONIZE) | [`try_get_creation_time`] |
//! | `Win32ProcessIdentityProbe.TryHasExited` | [`try_has_exited`] |
//! | `Win32ProcessPresenceProbe.TryIsEnumerated` (EnumProcesses) | [`try_is_enumerated`] |
//! | `Win32ToolhelpProcessPresenceProbe.TryIsEnumerated` | [`toolhelp_try_is_enumerated`] |

use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{FILETIME, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::EnumProcesses;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
};

use crate::error::last_error;

pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const SYNCHRONIZE: u32 = 0x0010_0000;
const ERROR_NO_MORE_FILES: u32 = 18;

pub fn open_process(access: u32, pid: u32) -> Option<OwnedHandle> {
    // SAFETY: OpenProcess has no pointer arguments; a null result is checked below.
    let handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: OpenProcess returned a fresh handle owned by nobody else.
    Some(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// `GetProcessTimes(handle)` creation time as a UTC FILETIME (`long`).
pub fn process_creation_time(process: BorrowedHandle<'_>) -> Option<i64> {
    let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    // SAFETY: `process` is live; the four out parameters are writable FILETIMEs.
    let ok = unsafe { GetProcessTimes(process.as_raw_handle(), &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    Some(((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime)) as i64)
}

/// `HostProcessGuardian.ObserveCurrentProcessCreationTime(pid)`: query-only open with
/// `PROCESS_QUERY_LIMITED_INFORMATION`.
pub fn observe_creation_time(pid: u32) -> Option<i64> {
    let current = open_process(PROCESS_QUERY_LIMITED_INFORMATION, pid)?;
    process_creation_time(std::os::windows::io::AsHandle::as_handle(&current))
}

pub fn try_get_creation_time(pid: i32) -> Option<i64> {
    if pid <= 0 {
        return None;
    }
    let handle = open_process(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, pid as u32)?;
    process_creation_time(std::os::windows::io::AsHandle::as_handle(&handle))
}

/// `WaitForSingleObject(handle, 0)`: `Some(true)` signaled, `Some(false)` timeout, `None`
/// otherwise (`Win32ProcessIdentityProbe.TryHasExited`).
pub fn try_has_exited(process: BorrowedHandle<'_>) -> Option<bool> {
    // SAFETY: `process` is a live waitable handle for the duration of the borrow.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Some(true),
        WAIT_TIMEOUT => Some(false),
        _ => None,
    }
}

/// `WaitForSingleObject(handle, timeout)` returning whether the handle was signaled.
pub fn wait_signaled(handle: BorrowedHandle<'_>, timeout: Option<Duration>) -> bool {
    let milliseconds = match timeout {
        None => u32::MAX,
        Some(duration) => duration.as_millis().min(u128::from(u32::MAX - 1)) as u32,
    };
    // SAFETY: `handle` is a live waitable handle for the duration of the borrow.
    unsafe { WaitForSingleObject(handle.as_raw_handle(), milliseconds) == WAIT_OBJECT_0 }
}

/// `GetExitCodeProcess(handle)`.
pub fn exit_code(process: BorrowedHandle<'_>) -> Option<u32> {
    let mut code = 0u32;
    // SAFETY: `process` is live and `code` is writable.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
        None
    } else {
        Some(code)
    }
}

/// `Environment.ProcessId`.
pub fn current_process_id() -> u32 {
    // SAFETY: no arguments; always succeeds.
    unsafe { GetCurrentProcessId() }
}

fn enum_processes(capacity: usize) -> Option<(Vec<u32>, u32, u32)> {
    let mut ids = vec![0u32; capacity];
    let bytes = (capacity * 4) as u32;
    let mut needed = 0u32;
    // SAFETY: `ids` is a writable array of exactly `bytes` bytes; `needed` is writable.
    if unsafe { EnumProcesses(ids.as_mut_ptr(), bytes, &mut needed) } == 0 {
        return None;
    }
    Some((ids, bytes, needed))
}

/// The file a process was started from.
pub fn program_path(process: &OwnedHandle) -> Option<PathBuf> {
    let mut path = [0u16; 1024];
    let mut length = path.len() as u32;
    // SAFETY: the handle is live and `path` holds `length` writable units.
    let ok = unsafe { QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut length) };
    (ok != 0).then(|| String::from_utf16_lossy(&path[..length as usize]).into())
}

/// Every running program whose file has this name: process id and file.
pub fn programs_named(name: &str) -> Vec<(u32, PathBuf)> {
    let ids = enum_processes(1 << 16).map(|(ids, bytes, _)| ids[..(bytes / 4) as usize].to_vec()).unwrap_or_default();
    let path = |id: u32| Some((id, program_path(&open_process(PROCESS_QUERY_LIMITED_INFORMATION, id)?)?));
    let is_wanted = |path: &Path| path.file_name().is_some_and(|file| file.eq_ignore_ascii_case(name));
    ids.into_iter().filter(|id| *id != 0).filter_map(path).filter(|(_, path)| is_wanted(path)).collect()
}

/// `HostProcessGuardian.TryObserveOriginalPidAbsence(pid)`: `Some(true)` when a complete
/// enumeration does not list `pid`, `None` when no complete enumeration was obtained.
pub fn try_observe_pid_absence(pid: u32) -> Option<bool> {
    let mut capacity = 1024usize;
    while capacity <= 1_048_576 {
        let (ids, bytes, needed) = enum_processes(capacity)?;
        if needed >= bytes {
            capacity *= 2;
            continue;
        }
        if needed % 4 != 0 {
            return None;
        }
        return Some(!ids[..(needed / 4) as usize].contains(&pid));
    }
    None
}

/// `Win32ProcessPresenceProbe.TryIsEnumerated(pid, out enumerated)`: `None` for the 1.0.7
/// `false` return, otherwise `Some(isEnumerated)`.
pub fn try_is_enumerated(pid: i32) -> Option<bool> {
    if pid <= 0 {
        return None;
    }
    let mut capacity = 1024usize;
    while capacity <= 1 << 20 {
        let (ids, bytes, returned) = enum_processes(capacity)?;
        let count = (returned / 4) as usize;
        if ids[..count.min(ids.len())].contains(&(pid as u32)) {
            return Some(true);
        }
        if returned < bytes {
            return Some(false);
        }
        capacity *= 2;
    }
    None
}

/// `Win32ToolhelpProcessPresenceProbe.TryIsEnumerated(pid, out enumerated)`: a process
/// snapshot walk bounded by 131072 entries and a 250 ms budget.
pub fn toolhelp_try_is_enumerated(pid: i32) -> Option<bool> {
    const MAXIMUM_PROCESS_ENTRIES: usize = 131_072;
    const ENUMERATION_BUDGET: Duration = Duration::from_millis(250);
    if pid <= 0 {
        return None;
    }
    // SAFETY: no pointer arguments; the result is validated below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: the snapshot handle is valid and owned only here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    // SAFETY: PROCESSENTRY32W is plain data; all-zero is a valid value (dwSize is set next).
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: the snapshot is live and `entry` is a writable PROCESSENTRY32W with dwSize set.
    if unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return None;
    }
    let started = Instant::now();
    for _ in 0..MAXIMUM_PROCESS_ENTRIES {
        if entry.th32ProcessID == pid as u32 {
            return Some(true);
        }
        if started.elapsed() >= ENUMERATION_BUDGET {
            return None;
        }
        // SAFETY: as for Process32FirstW.
        if unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) } != 0 {
            continue;
        }
        return if last_error() == ERROR_NO_MORE_FILES { Some(false) } else { None };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_process_is_enumerated_and_has_a_creation_time() {
        let pid = current_process_id();
        assert_eq!(try_observe_pid_absence(pid), Some(false));
        assert_eq!(try_is_enumerated(pid as i32), Some(true));
        assert_eq!(toolhelp_try_is_enumerated(pid as i32), Some(true));
        assert!(observe_creation_time(pid).is_some_and(|time| time > 0));
        let own = std::env::current_exe().unwrap();
        let found = programs_named(&own.file_name().unwrap().to_string_lossy());
        assert!(found.contains(&(pid, own)), "{found:?}");
        assert_eq!(try_get_creation_time(0), None);
        assert_eq!(try_is_enumerated(-1), None);
    }
}
