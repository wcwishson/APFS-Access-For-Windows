//! Administrator rights: whether this process has them, and starting a program with them.

use std::io::{Error, Result};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Security::{CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

use crate::command_line::build_process_command_line;
use crate::wide::to_wide_nul;

/// Settings of the environment that survive a start as administrator. Anything else could be used
/// to make the program with more rights do something the person did not agree to.
pub const HANDED_OVER: [&str; 5] = [
    "APFSACCESS_LAUNCHER_PATH",
    "APFSACCESS_PORTABLE_ROOT",
    "APFSACCESS_RUNTIME_ROOT",
    "APFSACCESS_SPOOL_ROOT",
    "APFSACCESS_RECOVERY_ROOT",
];

/// Reads the `NAME=value` after `--set`; `None` unless the setting is one that is handed over.
pub fn handed_over(setting: &str) -> Option<(String, String)> {
    let (name, value) = setting.split_once('=').filter(|(name, _)| HANDED_OVER.contains(name))?;
    Some((name.into(), value.into()))
}

/// True when the administrators group is enabled in this process's token.
pub fn is_administrator() -> bool {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut length = SECURITY_MAX_SID_SIZE;
    let mut member = 0;
    // SAFETY: `sid` holds the largest possible SID and outlives both calls.
    unsafe {
        CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut length) != 0
            && CheckTokenMembership(std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut member) != 0
            && member != 0
    }
}

/// The folder with the programs of Windows itself. The environment is not asked: the person's own
/// settings could name another one.
pub fn system_folder() -> PathBuf {
    let mut path = [0u16; 260];
    // SAFETY: the buffer has the length given.
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    PathBuf::from(String::from_utf16_lossy(&path[..length.min(path.len())]))
}

/// Starts `program` as administrator, after Windows has asked, and hands over the settings.
/// `None`: the person declined.
pub fn start_as_administrator(program: &Path, arguments: &[&str]) -> Result<Option<OwnedHandle>> {
    let kept = HANDED_OVER.iter().filter_map(|name| Some((name, std::env::var(name).ok()?)));
    let kept = kept.flat_map(|(name, value)| ["--set".to_string(), format!("{name}={value}")]);
    let arguments: Vec<String> = arguments.iter().map(|a| a.to_string()).chain(kept).collect();
    let program = program.to_string_lossy();
    let line = build_process_command_line(&program, &arguments, "");
    let own = build_process_command_line(&program, &[], "");
    let (verb, file, arguments) = (to_wide_nul("runas"), to_wide_nul(&program), to_wide_nul(line[own.len()..].trim_start()));
    // SAFETY: every string outlives the call, and the returned handle is owned right away.
    unsafe {
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: arguments.as_ptr(),
            nShow: 1,
            ..std::mem::zeroed()
        };
        if ShellExecuteExW(&mut info) == 0 {
            const DECLINED: i32 = 1223;
            let error = Error::last_os_error();
            return if error.raw_os_error() == Some(DECLINED) { Ok(None) } else { Err(error) };
        }
        if info.hProcess.is_null() {
            return Err(Error::other("Windows did not return the started program."));
        }
        Ok(Some(OwnedHandle::from_raw_handle(info.hProcess)))
    }
}
