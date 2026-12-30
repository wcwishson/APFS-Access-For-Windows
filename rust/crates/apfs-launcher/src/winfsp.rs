//! WinFsp, the driver that shows APFS volumes as drives.

use std::io::{Error, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use apfs_model::net::{hex_upper, sha256};
use apfs_model::win::program_files;
use apfs_win::admin::system_folder;
use apfs_win::http;
use apfs_win::wide::to_wide_nul;
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;

/// The version the program is built and tested with.
const NEEDED: (u16, u16, u16) = (2, 2, 26215);
const INSTALLER: &str = "https://github.com/winfsp/winfsp/releases/download/v2.2B4/winfsp-2.2.26215.msi";
const INSTALLER_SHA256: &str = "2ECB5C89405488A95BBD8A01875E02C48534FD37BBDFD84488F7590464D65944";
const LARGEST_INSTALLER: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Ready,
    Missing,
    /// Installed since Windows started; the old driver may still be loaded.
    NeedsRestart,
}

pub fn file_version(file: &Path) -> Option<(u16, u16, u16, u16)> {
    let name = to_wide_nul(&file.to_string_lossy());
    // SAFETY: the buffer has the size Windows asked for and outlives the pointer into it, which
    // is read only after its length was checked.
    unsafe {
        let size = GetFileVersionInfoSizeW(name.as_ptr(), std::ptr::null_mut());
        let mut data = vec![0u8; size as usize];
        let (mut info, mut length) = (std::ptr::null_mut(), 0);
        let found = size > 0
            && GetFileVersionInfoW(name.as_ptr(), 0, size, data.as_mut_ptr().cast()) != 0
            && VerQueryValueW(data.as_ptr().cast(), to_wide_nul("\\").as_ptr(), &mut info, &mut length) != 0
            && length as usize >= size_of::<VS_FIXEDFILEINFO>();
        let info = found.then(|| info.cast::<VS_FIXEDFILEINFO>().read_unaligned())?;
        let (high, low) = (info.dwFileVersionMS, info.dwFileVersionLS);
        Some(((high >> 16) as u16, high as u16, (low >> 16) as u16, low as u16))
    }
}

/// The version of the driver Windows has registered.
fn registered_version(library: &Path) -> Option<(u16, u16)> {
    let name = to_wide_nul(&library.to_string_lossy());
    // SAFETY: the function has this signature in every WinFsp version; the library stays loaded
    // during the call.
    unsafe {
        let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;
        let library = LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), flags);
        if library.is_null() {
            return None;
        }
        let mut version = 0u32;
        let ask = GetProcAddress(library, c"FspFsctlServiceVersion".as_ptr().cast());
        let ask = ask.map(|ask| std::mem::transmute::<_, unsafe extern "C" fn(*mut u32) -> i32>(ask));
        let known = ask.is_some_and(|ask| ask(&mut version) >= 0);
        FreeLibrary(library);
        known.then_some(((version >> 16) as u16, version as u16))
    }
}

fn state_in(folder: &Path, started: SystemTime) -> State {
    let (library, driver) = (folder.join("winfsp-x64.dll"), folder.join("winfsp-x64.sys"));
    let is_new = |file: &Path| file.metadata().and_then(|m| m.created()).is_ok_and(|created| created >= started);
    if is_new(&library) || is_new(&driver) {
        return State::NeedsRestart;
    }
    match file_version(&library) {
        Some(found @ (a, b, c, _))
            if (a, b, c) >= NEEDED && file_version(&driver) == Some(found) && registered_version(&library) == Some((a, b)) =>
        {
            State::Ready
        }
        _ => State::Missing,
    }
}

pub fn state() -> State {
    // SAFETY: no arguments.
    let started = SystemTime::now() - Duration::from_millis(unsafe { GetTickCount64() });
    let states = program_files().map(|folder| state_in(&PathBuf::from(folder).join("WinFsp").join("bin"), started));
    [State::NeedsRestart, State::Ready].into_iter().find(|state| states.contains(state)).unwrap_or(State::Missing)
}

/// Gets a file whose hash is known.
fn fetch(url: &str, sha: &str, target: &Path) -> Result<()> {
    let mut content = Vec::new();
    http::get(url, LARGEST_INSTALLER, &mut |bytes| {
        content.extend_from_slice(bytes);
    })?;
    if hex_upper(&sha256(&content)) != sha {
        return Err(Error::other("The downloaded WinFsp installer is not the expected file."));
    }
    std::fs::write(target, content)
}

/// Downloads WinFsp into `folder`, which only administrators can write to, and installs it.
pub fn install(folder: &Path) -> Result<()> {
    const ACCEPTED: [i32; 3] = [0, 1641, 3010];
    std::fs::create_dir_all(folder)?;
    let file = folder.join("winfsp.msi");
    fetch(INSTALLER, INSTALLER_SHA256, &file)?;
    let status = Command::new(system_folder().join("msiexec.exe"))
        .arg("/i")
        .arg(&file)
        .args(["/passive", "/norestart", "MSIRESTARTMANAGERCONTROL=Disable", "REBOOT=ReallySuppress"])
        .status()?;
    let _ = std::fs::remove_file(&file);
    match status.code() {
        Some(code) if ACCEPTED.contains(&code) => Ok(()),
        code => Err(Error::other(format!("The WinFsp installer ended with code {}.", code.unwrap_or(-1)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_and_new_enough_winfsp_counts() {
        let folder = std::env::temp_dir().join(format!("apfs-winfsp-{}", apfs_win::sentinels::new_guid_n()));
        std::fs::create_dir_all(&folder).unwrap();
        let soon = SystemTime::now() + Duration::from_secs(60);
        assert_eq!(state_in(&folder, soon), State::Missing);
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        for name in ["winfsp-x64.dll", "winfsp-x64.sys"] {
            std::fs::copy(system.join("version.dll"), folder.join(name)).unwrap();
        }
        assert!(file_version(&folder.join("winfsp-x64.dll")).unwrap().0 >= 10);
        assert_eq!(state_in(&folder, soon), State::Missing, "another library is not WinFsp");
        assert_eq!(state_in(&folder, SystemTime::now() - Duration::from_secs(60)), State::NeedsRestart);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
