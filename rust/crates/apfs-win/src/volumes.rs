//! What Windows says about a mounted volume, its label and the programs that use it.

use std::os::windows::io::{AsRawHandle, OwnedHandle, RawHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, OPEN_EXISTING,
};

use crate::files::create_file;
use crate::process::{open_process, program_path, PROCESS_QUERY_LIMITED_INFORMATION};
use crate::wide::to_wide_nul;

const FILE_FS_LABEL_INFORMATION: u32 = 2;
/// Parts of Windows that look at every volume and let go of it by themselves.
const WINDOWS_ITSELF: [&str; 5] = ["ApfsAccess.FsHost", "explorer", "MsMpEng", "SearchIndexer", "SearchProtocolHost"];

#[link(name = "ntdll")]
extern "system" {
    fn NtSetVolumeInformationFile(file: RawHandle, status: *mut [usize; 2], information: *const u16, length: u32, class: u32) -> i32;
}

/// The bytes this user can still write next to the file `path`.
pub fn free_space(path: &str) -> Option<u64> {
    let folder = std::path::Path::new(path).parent()?.to_str()?;
    let mut free = 0u64;
    // SAFETY: `folder` is a NUL-terminated string and `free` is writable; the others are optional.
    let ok = unsafe { GetDiskFreeSpaceExW(to_wide_nul(folder).as_ptr(), &mut free, null_mut(), null_mut()) };
    (ok != 0).then_some(free)
}

/// Renames the volume mounted at `root`, such as `E:\`.
pub fn set_label(root: &str, name: &str) -> std::io::Result<()> {
    // SetVolumeLabelW opens the volume itself, which only an administrator may; the top folder will do.
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let folder = create_file(root, FILE_WRITE_DATA, share, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    let folder = folder.map_err(|code| std::io::Error::from_raw_os_error(code as i32))?;
    // The length in bytes, then the name.
    let name: Vec<u16> = name.encode_utf16().collect();
    let length = (name.len() * 2) as u32;
    let label: Vec<u16> = [length as u16, (length >> 16) as u16].into_iter().chain(name).collect();
    let mut status = [0usize; 2];
    // SAFETY: the handle is live, `label` holds as many bytes as passed and `status` is writable.
    match unsafe { NtSetVolumeInformationFile(folder.as_raw_handle(), &mut status, label.as_ptr(), length + 4, FILE_FS_LABEL_INFORMATION) } {
        0 => Ok(()),
        // SAFETY: only translates a number.
        code => Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(code) } as i32)),
    }
}

fn program_name(process: &OwnedHandle) -> Option<String> {
    Some(program_path(process)?.file_stem()?.to_string_lossy().into_owned())
}

/// The names of these programs, without those that let go of a volume by themselves. One of the `writers`
/// counts also between two files, when nothing is open. Explorer only counts then: it copies files.
pub fn program_names(ids: &[u32], writers: &[u32]) -> Vec<String> {
    let own = std::process::id();
    let name = |id: &u32| program_name(&open_process(PROCESS_QUERY_LIMITED_INFORMATION, *id)?);
    let looking = ids.iter().chain(writers).filter(|id| **id != own).filter_map(name).filter(|name| !WINDOWS_ITSELF.contains(&name.as_str()));
    let copying = writers.iter().filter_map(name).filter(|name| name == "explorer").map(|_| "File Explorer".to_string());
    let mut names: Vec<String> = looking.chain(copying).collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    #[test]
    fn programs_are_named_once_and_without_ourselves() {
        let mut other = std::process::Command::new("cmd.exe");
        let mut other = other.args(["/d", "/c", "set /p x="]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().unwrap();
        let names = super::program_names(&[other.id(), std::process::id(), other.id(), 0], &[other.id()]);
        // It unpacks many small files, and nothing is open right now.
        let between = super::program_names(&[], &[other.id(), std::process::id()]);
        other.kill().unwrap();
        other.wait().unwrap();
        assert_eq!((names, between), (vec!["cmd".to_string()], vec!["cmd".to_string()]));
    }
}
