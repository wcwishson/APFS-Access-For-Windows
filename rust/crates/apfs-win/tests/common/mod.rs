//! Helpers shared by the apfs-win integration tests.
#![allow(dead_code)]

use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

/// The `apfs-win-test-child` helper built from `tests/support/test_child.rs`.
pub fn child_exe() -> String {
    env!("CARGO_BIN_EXE_apfs-win-test-child").to_string()
}

/// `%SystemRoot%\System32\<name>`.
pub fn system_exe(name: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(r"{root}\System32\{name}")
}

/// A unique directory under `%TEMP%\apfs-win-tests`, removed on drop.
pub struct TestDir(String);

impl TestDir {
    pub fn new(label: &str) -> Self {
        let base = std::env::temp_dir().join("apfs-win-tests").join(format!("{label}-{}", apfs_win::sentinels::new_guid_n()));
        std::fs::create_dir_all(&base).unwrap();
        let full = apfs_win::dotnet::get_full_path(&base.display().to_string()).unwrap();
        Self(full.trim_end_matches('\\').to_string())
    }

    pub fn path(&self) -> &str {
        &self.0
    }

    pub fn join(&self, name: &str) -> String {
        format!(r"{}\{name}", self.0)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        for _ in 0..50 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !std::path::Path::new(&self.0).exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// `SpinWait.SpinUntil(condition, timeout)`.
pub fn spin_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `(pid, parent pid, exe name)` for every process (Toolhelp snapshot).
pub fn process_snapshot() -> Vec<(u32, u32, String)> {
    // SAFETY: flags/pid are valid; the snapshot handle is closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    assert_ne!(snapshot, INVALID_HANDLE_VALUE);
    let mut result = Vec::new();
    // SAFETY: PROCESSENTRY32W is plain data; dwSize is set before the first call.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: the snapshot is live and `entry` is a writable PROCESSENTRY32W.
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while ok {
        let length = entry.szExeFile.iter().position(|unit| *unit == 0).unwrap_or(entry.szExeFile.len());
        result.push((entry.th32ProcessID, entry.th32ParentProcessID, String::from_utf16_lossy(&entry.szExeFile[..length])));
        // SAFETY: as above.
        ok = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: the snapshot handle is owned here and closed once.
    unsafe { CloseHandle(snapshot) };
    result
}

/// Every process whose parent chain reaches `root` (excluding `root`).
pub fn descendants_of(root: u32) -> Vec<(u32, String)> {
    let snapshot = process_snapshot();
    let mut found: Vec<(u32, String)> = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for (pid, ppid, name) in &snapshot {
            if *ppid == parent && *pid != root && !found.iter().any(|(seen, _)| seen == pid) {
                found.push((*pid, name.clone()));
                frontier.push(*pid);
            }
        }
    }
    found
}

/// `DedicatedPidAbsent(pid)`: a complete process enumeration does not list `pid`.
pub fn pid_absent(pid: u32) -> bool {
    apfs_win::process::try_observe_pid_absence(pid) == Some(true)
}
