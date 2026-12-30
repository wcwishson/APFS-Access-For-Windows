//! Texts in the registry.

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

use crate::wide::to_wide_nul as wide;

/// Programs that start with Windows, and the name of this one there.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "APFS Access";
/// Given there, so that a start by Windows can be told from one by hand.
pub const WITH_WINDOWS: &str = "--with-windows";

/// A text of the signed-in person.
pub fn user_text(key: &str, name: &str) -> Option<String> {
    text(HKEY_CURRENT_USER, key, name)
}

/// The version of Windows, such as "11 24H2 (26100)".
pub fn windows_version() -> String {
    let read = |name| text(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", name).unwrap_or_default();
    let build = read("CurrentBuild");
    // Windows 11 still calls itself 10 there.
    let number = if build.parse().is_ok_and(|build: u32| build >= 22000) { 11 } else { 10 };
    format!("{number} {} ({build})", read("DisplayVersion"))
}

fn text(root: HKEY, key: &str, name: &str) -> Option<String> {
    let (key, name) = (wide(key), wide(name));
    let mut text = [0u16; 1024];
    let mut length = size_of_val(&text) as u32;
    // SAFETY: the strings are NUL-terminated and `length` is the size of the buffer.
    let code = unsafe {
        let value = text.as_mut_ptr().cast();
        RegGetValueW(root, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), value, &mut length)
    };
    (code == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&text[..length as usize / 2]).trim_end_matches('\0').to_string())
}
