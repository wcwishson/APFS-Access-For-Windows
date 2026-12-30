//! Texts the signed-in person has in the registry.

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};

use crate::wide::to_wide_nul as wide;

/// Programs that start with Windows, and the name of this one there.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "APFS Access";

pub fn user_text(key: &str, name: &str) -> Option<String> {
    let (key, name) = (wide(key), wide(name));
    let mut text = [0u16; 1024];
    let mut length = size_of_val(&text) as u32;
    // SAFETY: the strings are NUL-terminated and `length` is the size of the buffer.
    let code = unsafe {
        let value = text.as_mut_ptr().cast();
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), value, &mut length)
    };
    (code == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&text[..length as usize / 2]).trim_end_matches('\0').to_string())
}
