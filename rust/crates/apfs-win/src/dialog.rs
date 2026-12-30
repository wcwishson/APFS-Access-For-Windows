//! Messages outside the dashboard window.

use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_SETFOREGROUND, MB_YESNO,
};

use crate::wide::to_wide_nul;

fn show(text: &str, style: u32) -> i32 {
    let (text, title) = (to_wide_nul(text), to_wide_nul("APFS Access"));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), style | MB_SETFOREGROUND) }
}

/// Shows a message and waits until it is closed.
pub fn message(text: &str) {
    show(text, MB_OK | MB_ICONINFORMATION);
}

/// Asks a question that is answered with yes or no.
pub fn ask(text: &str) -> bool {
    show(text, MB_YESNO | MB_ICONQUESTION) == IDYES
}
