//! Small things the app does with Windows itself.

use std::io::Result;
use std::process::Command;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{GlobalFree, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Shutdown::ShutdownBlockReasonCreate;
use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OPENFILENAMEW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, RegisterClassW, MSG, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW,
};

use apfs_win::wide::to_wide_nul as wide;

const UNICODE_TEXT: u32 = 13;

/// Puts text on the clipboard; false when another program holds it.
pub fn copy(text: &str) -> bool {
    let text = wide(text);
    // SAFETY: the clipboard is closed on every path once open; the memory block is large enough for
    // the text and belongs to Windows after `SetClipboardData` succeeded, otherwise it is freed here.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return false;
        }
        EmptyClipboard();
        let memory = GlobalAlloc(GMEM_MOVEABLE, 2 * text.len());
        let place = GlobalLock(memory).cast::<u16>();
        let mut done = false;
        if !place.is_null() {
            std::ptr::copy_nonoverlapping(text.as_ptr(), place, text.len());
            GlobalUnlock(memory);
            done = !SetClipboardData(UNICODE_TEXT, memory).is_null();
        }
        if !done {
            GlobalFree(memory);
        }
        CloseClipboard();
        done
    }
}

/// Lets the person choose a file. `kinds` is a list of names and patterns, each ended by a zero.
pub fn choose_file(title: &str, kinds: &str) -> Option<String> {
    // In a test nobody may be there to choose, and the question would come to the front.
    if let Some(file) = std::env::var("APFSACCESS_TEST_FILE").ok().filter(|_| cfg!(feature = "test-window")) {
        return Some(file);
    }
    let (title, kinds) = (wide(title), wide(kinds));
    let mut path = [0u16; 1024];
    // SAFETY: the structure is plain data; its texts end with a zero and outlive the call.
    let chosen = unsafe {
        let mut question: OPENFILENAMEW = std::mem::zeroed();
        question.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        question.hwndOwner = own_window();
        question.lpstrTitle = title.as_ptr();
        question.lpstrFilter = kinds.as_ptr();
        question.lpstrFile = path.as_mut_ptr();
        question.nMaxFile = path.len() as u32;
        question.Flags = OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_HIDEREADONLY | OFN_DONTADDTORECENT;
        GetOpenFileNameW(&mut question) != 0
    };
    chosen.then(|| String::from_utf16_lossy(path.split(|unit| *unit == 0).next().unwrap_or_default()))
}

/// The window of this program that is in front. A question must not lock the window of another
/// program, should the person have gone there meanwhile.
fn own_window() -> HWND {
    let mut owner = 0;
    // SAFETY: takes any window, also one that is gone.
    let window = unsafe { GetForegroundWindow() };
    unsafe { GetWindowThreadProcessId(window, &mut owner) };
    if owner == std::process::id() { window } else { std::ptr::null_mut() }
}

/// Opens a folder or a web page. File Explorer does it, so that nothing opened from here inherits
/// the administrator rights of this program.
pub fn open(what: &str) -> Result<()> {
    if cfg!(feature = "test-window") {
        // A test must not put windows in front of what the person is doing.
        eprintln!("would open {what}");
        return Ok(());
    }
    let explorer = apfs_win::admin::system_folder().with_file_name("explorer.exe");
    Command::new(explorer).arg(what).spawn().map(drop)
}

static AT_SESSION_END: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Does the work once. Every window of this program hears about the end on its own thread, and whoever
/// comes second waits, because the process ends when it returns.
pub fn session_ends() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Some(work) = AT_SESSION_END.get() {
            work();
        }
    });
}

/// Runs `work` when Windows shuts down or the person signs out; Windows waits for it.
pub fn at_session_end(work: impl Fn() + Send + Sync + 'static) {
    unsafe extern "system" fn on_message(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match message {
            WM_QUERYENDSESSION => {
                let reason = wide(&crate::words::say("Finishing writes to your APFS drives…"));
                // SAFETY: called by Windows for this window on the thread that owns it.
                unsafe { ShutdownBlockReasonCreate(window, reason.as_ptr()) };
                1
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    session_ends();
                }
                0
            }
            // SAFETY: the arguments are passed on as received.
            _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
        }
    }
    if AT_SESSION_END.set(Box::new(work)).is_err() {
        return;
    }
    // Before the mount programs: they are needed to finish the writes.
    // SAFETY: takes plain numbers.
    unsafe { SetProcessShutdownParameters(0x3FF, 0) };
    std::thread::spawn(|| {
        let name = wide("ApfsAccess.SessionEnd");
        // SAFETY: the class name outlives the window, and the procedure has the right signature.
        // Only a top-level window hears about the end of the session; this one is never shown.
        unsafe {
            let class = WNDCLASSW { lpfnWndProc: Some(on_message), lpszClassName: name.as_ptr(), ..std::mem::zeroed() };
            RegisterClassW(&class);
            let none = std::ptr::null_mut();
            CreateWindowExW(0, name.as_ptr(), name.as_ptr(), 0, 0, 0, 0, 0, none, none, none, std::ptr::null());
            let mut message: MSG = std::mem::zeroed();
            while GetMessageW(&mut message, none, 0, 0) > 0 {
                DispatchMessageW(&message);
            }
        }
    });
}

/// The present date and time on this PC, such as "2026-12-24 09.15". Names on a Mac take no colon.
pub fn now() -> String {
    let mut t = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut t) };
    format!("{:04}-{:02}-{:02} {:02}.{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute)
}
