//! Windows tells when a disk or a volume appears or disappears, so nobody has to keep looking.

use std::ffi::c_void;
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation as pnp;
use windows_sys::Win32::System::Ioctl::{GUID_DEVINTERFACE_DISK, GUID_DEVINTERFACE_VOLUME};

/// One plugged-in drive is announced in several steps; they are answered together.
const BURST: Duration = Duration::from_millis(150);

static CHANGES: Mutex<u64> = Mutex::new(0);
static CHANGED: Condvar = Condvar::new();

fn count() -> MutexGuard<'static, u64> {
    CHANGES.lock().unwrap_or_else(|p| p.into_inner())
}

/// Ends every [`wait`] that is under way.
pub fn wake() {
    *count() += 1;
    CHANGED.notify_all();
}

unsafe extern "system" fn told(_: pnp::HCMNOTIFICATION, _: *const c_void, _: pnp::CM_NOTIFY_ACTION, _: *const pnp::CM_NOTIFY_EVENT_DATA, _: u32) -> u32 {
    wake();
    0
}

fn listen() -> bool {
    [GUID_DEVINTERFACE_DISK, GUID_DEVINTERFACE_VOLUME].into_iter().all(|class| {
        // SAFETY: a filter of zeroes is valid; the fields that matter are set below.
        let mut filter: pnp::CM_NOTIFY_FILTER = unsafe { std::mem::zeroed() };
        filter.cbSize = std::mem::size_of::<pnp::CM_NOTIFY_FILTER>() as u32;
        filter.FilterType = pnp::CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
        filter.u.DeviceInterface.ClassGuid = class;
        let mut handle: pnp::HCMNOTIFICATION = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are valid for the call; the callback uses only statics and stays registered until the process ends.
        unsafe { pnp::CM_Register_Notification(&filter, std::ptr::null(), Some(told), &mut handle) == pnp::CR_SUCCESS }
    })
}

/// How often something changed so far; nothing when Windows does not tell.
pub fn changes() -> Option<u64> {
    static LISTENING: OnceLock<bool> = OnceLock::new();
    LISTENING.get_or_init(listen).then(|| *count())
}

/// Waits for a change after `seen`, at most this long.
pub fn wait(seen: Option<u64>, limit: Duration) {
    let known = count();
    let seen = seen.unwrap_or(*known);
    let (guard, ended) = CHANGED.wait_timeout_while(known, limit, |now| *now == seen).unwrap_or_else(|p| p.into_inner());
    drop(guard);
    if !ended.timed_out() {
        std::thread::sleep(BURST);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_ends_the_wait() {
        let seen = changes();
        assert!(seen.is_some(), "Windows does not tell about drives");
        let clock = std::time::Instant::now();
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            wake();
        });
        wait(seen, Duration::from_secs(20));
        assert!(clock.elapsed() < Duration::from_secs(10));
        assert_ne!(changes(), seen);
    }
}
