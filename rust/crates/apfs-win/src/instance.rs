//! Only one service may own the drives of this PC at a time. The lock is a machine-wide
//! semaphore, so it is also seen by a copy running elevated or in another session.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{LocalFree, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Threading::{
    CreateEventExW, CreateSemaphoreExW, OpenEventW, ReleaseSemaphore, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    SEMAPHORE_MODIFY_STATE, SYNCHRONIZATION_SYNCHRONIZE,
};

use crate::wide::to_wide_nul as wide;

/// The name shared with every earlier release, so old and new copies exclude each other.
pub const INSTANCE_NAME: &str = r"Global\APFSAccess.Service.Instance";
/// The name under which the running app hears about a second start.
pub const SHOW_NAME: &str = r"Local\APFSAccess.Show";
/// The name under which the running app hears that a newer version wants its place. Only an
/// administrator can say so.
pub const REPLACE_NAME: &str = r"Local\APFSAccess.Replace";
const REPLACE_ACCESS: &str = "D:P(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)";
/// System and administrators: full control; signed-in users: wait and release.
const ACCESS: &str = "D:P(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x100002;;;AU)";

/// Full control for administrators; the signed-in person may wait and signal, without more rights.
const SHOW_ACCESS: &str = "D:P(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x100002;;;IU)S:(ML;;NW;;;ME)";

/// Creates a named object that `access` describes; `None` when that fails.
fn create(access: &str, make: impl FnOnce(&SECURITY_ATTRIBUTES) -> HANDLE) -> Option<OwnedHandle> {
    let access = wide(access);
    let mut descriptor = std::ptr::null_mut();
    let size = std::ptr::null_mut();
    // SAFETY: the string is NUL-terminated; the descriptor is freed once and only after the object
    // was created from it; the handle is new and owned here.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(access.as_ptr(), SDDL_REVISION_1, &mut descriptor, size) == 0 {
            return None;
        }
        #[allow(non_snake_case)]
        let nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
        let handle = make(&SECURITY_ATTRIBUTES { nLength, lpSecurityDescriptor: descriptor, bInheritHandle: 0 });
        LocalFree(descriptor);
        (!handle.is_null()).then(|| OwnedHandle::from_raw_handle(handle as _))
    }
}

/// Held for as long as the service runs; released on drop.
pub struct InstanceLock(OwnedHandle);

impl InstanceLock {
    /// `None` when another copy holds the lock or the lock cannot be opened; never a weaker lock.
    pub fn acquire(name: &str) -> Option<Self> {
        let name = wide(name);
        let rights = SEMAPHORE_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE;
        // SAFETY: the name is NUL-terminated and outlives the call, as do the attributes.
        let handle = create(ACCESS, |attributes| unsafe { CreateSemaphoreExW(attributes, 1, 1, name.as_ptr(), 0, rights) })?;
        // SAFETY: the handle is open for the duration of the call.
        let is_free = unsafe { WaitForSingleObject(handle.as_raw_handle() as _, 0) } == WAIT_OBJECT_0;
        // Only a lock that was taken may become `Self`: dropping one gives the count back.
        is_free.then(|| Self(handle))
    }
}

/// How a second start asks the running app to show its window, or to make way.
pub struct ShowRequests(OwnedHandle);

impl ShowRequests {
    pub fn listen(name: &str) -> Option<Self> {
        let access = if name == REPLACE_NAME { REPLACE_ACCESS } else { SHOW_ACCESS };
        let name = wide(name);
        let rights = EVENT_MODIFY_STATE | SYNCHRONIZATION_SYNCHRONIZE;
        // SAFETY: the name is NUL-terminated and outlives the call, as do the attributes.
        create(access, |attributes| unsafe { CreateEventExW(attributes, name.as_ptr(), 0, rights) }).map(Self)
    }

    /// Waits for the next request; false when waiting is not possible.
    pub fn wait(&self) -> bool {
        // SAFETY: the handle is open for the duration of the call.
        unsafe { WaitForSingleObject(self.0.as_raw_handle() as _, INFINITE) == WAIT_OBJECT_0 }
    }

    /// Whether an app is running that listens.
    pub fn is_heard(name: &str) -> bool {
        // SAFETY: the name is NUL-terminated; the handle is checked and owned right away.
        unsafe {
            let handle = OpenEventW(EVENT_MODIFY_STATE, 0, wide(name).as_ptr());
            !handle.is_null() && { drop(OwnedHandle::from_raw_handle(handle as _)); true }
        }
    }

    /// Asks the running app; false when none listens.
    pub fn send(name: &str) -> bool {
        // SAFETY: the name is NUL-terminated; the handle is checked and owned right away.
        unsafe {
            let handle = OpenEventW(EVENT_MODIFY_STATE, 0, wide(name).as_ptr());
            !handle.is_null() && SetEvent(OwnedHandle::from_raw_handle(handle as _).as_raw_handle() as _) != 0
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // SAFETY: the count taken by `acquire` is given back once.
        unsafe { ReleaseSemaphore(self.0.as_raw_handle() as _, 1, std::ptr::null_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_holder_is_refused_until_the_first_is_dropped() {
        let name = format!(r"Local\APFSAccess.Test.{}", crate::sentinels::new_guid_n());
        let first = InstanceLock::acquire(&name).expect("free");
        assert!(InstanceLock::acquire(&name).is_none());
        assert!(InstanceLock::acquire(&name).is_none(), "a refused start must not free the lock of the first");
        drop(first);
        assert!(InstanceLock::acquire(&name).is_some());
    }

    #[test]
    fn a_second_start_reaches_the_first() {
        let name = format!(r"Local\APFSAccess.Test.{}", crate::sentinels::new_guid_n());
        assert!(!ShowRequests::send(&name));
        let first = ShowRequests::listen(&name).expect("created");
        assert!(ShowRequests::send(&name));
        assert!(first.wait());
        drop(first);
        assert!(!ShowRequests::send(&name));
    }
}
