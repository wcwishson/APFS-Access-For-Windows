//! Drives and devices:
//!
//! | 1.0.7 | Rust |
//! |---|---|
//! | `Win32PhysicalDriveEnumerator.EnumeratePhysicalDrives` | [`enumerate_physical_drives`] |
//! | `...MergeAndDeduplicateCandidates` | [`merge_and_deduplicate_candidates`] |
//! | `...DeduplicateAndSortPhysicalDrives` | [`deduplicate_and_sort_physical_drives`] |
//! | `...TryParsePhysicalDriveNumber` / `FormatPhysicalDrivePath` | [`try_parse_physical_drive_number`], [`format_physical_drive_path`] |
//! | `...ParseDosDeviceNamesBuffer` | [`parse_dos_device_names_buffer`] |
//! | `...TryQueryStorageDeviceNumber` (IOCTL 0x2D1080) | [`try_query_storage_device_number`] |
//! | `NativeApfsBackend.Win32StorageDescriptor.TryGetPhysicalDriveDisplayName` (IOCTL 0x2D1400) | [`try_get_physical_drive_display_name`] |
//! | `...TryGetPhysicalDriveDiscoveryFingerprint` (IOCTL 0x70050) | [`try_get_physical_drive_layout_fingerprint`] |
//! | `NativeApfsBackend.Win32DriveVisibilityProbe.ProbeMountPoint` / `HasDosDevice` | [`probe_mount_point`], [`has_dos_device`] |
//! | `NativeApfsBackend.Win32ShellChangeNotify.NotifyDriveRemoved` | [`notify_drive_removed`] |
//! | `QueryDosDeviceW` (CLI `FsHostSupervisor`) | [`query_dos_device`] |
//! | `Environment.GetLogicalDrives()` | [`logical_drives`] |

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use sha2::{Digest, Sha256};
use windows_sys::core::GUID;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
    SetupDiGetDeviceInterfaceDetailW, SP_DEVICE_INTERFACE_DATA, SP_DEVINFO_DATA,
};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{ImpersonateLoggedOnUser, TOKEN_DUPLICATE, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{GetFileAttributesW, GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_READ};
use windows_sys::Win32::System::Threading::{OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
use windows_sys::Win32::UI::Shell::SHChangeNotify;

use crate::error::{last_error, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND};
use crate::files::{create_file, OPEN_EXISTING};
use crate::ordinal::{is_white_space, is_white_space_only, starts_with_ignore_case, trim, equals_ignore_case};
use crate::wide::{to_wide_nul, until_nul};

/// `GUID_DEVINTERFACE_DISK` {53f56307-b6bf-11d0-94f2-00a0c91efb8b}.
pub const GUID_DEVINTERFACE_DISK: GUID = GUID {
    data1: 0x53f5_6307,
    data2: 0xb6bf,
    data3: 0x11d0,
    data4: [0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b],
};
pub const DIGCF_PRESENT: u32 = 0x2;
pub const DIGCF_DEVICEINTERFACE: u32 = 0x10;
pub const SHARE_READ_WRITE_DELETE: u32 = 7;
pub const FILE_DEVICE_DISK: u32 = 7;
pub const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
pub const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const DESCRIPTOR_BUFFER_LENGTH: usize = 4096;
const DEVICE_PREFIX: &str = r"\\.\PhysicalDrive";
const BARE_PREFIX: &str = "PhysicalDrive";

/// `FormatPhysicalDrivePath(n)`: `\\.\PhysicalDrive{n}`.
pub fn format_physical_drive_path(drive_number: i32) -> String {
    format!(r"{DEVICE_PREFIX}{drive_number}")
}

/// `TryParsePhysicalDriveNumber(path)`: trimmed, `\\?\` respelled `\\.\`, then
/// `\\.\PhysicalDrive<digits>` or `PhysicalDrive<digits>` (OrdinalIgnoreCase prefix, ASCII
/// digits, `int` range).
pub fn try_parse_physical_drive_number(path: Option<&str>) -> Option<i32> {
    let path = path.filter(|path| !is_white_space_only(path))?;
    let mut normalized = trim(path).to_string();
    if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        normalized = format!(r"\\.\{rest}");
    }
    let tail = if starts_with_ignore_case(&normalized, DEVICE_PREFIX) {
        &normalized[DEVICE_PREFIX.len()..]
    } else if starts_with_ignore_case(&normalized, BARE_PREFIX) {
        &normalized[BARE_PREFIX.len()..]
    } else {
        return None;
    };
    if tail.is_empty() || !tail.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    tail.parse::<i32>().ok().filter(|number| *number >= 0)
}

/// `DeduplicateAndSortPhysicalDrives(paths)`: physical spellings sorted by number and
/// deduplicated, then the other (trimmed, OrdinalIgnoreCase-unique) entries in input order.
pub fn deduplicate_and_sort_physical_drives<'a>(paths: impl IntoIterator<Item = Option<&'a str>>) -> Vec<String> {
    let mut numbers = std::collections::BTreeSet::new();
    let mut extra: Vec<String> = Vec::new();
    for raw in paths {
        let Some(raw) = raw.filter(|raw| !is_white_space_only(raw)) else { continue };
        let trimmed = trim(raw);
        if let Some(number) = try_parse_physical_drive_number(Some(trimmed)) {
            numbers.insert(number);
        } else if !extra.iter().any(|seen| equals_ignore_case(seen, trimmed)) {
            extra.push(trimmed.to_string());
        }
    }
    numbers.into_iter().map(format_physical_drive_path).chain(extra).collect()
}

pub fn merge_and_deduplicate_candidates<'a>(
    configured: impl IntoIterator<Item = Option<&'a str>>,
    ordinary_images: impl IntoIterator<Item = Option<&'a str>>,
    enumerated_physical_drives: impl IntoIterator<Item = Option<&'a str>>,
) -> Vec<String> {
    let mut seen_physical = std::collections::HashSet::new();
    let mut seen_other: Vec<String> = Vec::new();
    let mut ordered = Vec::new();
    let mut add = |raw: Option<&str>| {
        let Some(raw) = raw.filter(|raw| !is_white_space_only(raw)) else { return };
        let trimmed = trim(raw);
        if let Some(number) = try_parse_physical_drive_number(Some(trimmed)) {
            if seen_physical.insert(number) {
                ordered.push(format_physical_drive_path(number));
            }
            return;
        }
        if !seen_other.iter().any(|seen| equals_ignore_case(seen, trimmed)) {
            seen_other.push(trimmed.to_string());
            ordered.push(trimmed.to_string());
        }
    };
    configured.into_iter().for_each(&mut add);
    ordinary_images.into_iter().for_each(&mut add);
    let sorted = deduplicate_and_sort_physical_drives(enumerated_physical_drives);
    for drive in &sorted {
        add(Some(drive));
    }
    ordered
}

pub fn parse_dos_device_names_buffer(multi_sz: Option<&str>) -> Vec<String> {
    let Some(buffer) = multi_sz.filter(|buffer| !buffer.is_empty()) else { return Vec::new() };
    let found: Vec<String> = buffer
        .split('\0')
        .filter(|segment| !segment.is_empty())
        .filter_map(|segment| try_parse_physical_drive_number(Some(segment)))
        .map(format_physical_drive_path)
        .collect();
    deduplicate_and_sort_physical_drives(found.iter().map(|path| Some(path.as_str())))
}

/// `EnumeratePhysicalDrives()`: SetupAPI disk interfaces, then the DOS-device namespace.
pub fn enumerate_physical_drives() -> Vec<String> {
    let mut found: Vec<String> = setup_api_disks().into_iter().map(|(number, _)| format_physical_drive_path(number)).collect();
    enumerate_from_dos_devices(&mut found);
    deduplicate_and_sort_physical_drives(found.iter().map(|path| Some(path.as_str())))
}

/// RAII owner of a SetupAPI device-information set.
struct DeviceInfoSet(isize);

impl Drop for DeviceInfoSet {
    fn drop(&mut self) {
        // SAFETY: the set was returned by SetupDiGetClassDevsW and is destroyed exactly once.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

/// The number and the device instance id of every disk that is connected.
pub(crate) fn setup_api_disks() -> Vec<(i32, String)> {
    let mut found = Vec::new();
    let class = GUID_DEVINTERFACE_DISK;
    // SAFETY: `class` is a valid GUID; null enumerator and parent window are permitted.
    let set = unsafe { SetupDiGetClassDevsW(&class, std::ptr::null(), std::ptr::null_mut(), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE) };
    if set == 0 || set == -1 {
        return found;
    }
    let set = DeviceInfoSet(set);
    // SAFETY: SP_DEVICE_INTERFACE_DATA is plain data.
    let mut interface: SP_DEVICE_INTERFACE_DATA = unsafe { std::mem::zeroed() };
    interface.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
    // SAFETY: SP_DEVINFO_DATA is plain data.
    let mut device: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
    device.cbSize = std::mem::size_of::<SP_DEVINFO_DATA>() as u32;
    let mut index = 0u32;
    loop {
        // SAFETY: the set is live; `interface` is a writable SP_DEVICE_INTERFACE_DATA with cbSize set.
        if unsafe { SetupDiEnumDeviceInterfaces(set.0, std::ptr::null(), &class, index, &mut interface) } == 0 {
            // ERROR_NO_MORE_ITEMS (259) or any other error ends the walk, as in 1.0.7.
            break;
        }
        index += 1;
        let mut required = 0u32;
        // SAFETY: a null detail buffer of size 0 is the documented size query.
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(set.0, &interface, std::ptr::null_mut(), 0, &mut required, std::ptr::null_mut())
        };
        if required <= 4 || last_error() != ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        let mut detail = vec![0u32; (required as usize).div_ceil(4)];
        // cbSize of SP_DEVICE_INTERFACE_DETAIL_DATA_W: 8 on 64-bit, 6 on 32-bit.
        detail[0] = if std::mem::size_of::<usize>() == 8 { 8 } else { 6 };
        // SAFETY: `detail` holds at least `required` writable, 4-aligned bytes with cbSize set.
        let ok = unsafe {
            SetupDiGetDeviceInterfaceDetailW(set.0, &interface, detail.as_mut_ptr().cast(), required, &mut required, &mut device)
        };
        if ok == 0 {
            continue;
        }
        // DevicePath starts right after the 4-byte cbSize.
        let units: Vec<u16> = detail
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<u8>>()
            .as_chunks::<2>()
            .0
            .iter()
            .skip(2)
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let path = String::from_utf16_lossy(until_nul(&units));
        if is_white_space_only(&path) {
            continue;
        }
        if let Some(number) = try_query_storage_device_number(&path) {
            let mut instance = vec![0u16; 512];
            // SAFETY: `device` was filled in for this set; `instance` is writable for the length passed.
            let named = unsafe {
                SetupDiGetDeviceInstanceIdW(set.0, &device, instance.as_mut_ptr(), instance.len() as u32, std::ptr::null_mut())
            };
            let instance = if named == 0 { String::new() } else { String::from_utf16_lossy(until_nul(&instance)).to_ascii_uppercase() };
            found.push((number, instance));
        }
    }
    found
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct StorageDeviceNumber {
    device_type: u32,
    device_number: u32,
    partition_number: u32,
}

/// `TryQueryStorageDeviceNumber(path)`: open with access 0, share RWD, then
/// `IOCTL_STORAGE_GET_DEVICE_NUMBER`; only `FILE_DEVICE_DISK` with a number in `int` range.
pub fn try_query_storage_device_number(device_interface_path: &str) -> Option<i32> {
    let handle = create_file(device_interface_path, 0, SHARE_READ_WRITE_DELETE, OPEN_EXISTING, 0).ok()?;
    let mut number = StorageDeviceNumber::default();
    let mut returned = 0u32;
    // SAFETY: the handle is live; `number` is a writable STORAGE_DEVICE_NUMBER of the size passed.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            IOCTL_STORAGE_GET_DEVICE_NUMBER,
            std::ptr::null(),
            0,
            (&mut number as *mut StorageDeviceNumber).cast(),
            std::mem::size_of::<StorageDeviceNumber>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || number.device_type != FILE_DEVICE_DISK || number.device_number > i32::MAX as u32 {
        return None;
    }
    Some(number.device_number as i32)
}

/// `QueryDosDeviceW(NULL)` with a 16 Ki-unit buffer doubled up to 4 times on error 122.
fn enumerate_from_dos_devices(found: &mut Vec<String>) {
    let mut capacity = 16 * 1024usize;
    for _ in 0..4 {
        let mut buffer = vec![0u16; capacity];
        // SAFETY: a null device name lists every name; `buffer` is writable for `capacity` units.
        let length = unsafe { QueryDosDeviceW(std::ptr::null(), buffer.as_mut_ptr(), capacity as u32) } as usize;
        if length > 0 && length < capacity {
            let multi_sz = String::from_utf16_lossy(&buffer[..length]);
            found.extend(parse_dos_device_names_buffer(Some(&multi_sz)));
            return;
        }
        if last_error() != ERROR_INSUFFICIENT_BUFFER {
            return;
        }
        capacity *= 2;
    }
}

/// `QueryDosDeviceW(name, buffer, capacity)`: `Ok(target MULTI_SZ text)` or the Win32 error.
/// `Err(ERROR_INSUFFICIENT_BUFFER)` when `capacity` was too small.
pub fn query_dos_device(device_name: &str, capacity: usize) -> Result<String, u32> {
    let name = to_wide_nul(device_name);
    let mut buffer = vec![0u16; capacity.max(1)];
    // SAFETY: `name` is NUL-terminated; `buffer` is writable for `capacity` units.
    let length = unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), capacity as u32) } as usize;
    if length == 0 {
        return Err(last_error());
    }
    let mut text = &buffer[..length.min(buffer.len())];
    while let [rest @ .., 0] = text {
        text = rest;
    }
    Ok(String::from_utf16_lossy(text))
}

/// `GetLogicalDrives()` bit mask.
pub fn logical_drive_mask() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetLogicalDrives() }
}

/// The letters that are taken for the person at the PC, as a bit mask. Windows keeps the letters of network
/// drives and of `subst` apart for programs with administrator rights: this process does not see them, and
/// a volume that gets such a letter is hidden in Explorer. So Explorer's own view counts too, and so do
/// network drives that are only remembered at the moment.
pub fn taken_letters() -> u32 {
    logical_drive_mask() | letters_of_explorer().unwrap_or(0) | remembered_network_letters()
}

fn letter_bit(name: &str) -> u32 {
    match name.as_bytes() {
        [letter] | [letter, b':'] if letter.is_ascii_alphabetic() => 1 << (letter.to_ascii_uppercase() - b'A'),
        _ => 0,
    }
}

fn letters_of_explorer() -> Option<u32> {
    let mut id = 0;
    // SAFETY: `id` is writable; no window gives 0.
    unsafe { GetWindowThreadProcessId(GetShellWindow(), &mut id) };
    let process = crate::process::open_process(PROCESS_QUERY_LIMITED_INFORMATION, id).filter(|_| id != 0)?;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: an open process and a writable handle, which is owned from here on.
    let token = unsafe {
        if OpenProcessToken(process.as_raw_handle() as HANDLE, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) == 0 {
            return None;
        }
        OwnedHandle::from_raw_handle(token as _)
    };
    // A thread of its own: whatever happens, no other work ever runs with these rights.
    let look = move || {
        // SAFETY: an open token; it applies to this thread only, which ends right after.
        if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle() as HANDLE) } == 0 {
            return None;
        }
        let taken = |letter: &u8| query_dos_device(&format!("{}:", *letter as char), 1024).is_ok_and(|target| !target.is_empty());
        Some((b'A'..=b'Z').filter(taken).map(|letter| 1 << (letter - b'A')).sum())
    };
    std::thread::spawn(look).join().ok()?
}

fn remembered_network_letters() -> u32 {
    let mut key = std::ptr::null_mut();
    let mut letters = 0;
    // SAFETY: NUL-terminated names, writable buffers with their sizes; the key is closed once.
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, to_wide_nul("Network").as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return 0;
        }
        for index in 0.. {
            let (mut name, mut length) = ([0u16; 256], 256);
            let (none, nothing) = (std::ptr::null_mut(), std::ptr::null_mut());
            if RegEnumKeyExW(key, index, name.as_mut_ptr(), &mut length, std::ptr::null(), none, nothing, std::ptr::null_mut()) != 0 {
                break;
            }
            letters |= letter_bit(&String::from_utf16_lossy(&name[..length as usize]));
        }
        RegCloseKey(key);
    }
    letters
}

#[cfg(test)]
mod letter_tests {
    use super::*;

    #[test]
    fn letters_that_only_explorer_sees_are_taken() {
        assert_eq!([letter_bit("A"), letter_bit("c:"), letter_bit("Z:"), letter_bit("prn"), letter_bit("")], [1, 4, 1 << 25, 0, 0]);
        let taken = taken_letters();
        assert_eq!(taken & logical_drive_mask(), logical_drive_mask());
        assert_ne!(taken & 4, 0, "C: is always there");
        if let Some(seen) = letters_of_explorer() {
            assert_ne!(seen & 4, 0);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountNamespaceObservation {
    Unknown,
    Present,
    Absent,
}

/// `HostProcessLifecycleTestHooks.QueryDosDevice`: `(device name, capacity) -> (length, error)`.
pub type QueryDosDeviceHook<'a> = &'a dyn Fn(&str, usize) -> (u32, u32);
/// `HostProcessLifecycleTestHooks.QueryMountAttributes`: `path -> (attributes, error)`.
pub type QueryMountAttributesHook<'a> = &'a dyn Fn(&str) -> (u32, u32);

/// Test seams of `ProbeMountPoint` (`HostProcessLifecycleTestHooks.QueryDosDevice` /
/// `QueryMountAttributes`): `(length, error)` / `(attributes, error)`.
#[derive(Default)]
pub struct MountProbeHooks<'a> {
    pub query_dos_device: Option<QueryDosDeviceHook<'a>>,
    pub query_mount_attributes: Option<QueryMountAttributesHook<'a>>,
}

pub fn probe_mount_point(mount_point: &str, hooks: &MountProbeHooks<'_>) -> MountNamespaceObservation {
    const DOS_DEVICE_BUFFER_LENGTH: usize = 4096;
    const MAXIMUM_DOS_DEVICE_BUFFER_LENGTH: usize = 32768;
    const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    let units: Vec<u16> = mount_point.encode_utf16().collect();
    let first_is_letter = units.first().is_some_and(|unit| u8::try_from(*unit).is_ok_and(|byte| byte.is_ascii_alphabetic()));
    if is_white_space_only(mount_point) || units.len() < 2 || !first_is_letter || units[1] != u16::from(b':') {
        return MountNamespaceObservation::Unknown;
    }
    if units.len() == 2 || (units.len() == 3 && units[2] == u16::from(b'\\')) {
        let device_name = format!("{}:", char::from(units[0] as u8).to_ascii_uppercase());
        let mut capacity = DOS_DEVICE_BUFFER_LENGTH;
        while capacity <= MAXIMUM_DOS_DEVICE_BUFFER_LENGTH {
            let (length, error) = match hooks.query_dos_device {
                Some(query) => query(&device_name, capacity),
                None => match query_dos_device(&device_name, capacity) {
                    Ok(_) => (1, 0),
                    Err(error) => (0, error),
                },
            };
            if length != 0 {
                return MountNamespaceObservation::Present;
            }
            if error == ERROR_FILE_NOT_FOUND {
                return MountNamespaceObservation::Absent;
            }
            if error != ERROR_INSUFFICIENT_BUFFER {
                return MountNamespaceObservation::Unknown;
            }
            capacity *= 2;
        }
        return MountNamespaceObservation::Unknown;
    }
    if units.len() <= 3 || units[2] != u16::from(b'\\') || !crate::dotnet::is_path_fully_qualified(mount_point) {
        return MountNamespaceObservation::Unknown;
    }
    let (attributes, error) = match hooks.query_mount_attributes {
        Some(query) => query(mount_point),
        None => {
            let name = to_wide_nul(mount_point);
            // SAFETY: `name` is NUL-terminated and outlives the call.
            let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
            (attributes, last_error())
        }
    };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return if error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND {
            MountNamespaceObservation::Absent
        } else {
            MountNamespaceObservation::Unknown
        };
    }
    if attributes & 0x400 != 0 {
        return MountNamespaceObservation::Present;
    }
    if attributes & 0x10 != 0 {
        MountNamespaceObservation::Absent
    } else {
        MountNamespaceObservation::Unknown
    }
}

/// `Win32DriveVisibilityProbe.HasDosDevice(rootPath)`: `QueryDosDeviceW("{upper(root[0])}:")`
/// with a 4096-unit buffer succeeds.
pub fn has_dos_device(root_path: &str) -> bool {
    let Some(first) = root_path.chars().next().filter(|c| !is_white_space(*c)) else { return false };
    let name = crate::wide::to_wide_nul(&format!("{}:", crate::ordinal::upper(first)));
    let mut buffer = vec![0u16; 4096];
    // SAFETY: `name` is NUL-terminated; `buffer` is writable for the 4096 units passed.
    unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) != 0 }
}

/// `SHCNE_MEDIAREMOVED`, `SHCNE_DRIVEREMOVED`, `SHCNE_UPDATEDIR`, `SHCNE_ASSOCCHANGED`.
pub const SHCNE_MEDIAREMOVED: i32 = 0x0000_0040;
pub const SHCNE_DRIVEREMOVED: i32 = 0x0000_0080;
pub const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
pub const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
/// `SHCNF_IDLIST`, `SHCNF_DWORD`, `SHCNF_PATHW`, `SHCNF_FLUSH`.
pub const SHCNF_IDLIST: u32 = 0x0000;
pub const SHCNF_DWORD: u32 = 0x0003;
pub const SHCNF_PATHW: u32 = 0x0005;
pub const SHCNF_FLUSH: u32 = 0x1000;

/// `Win32ShellChangeNotify.NotifyDriveRemoved(zeroBasedLetterIndex, rootPath)`: best-effort
/// Explorer refresh. The drive mask is passed as the `dwItem1` value itself (SHCNF_DWORD).
pub fn notify_drive_removed(zero_based_letter_index: u32, root_path: &str) {
    let drive_mask = (1i32.wrapping_shl(zero_based_letter_index)) as isize as *const core::ffi::c_void;
    let root = to_wide_nul(root_path);
    // SAFETY: SHCNF_DWORD items are values, not dereferenced pointers; `root` is a
    // NUL-terminated UTF-16 path that outlives the SHCNF_PATHW call; IDLIST items are null.
    unsafe {
        SHChangeNotify(SHCNE_MEDIAREMOVED, SHCNF_DWORD, drive_mask, std::ptr::null());
        SHChangeNotify(SHCNE_DRIVEREMOVED, SHCNF_DWORD | SHCNF_FLUSH, drive_mask, std::ptr::null());
        SHChangeNotify(SHCNE_UPDATEDIR, SHCNF_PATHW | SHCNF_FLUSH, root.as_ptr().cast(), std::ptr::null());
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, std::ptr::null(), std::ptr::null());
    }
}

fn normalize_device_path(device_path: &str) -> String {
    if starts_with_ignore_case(device_path, r"\\?\") {
        let rest: String = device_path.chars().skip(4).collect();
        format!(r"\\.\{rest}")
    } else {
        device_path.to_string()
    }
}

fn open_storage_device(device_path: &str) -> Option<OwnedHandle> {
    if is_white_space_only(device_path) {
        return None;
    }
    create_file(&normalize_device_path(device_path), GENERIC_READ, SHARE_READ_WRITE_DELETE, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL).ok()
}

/// `ReadDescriptorString(buffer, offsetFieldIndex)`: the NUL-terminated ASCII string at the
/// little-endian offset stored at `offset_field_index` (`Encoding.ASCII`: bytes >= 0x80 become
/// `?`), trimmed.
pub(crate) fn read_descriptor_string(buffer: &[u8], offset_field_index: usize) -> Option<String> {
    let field = buffer.get(offset_field_index..offset_field_index + 4)?;
    let offset = u32::from_le_bytes(field.try_into().ok()?) as usize;
    if offset == 0 || offset >= buffer.len() {
        return None;
    }
    let end = buffer[offset..].iter().position(|byte| *byte == 0).map_or(buffer.len(), |length| offset + length);
    if end <= offset {
        return None;
    }
    let text: String = buffer[offset..end].iter().map(|byte| if *byte < 0x80 { char::from(*byte) } else { '?' }).collect();
    Some(trim(&text).to_string())
}

/// `STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery }` (12 bytes as
/// `Marshal.SizeOf` lays out `int, int, byte`).
#[repr(C)]
pub(crate) struct StoragePropertyQuery {
    pub property_id: i32,
    pub query_type: i32,
    pub additional_parameters: u8,
}

/// The vendor/product display name decoded from a raw `STORAGE_DEVICE_DESCRIPTOR` buffer
/// (`bytesReturned >= 36`, vendor offset at 12, product offset at 16, blanks skipped, joined
/// with a space).
pub fn display_name_from_descriptor(buffer: &[u8], bytes_returned: usize) -> Option<String> {
    if bytes_returned < 36 {
        return None;
    }
    let vendor = read_descriptor_string(buffer, 12);
    let product = read_descriptor_string(buffer, 16);
    let parts: Vec<String> = [vendor, product]
        .into_iter()
        .flatten()
        .filter(|value| !is_white_space_only(value))
        .map(|value| trim(&value).to_string())
        .collect();
    let combined = parts.join(" ");
    let combined = combined.trim_matches(is_white_space).to_string();
    (!is_white_space_only(&combined)).then_some(combined)
}

pub fn try_get_physical_drive_display_name(device_path: &str) -> Option<String> {
    let handle = open_storage_device(device_path)?;
    let query = StoragePropertyQuery { property_id: 0, query_type: 0, additional_parameters: 0 };
    let mut buffer = vec![0u8; DESCRIPTOR_BUFFER_LENGTH];
    let mut returned = 0u32;
    // SAFETY: the handle is live; `query` is readable and `buffer` writable for the sizes passed.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const StoragePropertyQuery).cast(),
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    display_name_from_descriptor(&buffer, returned as usize)
}

/// `DiscoveryFingerprint("layout", HEX(SHA-256(layout bytes)))`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutFingerprint {
    /// Always `"layout"`.
    pub kind: &'static str,
    /// Uppercase hex SHA-256 (`Convert.ToHexString`).
    pub value: String,
}

/// `Win32StorageDescriptor.TryGetPhysicalDriveDiscoveryFingerprint(devicePath)`:
/// `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` into 8 KiB, doubled up to 3 attempts on error 122/234.
pub fn try_get_physical_drive_layout_fingerprint(device_path: &str) -> Option<LayoutFingerprint> {
    let handle = open_storage_device(device_path)?;
    let mut length = 8192usize;
    for _ in 0..3 {
        let mut buffer = vec![0u8; length];
        let mut returned = 0u32;
        // SAFETY: the handle is live; `buffer` is writable for its length; no input buffer.
        let ok = unsafe {
            DeviceIoControl(
                handle.as_raw_handle(),
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                std::ptr::null(),
                0,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && returned > 0 {
            let hash = Sha256::digest(&buffer[..returned as usize]);
            let value = hash.iter().map(|byte| format!("{byte:02X}")).collect();
            return Some(LayoutFingerprint { kind: "layout", value });
        }
        let error = last_error();
        if error != ERROR_INSUFFICIENT_BUFFER && error != ERROR_MORE_DATA {
            return None;
        }
        length *= 2;
    }
    None
}
