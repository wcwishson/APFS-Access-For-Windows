//! Handle-level file primitives: `CreateFileW` with explicit masks, `GetFileInformationByHandle`,
//! `GetFileInformationByHandleEx` (FileBasicInfo=0, FileStandardInfo=1, FileAttributeTagInfo=9,
//! FileIdInfo=18), `GetFileType`, `GetFinalPathNameByHandleW`, `GetVolumeInformationByHandleW`,
//! `CreateDirectoryW`, and the identity strings the 1.0.7 call sites derived from them.

use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, BY_HANDLE_FILE_INFORMATION,
};

use crate::error::last_error;
use crate::wide::{from_wide, to_wide_nul, until_nul};

pub const OPEN_EXISTING: u32 = 3;
pub const FILE_READ_ATTRIBUTES: u32 = 0x80;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
/// `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` (the 1.0.7 `0x02200000`).
pub const DIRECTORY_PIN_FLAGS: u32 = 0x0220_0000;
/// `FILE_TYPE_DISK`, `FILE_TYPE_CHAR`, `FILE_TYPE_PIPE`.
pub const FILE_TYPE_DISK: u32 = 1;
/// `VOLUME_NAME_GUID` for `GetFinalPathNameByHandleW`.
pub const VOLUME_NAME_GUID: u32 = 1;
/// The `StringBuilder(32768)` capacity used by every `GetFinalPathNameByHandleW` identity check.
pub const FINAL_PATH_CAPACITY: u32 = 32768;

/// `CreateFileW(path, access, share, NULL, disposition, flags, NULL)` as the 1.0.7 P/Invokes call
/// it (no SQOS flags, non-inheritable). Returns the Win32 error on `INVALID_HANDLE_VALUE`.
pub fn create_file(path: &str, access: u32, share: u32, disposition: u32, flags: u32) -> Result<OwnedHandle, u32> {
    let name = to_wide_nul(path);
    // SAFETY: `name` is NUL-terminated and outlives the call; null security attributes and
    // template handle are permitted.
    let handle = unsafe {
        CreateFileW(name.as_ptr(), access, share, std::ptr::null(), disposition, flags, std::ptr::null_mut())
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: CreateFileW returned a valid handle owned by nobody else.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// `CreateDirectoryW(path, NULL)`.
pub fn create_directory(path: &str) -> Result<(), u32> {
    let name = to_wide_nul(path);
    // SAFETY: `name` is NUL-terminated; null security attributes are permitted.
    if unsafe { CreateDirectoryW(name.as_ptr(), std::ptr::null()) } == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

/// `GetFileType(handle)`.
pub fn file_type(handle: BorrowedHandle<'_>) -> u32 {
    // SAFETY: `handle` is a live handle for the duration of the borrow.
    unsafe { GetFileType(handle.as_raw_handle()) }
}

/// `BY_HANDLE_FILE_INFORMATION` with the 64-bit values joined the way the 1.0.7 code joined them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ByHandleFileInformation {
    pub attributes: u32,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub volume_serial_number: u32,
    pub file_size: u64,
    pub number_of_links: u32,
    pub file_index: u64,
}

/// `GetFileInformationByHandle(handle)`.
pub fn file_information(handle: BorrowedHandle<'_>) -> Result<ByHandleFileInformation, u32> {
    // SAFETY: BY_HANDLE_FILE_INFORMATION is plain data; all-zero is a valid value.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `handle` is live; `info` is a writable BY_HANDLE_FILE_INFORMATION.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0 {
        return Err(last_error());
    }
    let join = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    Ok(ByHandleFileInformation {
        attributes: info.dwFileAttributes,
        creation_time: join(info.ftCreationTime.dwHighDateTime, info.ftCreationTime.dwLowDateTime),
        last_access_time: join(info.ftLastAccessTime.dwHighDateTime, info.ftLastAccessTime.dwLowDateTime),
        last_write_time: join(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime),
        volume_serial_number: info.dwVolumeSerialNumber,
        file_size: join(info.nFileSizeHigh, info.nFileSizeLow),
        number_of_links: info.nNumberOfLinks,
        file_index: join(info.nFileIndexHigh, info.nFileIndexLow),
    })
}

/// FILE_BASIC_INFO (class 0).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileBasicInfo {
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub file_attributes: u32,
}

/// FILE_STANDARD_INFO (class 1). The 1.0.7 structs read the two flags as bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStandardInfo {
    pub allocation_size: i64,
    pub end_of_file: i64,
    pub number_of_links: u32,
    pub delete_pending: u8,
    pub directory: u8,
}

/// FILE_ID_INFO (class 18): the volume serial and the 128-bit file id bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FileIdInfo {
    pub volume_serial_number: u64,
    pub file_id: [u8; 16],
}

impl FileIdInfo {
    /// `Convert.ToHexStringLower(id.Identifier)`.
    pub fn file_id_hex_lower(&self) -> String {
        self.file_id.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

const FILE_BASIC_INFO_CLASS: i32 = 0;
const FILE_STANDARD_INFO_CLASS: i32 = 1;
const FILE_ID_INFO_CLASS: i32 = 18;

fn information_by_handle_ex<T: Default>(handle: BorrowedHandle<'_>, class: i32, size: u32) -> Result<T, u32> {
    let mut value = T::default();
    debug_assert!(size as usize <= std::mem::size_of::<T>());
    // SAFETY: `handle` is live and `value` is a writable, properly aligned `T` of at least
    // `size` bytes, the layout GetFileInformationByHandleEx writes for `class`.
    let ok = unsafe { GetFileInformationByHandleEx(handle.as_raw_handle(), class, (&mut value as *mut T).cast(), size) };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(value)
    }
}

/// The named streams of an open file with their sizes (`FileStreamInfo`).
pub fn stream_information(handle: BorrowedHandle<'_>) -> Result<Vec<(String, i64)>, u32> {
    const FILE_STREAM_INFO_CLASS: i32 = 7;
    const NO_STREAMS: u32 = 38;
    const TOO_SMALL: u32 = 122;
    const MORE_DATA: u32 = 234;
    let mut words = 8 * 1024usize;
    let buffer = loop {
        let mut buffer = vec![0u64; words];
        // SAFETY: `handle` is live and `buffer` is writable for the size passed; u64 gives the
        // 8-byte alignment of FILE_STREAM_INFO.
        let ok = unsafe {
            GetFileInformationByHandleEx(handle.as_raw_handle(), FILE_STREAM_INFO_CLASS, buffer.as_mut_ptr().cast(), (words * 8) as u32)
        };
        match if ok == 0 { last_error() } else { 0 } {
            0 => break buffer,
            NO_STREAMS => return Ok(Vec::new()),
            TOO_SMALL | MORE_DATA if words < 2 * 1024 * 1024 => words *= 2,
            error => return Err(error),
        }
    };
    let bytes: Vec<u8> = buffer.iter().flat_map(|w| w.to_le_bytes()).collect();
    parse_streams(&bytes).ok_or(ERROR_INVALID_DATA)
}

const ERROR_INVALID_DATA: u32 = 13;

fn parse_streams(mut entry: &[u8]) -> Option<Vec<(String, i64)>> {
    let mut found = Vec::new();
    loop {
        let number = |at: usize| Some(u32::from_le_bytes(entry.get(at..at + 4)?.try_into().ok()?) as usize);
        let (next, length) = (number(0)?, number(4)?);
        let size = i64::from_le_bytes(entry.get(8..16)?.try_into().ok()?);
        let name: Vec<u16> = entry.get(24..24 + length)?.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        found.push((String::from_utf16(&name).ok()?, size));
        if next == 0 {
            return Some(found);
        }
        entry = entry.get(next.max(24)..)?;
    }
}

/// `GetFileInformationByHandleEx(handle, FileBasicInfo)`.
pub fn file_basic_info(handle: BorrowedHandle<'_>) -> Result<FileBasicInfo, u32> {
    information_by_handle_ex(handle, FILE_BASIC_INFO_CLASS, std::mem::size_of::<FileBasicInfo>() as u32)
}

/// `GetFileInformationByHandleEx(handle, FileStandardInfo)`.
pub fn file_standard_info(handle: BorrowedHandle<'_>) -> Result<FileStandardInfo, u32> {
    information_by_handle_ex(handle, FILE_STANDARD_INFO_CLASS, std::mem::size_of::<FileStandardInfo>() as u32)
}

/// `GetFileInformationByHandleEx(handle, FileIdInfo)` with the 1.0.7 size of 24.
pub fn file_id_info(handle: BorrowedHandle<'_>) -> Result<FileIdInfo, u32> {
    information_by_handle_ex(handle, FILE_ID_INFO_CLASS, 24)
}

/// `GetFinalPathNameByHandleW(handle, buffer, capacity, flags)` with a fixed capacity, as
/// the 1.0.7 `StringBuilder(capacity)` call sites do: `Ok(None)` when the result is 0 or does
/// not fit (`length == 0 || length >= capacity`).
pub fn final_path_name(handle: BorrowedHandle<'_>, flags: u32, capacity: u32) -> Option<String> {
    let (length, path) = final_path_name_with_length(handle, flags, capacity);
    if length == 0 || length >= capacity {
        return None;
    }
    Some(path)
}

/// The raw `GetFinalPathNameByHandleW` return value (0 on failure, the required size when
/// `capacity` is too small) and the text written when it fitted.
pub fn final_path_name_with_length(handle: BorrowedHandle<'_>, flags: u32, capacity: u32) -> (u32, String) {
    let mut buffer = vec![0u16; capacity as usize + 1];
    // SAFETY: `handle` is live; `buffer` holds `capacity` + 1 writable units and `capacity` is
    // passed as its size (the marshaler's StringBuilder buffer is one unit larger).
    let length = unsafe { GetFinalPathNameByHandleW(handle.as_raw_handle(), buffer.as_mut_ptr(), capacity, flags) };
    if length == 0 || length >= capacity {
        return (length, String::new());
    }
    (length, from_wide(&buffer[..length as usize]))
}

/// `GetVolumeInformationByHandleW` results with a 128-unit file system name buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInformation {
    pub serial_number: u32,
    pub maximum_component_length: u32,
    pub file_system_flags: u32,
    pub file_system_name: String,
}

/// `GetVolumeInformationByHandleW(handle, NULL, 0, &serial, &component, &flags, fs, 128)`.
pub fn volume_information(handle: BorrowedHandle<'_>) -> Result<VolumeInformation, u32> {
    let mut serial = 0u32;
    let mut component = 0u32;
    let mut flags = 0u32;
    let mut name = [0u16; 129];
    // SAFETY: `handle` is live; the out parameters are writable u32s and `name` holds 128
    // (+1) writable units with 128 passed as its size; no volume-name buffer is requested.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            handle.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            &mut component,
            &mut flags,
            name.as_mut_ptr(),
            128,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(VolumeInformation {
        serial_number: serial,
        maximum_component_length: component,
        file_system_flags: flags,
        file_system_name: from_wide(until_nul(&name)),
    })
}

