//! Small Win32 helpers with the exact .NET semantics the ported files rely on
//! (`File.Move`, `FileStream` opens with explicit share modes, `MoveFileExW`,
//! `FlushFileBuffers`). Crate-private.

use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use apfs_win::dotnet::{file_exists, get_full_path};
use apfs_win::error::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};
use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FlushFileBuffers, MoveFileExW, OPEN_EXISTING};

use crate::error::{Error, ErrorKind, Result};

pub(crate) const FILE_SHARE_READ: u32 = 1;
pub(crate) const FILE_SHARE_WRITE: u32 = 2;
pub(crate) const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
pub(crate) const MOVEFILE_REPLACE_EXISTING: u32 = 1;
pub(crate) const MOVEFILE_COPY_ALLOWED: u32 = 2;
pub(crate) const MOVEFILE_WRITE_THROUGH: u32 = 8;

/// UTF-16 with a terminating NUL.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `GetLastError()` right after a failed call.
pub(crate) fn last_error() -> u32 {
    // SAFETY: GetLastError only reads the calling thread's last-error slot.
    unsafe { GetLastError() }
}

/// `MoveFileExW(source, destination, flags)`; `Err(code)` on failure.
pub(crate) fn move_file_ex(source: &str, destination: &str, flags: u32) -> std::result::Result<(), u32> {
    let source = wide(source);
    let destination = wide(destination);
    // SAFETY: both buffers are NUL-terminated UTF-16 strings that outlive the call.
    let ok = unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), flags) };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

/// `File.Move(source, destination, overwrite)`: full paths, a `FileNotFoundException` when the
/// source is not an existing file, then `MoveFileExW(MOVEFILE_COPY_ALLOWED [| REPLACE_EXISTING])`
/// with `FileSystem.MoveFile`'s error mapping.
pub(crate) fn file_move(source: &str, destination: &str, overwrite: bool) -> Result<()> {
    let source = get_full_path(source)?;
    let destination = get_full_path(destination)?;
    if !file_exists(&source) {
        return Err(Error::new(ErrorKind::FileNotFound, format!("Could not find file '{source}'."))
            .with_win32_code(ERROR_FILE_NOT_FOUND));
    }
    let flags = MOVEFILE_COPY_ALLOWED | if overwrite { MOVEFILE_REPLACE_EXISTING } else { 0 };
    move_file_ex(&source, &destination, flags).map_err(|code| match code {
        ERROR_FILE_NOT_FOUND => Error::from_win32_path(code, &source),
        ERROR_ACCESS_DENIED => {
            Error::io(format!("Access to the path '{source}' is denied.")).with_win32_code(ERROR_ACCESS_DENIED)
        }
        _ => Error::from_win32_path(code, ""),
    })
}

/// `new FileStream(path, FileMode.CreateNew, FileAccess.Write, share, 4096, options)`.
pub(crate) fn create_new(path: &str, share: u32, flags: u32) -> Result<File> {
    let full = get_full_path(path)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(share)
        .custom_flags(flags)
        .open(&full)
        .map_err(|e| io_error_for_path(e, &full))
}

/// `new FileStream(path, FileMode.Open, FileAccess.Read, share)`.
pub(crate) fn open_read(path: &str, share: u32) -> Result<File> {
    let full = get_full_path(path)?;
    OpenOptions::new().read(true).share_mode(share).open(&full).map_err(|e| io_error_for_path(e, &full))
}

/// The exception .NET raises for a failed open of `path`.
pub(crate) fn io_error_for_path(error: std::io::Error, path: &str) -> Error {
    match error.raw_os_error() {
        Some(code) if code >= 0 => Error::from_win32_path(code as u32, path),
        _ => Error::from(error),
    }
}

/// `CreateFileW(path, access, share, NULL, OPEN_EXISTING, flags, NULL)` with no .NET
/// normalization (the 1.0.7 P/Invoke call sites).
pub(crate) fn create_file_raw(path: &str, access: u32, share: u32, flags: u32) -> std::result::Result<OwnedHandle, u32> {
    let name = wide(path);
    // SAFETY: `name` is NUL-terminated and outlives the call; no security attributes or template.
    let handle = unsafe {
        CreateFileW(name.as_ptr(), access, share, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut())
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    // SAFETY: CreateFileW returned a valid handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

pub(crate) fn flush_file_buffers(handle: &impl AsRawHandle) -> std::result::Result<(), u32> {
    // SAFETY: the handle is open for the duration of the borrow.
    if unsafe { FlushFileBuffers(handle.as_raw_handle()) } == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

/// `File.Delete(path)` with every failure swallowed (`DeleteEndpointBestEffort`).
pub(crate) fn delete_best_effort(path: &str) {
    let _ = std::fs::remove_file(path);
}

/// `File.ReadAllBytes(path)` (share `FileShare.Read`).
pub(crate) fn read_all_bytes(path: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut file = open_read(path, FILE_SHARE_READ)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The `WIN32_FILE_ATTRIBUTE_DATA` members `FileInfo` / `File.GetLastWriteTimeUtc` expose;
/// times are UTC FILETIMEs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttributeData {
    pub(crate) attributes: u32,
    pub(crate) creation_time: i64,
    pub(crate) last_write_time: i64,
    pub(crate) length: i64,
}

fn filetime(time: windows_sys::Win32::Foundation::FILETIME) -> i64 {
    ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) as i64
}

/// `FileSystem.FillAttributeInfo(fullPath, ref data, returnErrorOnNotFound: false)`:
/// `GetFileAttributesExW`, falling back to `FindFirstFileW` unless the error says the path is
/// unreachable. `Ok(None)` when the object is absent; `Err(code)` for any other failure.
pub(crate) fn attribute_data(full_path: &str) -> std::result::Result<Option<AttributeData>, u32> {
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetFileAttributesExW, GetFileExInfoStandard, WIN32_FILE_ATTRIBUTE_DATA,
        WIN32_FIND_DATAW,
    };
    const UNREACHABLE: [u32; 12] = [2, 3, 21, 123, 161, 53, 67, 87, 1231, 65, 6, 206];
    let trimmed = apfs_win::dotnet::trim_ending_directory_separator(full_path);
    let name = wide(trimmed);
    // SAFETY: WIN32_FILE_ATTRIBUTE_DATA is plain data; all-zero is a valid value.
    let mut data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated; `data` is a writable WIN32_FILE_ATTRIBUTE_DATA, the
    // structure the GetFileExInfoStandard level fills.
    let ok = unsafe {
        GetFileAttributesExW(name.as_ptr(), GetFileExInfoStandard, (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast())
    };
    let mut result = AttributeData {
        attributes: data.dwFileAttributes,
        creation_time: filetime(data.ftCreationTime),
        last_write_time: filetime(data.ftLastWriteTime),
        length: ((u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow)) as i64,
    };
    let mut error = 0;
    if ok == 0 {
        error = last_error();
        if !UNREACHABLE.contains(&error) {
            // SAFETY: WIN32_FIND_DATAW is plain data; all-zero is a valid value.
            let mut find: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
            // SAFETY: `name` is NUL-terminated; `find` is a writable WIN32_FIND_DATAW.
            let handle = unsafe { FindFirstFileW(name.as_ptr(), &mut find) };
            if handle == INVALID_HANDLE_VALUE {
                error = last_error();
            } else {
                // SAFETY: `handle` is the valid search handle returned just above.
                unsafe { FindClose(handle) };
                error = 0;
                result = AttributeData {
                    attributes: find.dwFileAttributes,
                    creation_time: filetime(find.ftCreationTime),
                    last_write_time: filetime(find.ftLastWriteTime),
                    length: ((u64::from(find.nFileSizeHigh) << 32) | u64::from(find.nFileSizeLow)) as i64,
                };
            }
        }
    }
    if error != 0 && matches!(error, 2 | 3 | 21) {
        return Ok(None);
    }
    if error != 0 {
        return Err(error);
    }
    Ok(Some(result))
}

/// `File.GetLastWriteTimeUtc(path)` as a UTC FILETIME: 0 (1601-01-01) for a missing file.
pub(crate) fn last_write_time_utc(path: &str) -> Result<i64> {
    let full = get_full_path(path)?;
    match attribute_data(&full) {
        Ok(Some(data)) => Ok(data.last_write_time),
        Ok(None) => Ok(0),
        Err(code) => Err(Error::from_win32_path(code, &full)),
    }
}

/// `File.ReadAllText(path)`: share `FileShare.Read`, BOM-detecting decode.
pub(crate) fn read_all_text(path: &str) -> Result<String> {
    Ok(crate::dotnet::decode_text_detecting_bom(&read_all_bytes(path)?))
}
