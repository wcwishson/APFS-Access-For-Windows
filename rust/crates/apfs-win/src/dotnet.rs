//! The .NET path and file-existence semantics the 1.0.7 validators relied on
//! (`Path.GetFullPath`, `Path.GetDirectoryName`, `Path.GetPathRoot`, `Path.Combine`,
//! `Path.IsPathFullyQualified`, `File.Exists`, `Directory.Exists`, `File.GetAttributes`,
//! `FileSystemInfo.Attributes`, `new FileInfo(p).Directory` / `DirectoryInfo.Parent`,
//! `new DriveInfo(root).DriveType`, `File.OpenHandle`).
//!
//! All path markers are ASCII, so the parsing below works on UTF-8 bytes; every index it
//! produces sits on an ASCII byte and therefore on a char boundary.

use std::fmt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FindClose, FindFirstFileW, GetDriveTypeW, GetFileAttributesExW, GetFullPathNameW, GetLongPathNameW,
    GetFileExInfoStandard, OPEN_EXISTING, WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};

use crate::error::{
    last_error, DotNetIoError, ERROR_ACCESS_DENIED, ERROR_BAD_NETPATH, ERROR_BAD_NET_NAME, ERROR_BAD_PATHNAME,
    ERROR_FILENAME_EXCED_RANGE, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER,
    ERROR_NETWORK_ACCESS_DENIED, ERROR_NETWORK_UNREACHABLE, ERROR_NOT_READY, ERROR_PATH_NOT_FOUND,
};
use crate::wide::{from_wide, to_wide, to_wide_nul};

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const FILE_ATTRIBUTE_DEVICE: u32 = 0x40;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`, which `SafeFileHandle.Open` always adds.
const SECURITY_SQOS_PRESENT_ANONYMOUS: u32 = 0x0010_0000;

/// Errors from `Path.GetFullPath` and the APIs built on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathApiError {
    /// `ArgumentException` (empty path, all-space path, embedded NUL).
    Argument(&'static str),
    /// A Win32 failure surfaced by .NET.
    Io(DotNetIoError),
}

impl fmt::Display for PathApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(message) => f.write_str(message),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PathApiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Argument(_) => None,
            Self::Io(error) => Some(error),
        }
    }
}

pub const ARG_EMPTY_STRING: &str = "The value cannot be an empty string. (Parameter 'path')";
pub const ARG_PATH_EMPTY: &str = "The path is empty. (Parameter 'path')";
pub const ARG_NULL_CHAR_IN_PATH: &str = "Null character in path. (Parameter 'path')";

pub fn is_directory_separator(byte: u8) -> bool {
    byte == b'\\' || byte == b'/'
}

fn is_valid_drive_char(byte: u8) -> bool {
    byte.is_ascii_alphabetic()
}

/// `PathInternal.IsEffectivelyEmpty`: empty or only spaces.
pub fn is_effectively_empty(path: &str) -> bool {
    path.bytes().all(|byte| byte == b' ')
}

/// `PathInternal.IsExtended` (`\\?\` or `\??\`).
pub fn is_extended(path: &str) -> bool {
    let p = path.as_bytes();
    p.len() >= 4 && p[0] == b'\\' && (p[1] == b'\\' || p[1] == b'?') && p[2] == b'?' && p[3] == b'\\'
}

/// `PathInternal.IsDevice` (`\\.\`, `\\?\`, `\??\`).
pub fn is_device(path: &str) -> bool {
    let p = path.as_bytes();
    is_extended(path)
        || (p.len() >= 4
            && is_directory_separator(p[0])
            && is_directory_separator(p[1])
            && (p[2] == b'.' || p[2] == b'?')
            && is_directory_separator(p[3]))
}

/// `PathInternal.IsDeviceUNC` (`\\?\UNC\`).
pub fn is_device_unc(path: &str) -> bool {
    let p = path.as_bytes();
    p.len() >= 8 && is_device(path) && is_directory_separator(p[7]) && &p[4..7] == b"UNC"
}

/// `PathInternal.GetRootLength`.
pub fn root_length(path: &str) -> usize {
    let p = path.as_bytes();
    let length = p.len();
    let mut i = 0;
    let device = is_device(path);
    let device_unc = device && is_device_unc(path);
    if (!device || device_unc) && length > 0 && is_directory_separator(p[0]) {
        if device_unc || (length > 1 && is_directory_separator(p[1])) {
            i = if device_unc { 8 } else { 2 };
            let mut n = 2;
            while i < length {
                if is_directory_separator(p[i]) {
                    n -= 1;
                    if n == 0 {
                        break;
                    }
                }
                i += 1;
            }
        } else {
            i = 1;
        }
    } else if device {
        i = 4;
        while i < length && !is_directory_separator(p[i]) {
            i += 1;
        }
        if i < length && i > 4 && is_directory_separator(p[i]) {
            i += 1;
        }
    } else if length >= 2 && p[1] == b':' && is_valid_drive_char(p[0]) {
        i = 2;
        if length > 2 && is_directory_separator(p[2]) {
            i += 1;
        }
    }
    i
}

pub fn is_root(path: &str) -> bool {
    path.len() == root_length(path)
}

pub fn is_path_fully_qualified(path: &str) -> bool {
    let p = path.as_bytes();
    if p.len() < 2 {
        return false;
    }
    if is_directory_separator(p[0]) {
        return p[1] == b'?' || is_directory_separator(p[1]);
    }
    p.len() >= 3 && p[1] == b':' && is_directory_separator(p[2]) && is_valid_drive_char(p[0])
}

pub fn is_path_rooted(path: &str) -> bool {
    let p = path.as_bytes();
    (!p.is_empty() && is_directory_separator(p[0])) || (p.len() >= 2 && is_valid_drive_char(p[0]) && p[1] == b':')
}

pub fn normalize_directory_separators(path: &str) -> String {
    let p = path.as_bytes();
    if p.is_empty() {
        return String::new();
    }
    let normalized = !p.iter().enumerate().any(|(i, &byte)| {
        is_directory_separator(byte) && (byte != b'\\' || (i > 0 && i + 1 < p.len() && is_directory_separator(p[i + 1])))
    });
    if normalized {
        return path.to_string();
    }
    let mut out = Vec::with_capacity(p.len());
    let mut start = 0;
    if is_directory_separator(p[0]) {
        start = 1;
        out.push(b'\\');
    }
    for i in start..p.len() {
        let mut byte = p[i];
        if is_directory_separator(byte) {
            if i + 1 < p.len() && is_directory_separator(p[i + 1]) {
                continue;
            }
            byte = b'\\';
        }
        out.push(byte);
    }
    // Only ASCII separators were replaced or dropped, so the bytes remain valid UTF-8.
    String::from_utf8(out).expect("separator normalization keeps UTF-8 valid")
}

pub fn get_directory_name(path: &str) -> Option<String> {
    if is_effectively_empty(path) {
        return None;
    }
    let p = path.as_bytes();
    let root = root_length(path);
    let mut end = p.len();
    if end <= root {
        return None;
    }
    while end > root {
        end -= 1;
        if is_directory_separator(p[end]) {
            break;
        }
    }
    while end > root && is_directory_separator(p[end - 1]) {
        end -= 1;
    }
    Some(normalize_directory_separators(&path[..end]))
}

pub fn get_path_root(path: &str) -> Option<String> {
    if is_effectively_empty(path) {
        return None;
    }
    let root = root_length(path);
    Some(normalize_directory_separators(&path[..root]))
}

pub fn get_file_name(path: &str) -> &str {
    let root = root_length(path);
    let p = path.as_bytes();
    let mut i = p.len();
    while i > root {
        if is_directory_separator(p[i - 1]) {
            break;
        }
        i -= 1;
    }
    &path[i.max(root)..]
}

pub fn trim_ending_directory_separator(path: &str) -> &str {
    let p = path.as_bytes();
    if !p.is_empty() && is_directory_separator(p[p.len() - 1]) && !is_root(path) {
        &path[..path.len() - 1]
    } else {
        path
    }
}

pub fn combine(first: &str, second: &str) -> String {
    if second.is_empty() {
        return first.to_string();
    }
    if first.is_empty() || is_path_rooted(second) {
        return second.to_string();
    }
    let has_separator = is_directory_separator(*first.as_bytes().last().unwrap())
        || is_directory_separator(second.as_bytes()[0]);
    if has_separator {
        format!("{first}{second}")
    } else {
        format!("{first}\\{second}")
    }
}

/// `Path.Combine(params string[])`.
pub fn combine_all(parts: &[&str]) -> String {
    let mut result = String::new();
    for part in parts {
        result = combine(&result, part);
    }
    result
}

fn get_full_path_name(path: &[u16]) -> Result<Vec<u16>, u32> {
    let input: Vec<u16> = path.iter().copied().chain(std::iter::once(0)).collect();
    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: `input` is NUL-terminated and outlives the call; `buffer` is a live writable
        // array whose length in units is passed; the file-part out pointer is optional (null).
        let result = unsafe {
            GetFullPathNameW(input.as_ptr(), buffer.len() as u32, buffer.as_mut_ptr(), std::ptr::null_mut())
        } as usize;
        if result > buffer.len() {
            buffer.resize(result, 0);
            continue;
        }
        if result == 0 {
            let code = last_error();
            return Err(if code == 0 { ERROR_BAD_PATHNAME } else { code });
        }
        buffer.truncate(result);
        return Ok(buffer);
    }
}

fn get_long_path_name(path: &[u16]) -> Result<Vec<u16>, u32> {
    let input: Vec<u16> = path.iter().copied().chain(std::iter::once(0)).collect();
    let mut buffer = vec![0u16; 260];
    loop {
        // SAFETY: as for GetFullPathNameW: NUL-terminated input, live output buffer and size.
        let result = unsafe { GetLongPathNameW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if result == 0 {
            return Err(last_error());
        }
        if result > buffer.len() {
            buffer.resize(result, 0);
            continue;
        }
        buffer.truncate(result);
        return Ok(buffer);
    }
}

/// `PathHelper.TryExpandShortFileName` (the `~` branch of `PathHelper.Normalize`).
fn try_expand_short_file_name(output: Vec<u16>) -> Vec<u16> {
    let as_string = from_wide(&output);
    let mut root = root_length(&as_string);
    // Root length was measured in UTF-8 bytes; convert to UTF-16 units of the same prefix.
    root = as_string[..root].encode_utf16().count();
    let device = is_device(&as_string);
    let backslash = u16::from(b'\\');
    let mut input: Vec<u16>;
    let mut dos_unc = false;
    let mut root_difference = 0usize;
    let mut was_dot_device = false;
    if device {
        input = output.clone();
        if output[2] == u16::from(b'.') {
            was_dot_device = true;
            input[2] = u16::from(b'?');
        }
    } else {
        dos_unc = output.len() > 1 && output[0] == backslash && output[1] == backslash;
        if dos_unc {
            input = to_wide("\\\\?\\UNC\\");
            input.extend_from_slice(&output[2..]);
            root_difference = 6;
        } else {
            input = to_wide("\\\\?\\");
            input.extend_from_slice(&output);
            root_difference = 4;
        }
    }
    root += root_difference;
    let input_length = input.len();
    let mut found = input.len() - 1;
    let mut success: Option<Vec<u16>> = None;
    loop {
        let probe: Vec<u16> = input[..=found].iter().copied().take_while(|unit| *unit != 0).collect();
        let attempt = get_long_path_name(&probe);
        if input[found] == 0 {
            input[found] = backslash;
        }
        match attempt {
            Ok(mut long) => {
                if found < input_length - 1 {
                    long.extend_from_slice(&input[found..]);
                }
                success = Some(long);
                break;
            }
            Err(code) if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND => {
                found -= 1;
                while found > root && input[found] != backslash {
                    found -= 1;
                }
                if found == root {
                    break;
                }
                input[found] = 0;
            }
            Err(_) => break,
        }
    }
    let mut chosen = success.unwrap_or(input);
    if was_dot_device {
        chosen[2] = u16::from(b'.');
    }
    if dos_unc {
        chosen[6] = backslash;
    }
    chosen[root_difference..].to_vec()
}

pub fn get_full_path(path: &str) -> Result<String, PathApiError> {
    if path.is_empty() {
        return Err(PathApiError::Argument(ARG_EMPTY_STRING));
    }
    if is_effectively_empty(path) {
        return Err(PathApiError::Argument(ARG_PATH_EMPTY));
    }
    if path.contains('\0') {
        return Err(PathApiError::Argument(ARG_NULL_CHAR_IN_PATH));
    }
    if is_extended(path) {
        return Ok(path.to_string());
    }
    let full = get_full_path_name(&to_wide(path)).map_err(|code| PathApiError::Io(DotNetIoError::new(code, path)))?;
    if !full.contains(&u16::from(b'~')) {
        return Ok(from_wide(&full));
    }
    Ok(from_wide(&try_expand_short_file_name(full)))
}

fn is_path_unreachable_error(code: u32) -> bool {
    matches!(
        code,
        ERROR_FILE_NOT_FOUND
            | ERROR_PATH_NOT_FOUND
            | ERROR_NOT_READY
            | ERROR_INVALID_NAME
            | ERROR_BAD_PATHNAME
            | ERROR_BAD_NETPATH
            | ERROR_BAD_NET_NAME
            | ERROR_INVALID_PARAMETER
            | ERROR_NETWORK_UNREACHABLE
            | ERROR_NETWORK_ACCESS_DENIED
            | ERROR_INVALID_HANDLE
            | ERROR_FILENAME_EXCED_RANGE
    )
}

/// `FileSystem.FillAttributeInfo(path, ref data, returnErrorOnNotFound)`. `Ok(u32::MAX)` is the
/// "absent" value (-1) returned when not-found errors are not reported.
pub fn fill_attribute_info(path: &str, return_error_on_not_found: bool) -> Result<u32, u32> {
    let trimmed = trim_ending_directory_separator(path);
    let name = to_wide_nul(trimmed);
    // SAFETY: WIN32_FILE_ATTRIBUTE_DATA is plain data; all-zero is a valid value.
    let mut data: WIN32_FILE_ATTRIBUTE_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: `name` is NUL-terminated; `data` is a properly sized writable
    // WIN32_FILE_ATTRIBUTE_DATA for the GetFileExInfoStandard level.
    let ok = unsafe { GetFileAttributesExW(name.as_ptr(), GetFileExInfoStandard, (&mut data as *mut WIN32_FILE_ATTRIBUTE_DATA).cast()) };
    let mut error = 0;
    let mut attributes = data.dwFileAttributes;
    if ok == 0 {
        error = last_error();
        if !is_path_unreachable_error(error) {
            // SAFETY: WIN32_FIND_DATAW is plain data; all-zero is a valid value.
            let mut find: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
            // SAFETY: `name` is NUL-terminated; `find` is a writable WIN32_FIND_DATAW.
            let handle = unsafe { FindFirstFileW(name.as_ptr(), &mut find) };
            if handle == INVALID_HANDLE_VALUE {
                error = last_error();
            } else {
                // SAFETY: `handle` is a valid search handle returned just above.
                unsafe { FindClose(handle) };
                error = 0;
                attributes = find.dwFileAttributes;
            }
        }
    }
    if error != 0 && !return_error_on_not_found && matches!(error, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_NOT_READY) {
        return Ok(u32::MAX);
    }
    if error != 0 {
        return Err(error);
    }
    Ok(attributes)
}

/// `File.Exists(path)`.
pub fn file_exists(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let Ok(full) = get_full_path(path) else { return false };
    if full.as_bytes().last().copied().is_some_and(is_directory_separator) {
        return false;
    }
    matches!(fill_attribute_info(&full, true), Ok(attributes) if attributes != u32::MAX && attributes & FILE_ATTRIBUTE_DIRECTORY == 0)
}

/// `Directory.Exists(path)`.
pub fn directory_exists(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let Ok(full) = get_full_path(path) else { return false };
    matches!(fill_attribute_info(&full, true), Ok(attributes) if attributes != u32::MAX && attributes & FILE_ATTRIBUTE_DIRECTORY != 0)
}

pub fn get_attributes(path: &str) -> Result<u32, PathApiError> {
    let full = get_full_path(path)?;
    fill_attribute_info(&full, true).map_err(|code| PathApiError::Io(DotNetIoError::new(code, full)))
}

/// `FileSystemInfo.Attributes` for an already-full path: a missing object reads as
/// all bits set (`(FileAttributes)(-1)`), other failures throw.
pub fn file_system_info_attributes(full_path: &str) -> Result<u32, PathApiError> {
    fill_attribute_info(full_path, false).map_err(|code| PathApiError::Io(DotNetIoError::new(code, full_path)))
}

/// `DirectoryInfo.Parent` of a full path.
pub fn directory_info_parent(full_path: &str) -> Option<String> {
    let base = if is_root(full_path) { full_path } else { trim_ending_directory_separator(full_path) };
    get_directory_name(base)
}

/// `new FileInfo(path).Directory` followed by `.Parent` until null: the `FullName` of every
/// ancestor directory, nearest first.
pub fn file_info_directory_chain(path: &str) -> Result<Vec<String>, PathApiError> {
    let full = get_full_path(path)?;
    let mut chain = Vec::new();
    let Some(directory_name) = get_directory_name(&full) else { return Ok(chain) };
    let mut current = Some(get_full_path(&directory_name)?);
    while let Some(directory) = current {
        current = directory_info_parent(&directory);
        chain.push(directory);
    }
    Ok(chain)
}

pub const DRIVE_REMOTE: u32 = 4;

pub const ARG_MUST_BE_DRIVE_LETTER_OR_ROOT_DIR: &str =
    "Object must be a root directory (\"C:\\\") or a drive letter (\"C\"). (Parameter 'driveName')";

/// `new DriveInfo(driveName).DriveType`.
pub fn drive_info_drive_type(drive_name: &str) -> Result<u32, PathApiError> {
    let mut name = if drive_name.encode_utf16().count() == 1 {
        format!("{drive_name}:\\")
    } else {
        match get_path_root(drive_name) {
            Some(root) if !root.is_empty() && !root.starts_with("\\\\") => root,
            _ => return Err(PathApiError::Argument(ARG_MUST_BE_DRIVE_LETTER_OR_ROOT_DIR)),
        }
    };
    if name.len() == 2 && name.as_bytes()[1] == b':' {
        name.push('\\');
    }
    if !drive_name.as_bytes().first().is_some_and(|byte| byte.is_ascii_alphabetic()) {
        return Err(PathApiError::Argument(ARG_MUST_BE_DRIVE_LETTER_OR_ROOT_DIR));
    }
    Ok(get_drive_type(&name))
}

/// `new DriveInfo(Path.GetPathRoot(path)!).DriveType`, the pattern every 1.0.7 call site used.
pub fn drive_type_of_path(path: &str) -> Result<u32, PathApiError> {
    let root = get_path_root(path).unwrap_or_default();
    drive_info_drive_type(&root)
}

/// `GetDriveTypeW(root)`.
pub fn get_drive_type(root: &str) -> u32 {
    let name = to_wide_nul(root);
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call.
    unsafe { GetDriveTypeW(name.as_ptr()) }
}

/// `File.OpenHandle(path, FileMode.Open, access, share, options)`: `CreateFileW` on the full
/// path with a non-inheritable handle, OPEN_EXISTING and `SECURITY_SQOS_PRESENT |
/// SECURITY_ANONYMOUS` added to `options`.
pub fn open_handle(path: &str, access: u32, share: u32, options: u32) -> Result<OwnedHandle, PathApiError> {
    let full = get_full_path(path)?;
    let name = to_wide_nul(&full);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: `name` is NUL-terminated and `attributes` is a valid SECURITY_ATTRIBUTES; both
    // outlive the call. No template handle is passed.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            share,
            &attributes,
            OPEN_EXISTING,
            options | SECURITY_SQOS_PRESENT_ANONYMOUS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let mut code = last_error();
        if code == ERROR_PATH_NOT_FOUND && full.len() == root_length(&full) {
            code = ERROR_ACCESS_DENIED;
        }
        return Err(PathApiError::Io(DotNetIoError::new(code, full)));
    }
    // SAFETY: CreateFileW returned a valid handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// `FileAccess.Read` as `File.OpenHandle` maps it.
pub const GENERIC_READ: u32 = 0x8000_0000;
/// `FileShare` bits.
pub const FILE_SHARE_READ: u32 = 1;
pub const FILE_SHARE_WRITE: u32 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_name_and_root_follow_dotnet() {
        assert_eq!(get_directory_name("C:\\a\\b").as_deref(), Some("C:\\a"));
        assert_eq!(get_directory_name("C:\\a").as_deref(), Some("C:\\"));
        assert_eq!(get_directory_name("C:\\"), None);
        assert_eq!(get_directory_name("C:\\app\\").as_deref(), Some("C:\\app"));
        assert_eq!(get_directory_name("cmd.exe").as_deref(), Some(""));
        assert_eq!(get_directory_name("C:/a//b").as_deref(), Some("C:\\a"));
        assert_eq!(get_path_root("C:/x").as_deref(), Some("C:\\"));
        assert_eq!(get_path_root("\\\\server\\share\\x").as_deref(), Some("\\\\server\\share"));
        assert_eq!(root_length("\\\\?\\C:\\x"), 7);
        // `while (i < len && (!IsSep(path[i]) || --n > 0)) i++` stops on the second separator.
        assert_eq!(root_length("\\\\?\\UNC\\s\\h\\x"), 11);
    }

    #[test]
    fn combine_matches_path_combine() {
        assert_eq!(combine("C:\\a", "b"), "C:\\a\\b");
        assert_eq!(combine("C:\\a\\", "b"), "C:\\a\\b");
        assert_eq!(combine("C:\\a", "D:\\b"), "D:\\b");
        assert_eq!(combine("", "b"), "b");
        assert_eq!(combine_all(&["build", "x", "y.exe"]), "build\\x\\y.exe");
    }

    #[test]
    fn full_path_normalizes_separators() {
        assert_eq!(get_full_path("C:/a/b").unwrap(), "C:\\a\\b");
        assert_eq!(get_full_path("").unwrap_err(), PathApiError::Argument(ARG_EMPTY_STRING));
        assert_eq!(get_full_path("  ").unwrap_err(), PathApiError::Argument(ARG_PATH_EMPTY));
    }
}
