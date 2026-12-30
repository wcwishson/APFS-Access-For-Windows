//! The Win32 calls Core makes through P/Invoke or through .NET file APIs, with the same flags.
//! Every `unsafe` block states why the call is sound.

use crate::error::Error;
use std::fs::File;

/// The exception .NET's `Win32Marshal.GetExceptionForWin32Error(code, path)` produces.
pub fn io_error_for(code: u32, path: &str) -> Error {
    match code {
        2 => Error::FileNotFound(format!("Could not find file '{path}'.")),
        3 => Error::Io(format!("Could not find a part of the path '{path}'.")),
        5 => Error::UnauthorizedAccess(format!("Access to the path '{path}' is denied.")),
        32 => Error::Io(format!(
            "The process cannot access the file '{path}' because it is being used by another process."
        )),
        80 | 183 => Error::Io(format!("The file '{path}' already exists.")),
        206 => Error::Io(format!("The path '{path}' is too long, or a component of the specified path is too long.")),
        995 => Error::OperationCanceled,
        _ => Error::Io(format!("Win32 error {code} for path '{path}'.")),
    }
}

/// Maps a std I/O error from opening `path` the way .NET maps the same Win32 code.
pub fn io_error_from_std(error: std::io::Error, path: &str) -> Error {
    match error.raw_os_error() {
        Some(code) => io_error_for(code as u32, path),
        None => Error::from(error),
    }
}

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const DELETE: u32 = 0x0001_0000;
pub const FILE_READ_ATTRIBUTES: u32 = 0x80;
pub const OPEN_EXISTING: u32 = 3;
pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
pub const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
pub const DRIVE_FIXED: u32 = 3;

mod imp {
    use super::*;
    use core::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};
    use windows_sys::Win32::Storage::FileSystem as fs;

    pub(crate) fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The calling thread's last Win32 error code.
    pub fn last_error() -> u32 {
        // SAFETY: GetLastError only reads the calling thread's last-error value.
        unsafe { GetLastError() }
    }

    /// The system message for a Win32 code (`Win32Exception.Message`): std formats it as
    /// "<message> (os error <code>)"; the suffix is not part of the .NET text.
    pub fn error_message(code: u32) -> String {
        let text = std::io::Error::from_raw_os_error(code as i32).to_string();
        match text.rfind(" (os error ") {
            Some(at) => text[..at].to_string(),
            None => text,
        }
    }

    /// Calls a "fill this UTF-16 buffer" API, growing the buffer as the API asks.
    fn fill_buffer(mut call: impl FnMut(&mut [u16]) -> u32) -> Result<Vec<u16>, u32> {
        let mut buffer = vec![0u16; 260];
        loop {
            let count = call(&mut buffer) as usize;
            if count == 0 {
                return Err(last_error());
            }
            if count < buffer.len() {
                buffer.truncate(count);
                return Ok(buffer);
            }
            buffer.resize(count + 1, 0);
        }
    }

    pub fn full_path_name(units: &[u16]) -> Result<Vec<u16>, u32> {
        let input: Vec<u16> = units.iter().copied().chain(std::iter::once(0)).collect();
        // SAFETY: `input` is NUL-terminated and outlives the call; the output buffer is live,
        // writable and its length in UTF-16 units is passed; no file-part pointer is requested.
        fill_buffer(|buffer| unsafe {
            fs::GetFullPathNameW(input.as_ptr(), buffer.len() as u32, buffer.as_mut_ptr(), std::ptr::null_mut())
        })
    }

    pub fn long_path_name(units: &[u16]) -> Result<Vec<u16>, u32> {
        let input: Vec<u16> = units.iter().copied().chain(std::iter::once(0)).collect();
        // SAFETY: as for GetFullPathNameW: NUL-terminated input, live output buffer and length.
        fill_buffer(|buffer| unsafe { fs::GetLongPathNameW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) })
    }

    /// `CreateFileW` with explicit access, share mode, disposition and flags.
    pub fn create_file(path: &str, access: u32, share: u32, disposition: u32, flags: u32) -> Result<OwnedHandle, u32> {
        let name = wide(path);
        // SAFETY: `name` is NUL-terminated and outlives the call; no security attributes or
        // template handle are passed.
        let handle = unsafe {
            fs::CreateFileW(name.as_ptr(), access, share, std::ptr::null(), disposition, flags, std::ptr::null_mut())
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        // SAFETY: CreateFileW succeeded, so the handle is valid and owned by nobody else.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) })
    }

    pub(crate) fn raw(handle: &OwnedHandle) -> HANDLE {
        handle.as_raw_handle() as HANDLE
    }

    /// `GetFileInformationByHandleEx(FileBasicInfo)` attributes.
    pub fn basic_attributes(handle: &OwnedHandle) -> Option<u32> {
        // SAFETY: FILE_BASIC_INFO is plain data; all-zero is a valid value.
        let mut info: fs::FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the handle is open for the lifetime of the borrow; the buffer is a properly
        // sized and aligned FILE_BASIC_INFO.
        let ok = unsafe {
            fs::GetFileInformationByHandleEx(
                raw(handle),
                fs::FileBasicInfo,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<fs::FILE_BASIC_INFO>() as u32,
            )
        };
        (ok != 0).then_some(info.FileAttributes)
    }

    /// `File.Move(source, destination, overwrite: true)`.
    pub fn move_file_replace(source: &str, destination: &str) -> Result<(), Error> {
        let (from, to) = (wide(source), wide(destination));
        // SAFETY: both names are NUL-terminated and outlive the call.
        let ok = unsafe {
            fs::MoveFileExW(from.as_ptr(), to.as_ptr(), fs::MOVEFILE_REPLACE_EXISTING | fs::MOVEFILE_COPY_ALLOWED)
        };
        if ok == 0 {
            return Err(io_error_for(last_error(), source));
        }
        Ok(())
    }

    /// `new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1,
    /// FileOptions.DeleteOnClose)`.
    pub fn create_lease(path: &str) -> Result<File, Error> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
            .map_err(|e| io_error_from_std(e, path))
    }

    /// `new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)`.
    pub fn create_new_exclusive(path: &str) -> Result<File, Error> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(path)
            .map_err(|e| io_error_from_std(e, path))
    }

    /// `DriveInfo(root).DriveType` as the Win32 drive type code.
    pub fn drive_type(root: &str) -> u32 {
        let name = wide(root);
        // SAFETY: NUL-terminated root name that outlives the call.
        unsafe { fs::GetDriveTypeW(name.as_ptr()) }
    }

    fn known_folder(id: &windows_sys::core::GUID) -> String {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
        let mut path: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: `id` is a valid KNOWNFOLDERID; no token is passed (current user); `path` is a
        // valid out-pointer.
        let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path) };
        let text = if hr >= 0 && !path.is_null() {
            // SAFETY: on success the shell returns a NUL-terminated UTF-16 string.
            unsafe { from_wide_ptr(path) }
        } else {
            String::new()
        };
        // SAFETY: the string (or null on failure) was allocated with CoTaskMemAlloc by the shell
        // and is freed exactly once; CoTaskMemFree accepts null.
        unsafe { CoTaskMemFree(path as *const c_void) };
        text
    }

    /// Reads a NUL-terminated UTF-16 string.
    ///
    /// # Safety
    /// `text` must point at a readable NUL-terminated UTF-16 string.
    unsafe fn from_wide_ptr(text: *const u16) -> String {
        let mut length = 0usize;
        // SAFETY: the caller guarantees a NUL terminator, so every unit up to it is readable.
        while unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: `length` units were just read from the same live buffer.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
    }

    /// `Environment.GetFolderPath(SpecialFolder.LocalApplicationData)`.
    pub fn known_folder_local_app_data() -> String {
        known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
    }

    /// The folder for programs, and the one for 32-bit programs.
    pub fn program_files() -> [String; 2] {
        use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86};
        [known_folder(&FOLDERID_ProgramFilesX64), known_folder(&FOLDERID_ProgramFilesX86)]
    }

    /// DPAPI user-scope protect/unprotect with `CRYPTPROTECT_UI_FORBIDDEN` and no entropy.
    pub fn dpapi(bytes: &[u8], unprotect: bool, description: &str) -> Result<Vec<u8>, Error> {
        const CRYPTPROTECT_UI_FORBIDDEN: u32 = 1;
        let input = CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 };
        let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let name = wide(description);
        // SAFETY: `input` points at `bytes`, which outlives the call and is only read; the
        // description is NUL-terminated; optional entropy, reserved and prompt are null;
        // `output` is a valid out-pointer.
        let ok = unsafe {
            if unprotect {
                CryptUnprotectData(
                    &input,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            } else {
                CryptProtectData(
                    &input,
                    name.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            }
        };
        if ok == 0 {
            return Err(Error::Cryptographic(error_message(last_error())));
        }
        // SAFETY: on success DPAPI returns `cbData` readable bytes at `pbData`, allocated with
        // LocalAlloc; they are copied once and the block is freed exactly once.
        let data = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
        // SAFETY: see above; the block is not used after this call.
        unsafe { LocalFree(output.pbData as *mut c_void) };
        Ok(data)
    }

    /// `WindowsIdentity.GetCurrent().User.Value`: the process token user SID string.
    pub fn current_user_sid() -> Result<String, Error> {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo handle of the current process is always valid; `token` is a valid
        // out-pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(Error::io(error_message(last_error())));
        }
        // SAFETY: OpenProcessToken succeeded, so `token` is an owned valid handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
        let mut needed = 0u32;
        // SAFETY: a size query with no buffer; `needed` is a valid out-pointer. The expected
        // failure (insufficient buffer) is ignored.
        let _ = unsafe { GetTokenInformation(raw(&token), TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        // SAFETY: the buffer is at least `needed` bytes and 8-byte aligned for TOKEN_USER.
        let ok = unsafe {
            GetTokenInformation(
                raw(&token),
                TokenUser,
                buffer.as_mut_ptr() as *mut c_void,
                (buffer.len() * 8) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(Error::io(error_message(last_error())));
        }
        // SAFETY: GetTokenInformation(TokenUser) filled the buffer with a TOKEN_USER whose SID
        // points inside the same buffer, which stays alive until the conversion is done.
        let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: valid SID from the token; `text` receives a LocalAlloc'd string.
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
            return Err(Error::io(error_message(last_error())));
        }
        // SAFETY: the converted SID string is NUL-terminated.
        let sid = unsafe { from_wide_ptr(text) };
        // SAFETY: the string was allocated by ConvertSidToStringSidW with LocalAlloc and is freed
        // exactly once.
        unsafe { LocalFree(text as *mut c_void) };
        Ok(sid)
    }
}

pub use imp::*;

/// `File.Delete` ignoring the failures the 1.0.7 callers swallow.
pub fn delete_quietly(path: &str) {
    let _ = std::fs::remove_file(path);
}

/// Writes all bytes and flushes them to disk (`Write` + `Flush(flushToDisk: true)`).
pub fn write_durable(file: &mut File, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
