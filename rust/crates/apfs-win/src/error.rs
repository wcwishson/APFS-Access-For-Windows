//! Win32 error values with the exact messages the 1.0.7 code produced.
//!
//! The 1.0.7 sources raise three shapes of `Win32Exception`:
//! - `new Win32Exception(code)`: the system message for `code` ([`Win32Message::System`]);
//! - `new Win32Exception(code, "fixed text")` ([`Win32Message::Fixed`]);
//! - `LastWin32Error("Operation")` in HostProcessGuardian: `"{operation} failed with Win32 error {code}."`
//!   ([`Win32Message::Operation`]).
//!
//! File APIs that went through .NET (`File.OpenHandle`, `File.GetAttributes`, `Path.GetFullPath`)
//! surface as [`DotNetIoError`], which renders `Win32Marshal.GetExceptionForWin32Error`'s text.

use std::fmt;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Diagnostics::Debug::{
    FormatMessageW, FORMAT_MESSAGE_ARGUMENT_ARRAY, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
};

/// A boxed error from a caller-supplied callback (startup gate, process-created hook, tool input).
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_PATH_NOT_FOUND: u32 = 3;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NOT_READY: u32 = 21;
pub const ERROR_SHARING_VIOLATION: u32 = 32;
pub const ERROR_BAD_NETPATH: u32 = 53;
pub const ERROR_NETWORK_ACCESS_DENIED: u32 = 65;
pub const ERROR_BAD_NET_NAME: u32 = 67;
pub const ERROR_FILE_EXISTS: u32 = 80;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_INVALID_NAME: u32 = 123;
pub const ERROR_BAD_PATHNAME: u32 = 161;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_FILENAME_EXCED_RANGE: u32 = 206;
pub const ERROR_MORE_DATA: u32 = 234;
pub const ERROR_OPERATION_ABORTED: u32 = 995;
pub const ERROR_NETWORK_UNREACHABLE: u32 = 1231;

/// `Marshal.GetLastWin32Error()` immediately after a failed call.
pub(crate) fn last_error() -> u32 {
    // SAFETY: GetLastError only reads the calling thread's last-error slot.
    unsafe { GetLastError() }
}

/// `Marshal.GetPInvokeErrorMessage(code)`: the system text with trailing whitespace and
/// control characters (anything `<= ' '`) trimmed, or `"Unknown error (0x{code:x})"`.
pub fn system_message(code: u32) -> String {
    let mut buffer = [0u16; 512];
    // SAFETY: `buffer` is a live, writable array whose length in UTF-16 units is passed as
    // `nSize`; FORMAT_MESSAGE_IGNORE_INSERTS means the (null) argument array is never read.
    let length = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ARGUMENT_ARRAY,
            std::ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            std::ptr::null(),
        )
    } as usize;
    if length == 0 {
        return format!("Unknown error (0x{code:x})");
    }
    let mut end = length.min(buffer.len());
    while end > 0 && buffer[end - 1] <= 32 {
        end -= 1;
    }
    String::from_utf16_lossy(&buffer[..end])
}

/// How a [`Win32Error`] renders its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Win32Message {
    /// `new Win32Exception(code)`.
    System,
    /// `new Win32Exception(code, text)`.
    Fixed(&'static str),
    /// HostProcessGuardian `LastWin32Error(operation)`.
    Operation(&'static str),
}

/// A `System.ComponentModel.Win32Exception`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Win32Error {
    pub code: u32,
    pub message: Win32Message,
}

impl Win32Error {
    pub fn system(code: u32) -> Self {
        Self { code, message: Win32Message::System }
    }

    pub fn fixed(code: u32, text: &'static str) -> Self {
        Self { code, message: Win32Message::Fixed(text) }
    }

    pub fn operation(code: u32, operation: &'static str) -> Self {
        Self { code, message: Win32Message::Operation(operation) }
    }

    /// `new Win32Exception(Marshal.GetLastWin32Error())`.
    pub(crate) fn last() -> Self {
        Self::system(last_error())
    }

    /// `LastWin32Error(operation)` in HostProcessGuardian.
    pub(crate) fn last_operation(operation: &'static str) -> Self {
        Self::operation(last_error(), operation)
    }
}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Win32Message::System => f.write_str(&system_message(self.code)),
            Win32Message::Fixed(text) => f.write_str(text),
            Win32Message::Operation(operation) => {
                write!(f, "{operation} failed with Win32 error {}.", self.code)
            }
        }
    }
}

impl std::error::Error for Win32Error {}

/// The exception kind `Win32Marshal.GetExceptionForWin32Error` picks for a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DotNetIoKind {
    FileNotFound,
    DirectoryNotFound,
    UnauthorizedAccess,
    PathTooLong,
    OperationCanceled,
    Io,
}

/// An exception raised by a .NET file API (`File.OpenHandle`, `File.GetAttributes`,
/// `Path.GetFullPath`, `Directory.CreateDirectory`) for a Win32 error on `path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotNetIoError {
    pub code: u32,
    pub path: String,
}

impl DotNetIoError {
    pub fn new(code: u32, path: impl Into<String>) -> Self {
        Self { code, path: path.into() }
    }

    pub fn kind(&self) -> DotNetIoKind {
        match self.code {
            ERROR_FILE_NOT_FOUND => DotNetIoKind::FileNotFound,
            ERROR_PATH_NOT_FOUND => DotNetIoKind::DirectoryNotFound,
            ERROR_ACCESS_DENIED => DotNetIoKind::UnauthorizedAccess,
            ERROR_FILENAME_EXCED_RANGE => DotNetIoKind::PathTooLong,
            ERROR_OPERATION_ABORTED => DotNetIoKind::OperationCanceled,
            _ => DotNetIoKind::Io,
        }
    }
}

impl fmt::Display for DotNetIoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = &self.path;
        let empty = path.is_empty();
        match self.code {
            ERROR_FILE_NOT_FOUND if empty => f.write_str("Unable to find the specified file."),
            ERROR_FILE_NOT_FOUND => write!(f, "Could not find file '{path}'."),
            ERROR_PATH_NOT_FOUND if empty => f.write_str("Could not find a part of the path."),
            ERROR_PATH_NOT_FOUND => write!(f, "Could not find a part of the path '{path}'."),
            ERROR_ACCESS_DENIED if empty => f.write_str("Access to the path is denied."),
            ERROR_ACCESS_DENIED => write!(f, "Access to the path '{path}' is denied."),
            ERROR_ALREADY_EXISTS if !empty => {
                write!(f, "Cannot create '{path}' because a file or directory with the same name already exists.")
            }
            ERROR_FILENAME_EXCED_RANGE if empty => {
                f.write_str("The specified file name or path is too long, or a component of the specified path is too long.")
            }
            ERROR_FILENAME_EXCED_RANGE => {
                write!(f, "The path '{path}' is too long, or a component of the specified path is too long.")
            }
            ERROR_SHARING_VIOLATION if empty => {
                f.write_str("The process cannot access the file because it is being used by another process.")
            }
            ERROR_SHARING_VIOLATION => {
                write!(f, "The process cannot access the file '{path}' because it is being used by another process.")
            }
            ERROR_FILE_EXISTS if !empty => write!(f, "The file '{path}' already exists."),
            ERROR_OPERATION_ABORTED => f.write_str("The operation was canceled."),
            code if empty => f.write_str(&system_message(code)),
            code => write!(f, "{} : '{path}'", system_message(code)),
        }
    }
}

impl std::error::Error for DotNetIoError {}

/// `OperationCanceledException` default message.
pub const OPERATION_CANCELED: &str = "The operation was canceled.";
