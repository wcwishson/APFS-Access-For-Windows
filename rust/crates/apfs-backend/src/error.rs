//! The backend error type: the .NET exception class the 1.0.7 code threw plus its exact message.
//!
//! Callers branch on [`ErrorKind`] exactly where the 1.0.7 code had `catch (IOException)`,
//! `catch (InvalidDataException)` and so on. [`Error::is_io_exception`] follows the real .NET
//! hierarchy: `FileNotFoundException`, `DirectoryNotFoundException`, `PathTooLongException` and
//! `EndOfStreamException` are `IOException`s; `InvalidDataException`,
//! `UnauthorizedAccessException` and `Win32Exception` are not.

use std::fmt;
use std::sync::Arc;

use apfs_win::error::{DotNetIoError, DotNetIoKind, Win32Error};

/// `OperationCanceledException` default message.
pub const OPERATION_CANCELED: &str = "The operation was canceled.";

/// The .NET exception class an error stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// `System.IO.IOException`.
    Io,
    /// `System.IO.FileNotFoundException` (an `IOException`).
    FileNotFound,
    /// `System.IO.DirectoryNotFoundException` (an `IOException`).
    DirectoryNotFound,
    /// `System.IO.PathTooLongException` (an `IOException`).
    PathTooLong,
    /// `System.IO.EndOfStreamException` (an `IOException`).
    EndOfStream,
    /// `System.UnauthorizedAccessException`.
    UnauthorizedAccess,
    /// `System.IO.InvalidDataException` (a `SystemException`, not an `IOException`).
    InvalidData,
    /// `System.InvalidOperationException`.
    InvalidOperation,
    /// `System.ArgumentException`.
    Argument,
    /// `System.ArgumentNullException`.
    ArgumentNull,
    /// `System.ArgumentOutOfRangeException`.
    ArgumentOutOfRange,
    /// `System.FormatException`.
    Format,
    /// `System.Text.Json.JsonException`.
    Json,
    /// `System.OperationCanceledException` / `TaskCanceledException`.
    OperationCanceled,
    /// `System.TimeoutException`.
    Timeout,
    /// `System.ComponentModel.Win32Exception`.
    Win32,
    /// `System.NotSupportedException`.
    NotSupported,
    /// `System.ObjectDisposedException`.
    ObjectDisposed,
    /// `System.OverflowException`.
    Overflow,
    /// `System.Security.Cryptography.CryptographicException`.
    Cryptographic,
    /// `System.Collections.Generic.KeyNotFoundException`.
    KeyNotFound,
    /// `ApfsAccess.Backend.Native.ContainerManifestException` (an `InvalidOperationException`).
    ContainerManifest,
}

/// One backend failure: kind, exact message, the Win32 code behind it (when the 1.0.7 code could
/// read one through `HResult & 0xffff`), and the underlying error, if any.
#[derive(Clone)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    win32_code: Option<u32>,
    native_exit_code: Option<i32>,
    source: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// `NullReferenceException.Message`. A dereference of a 1.0.7 null that the port reaches is reported
/// as an [`ErrorKind::InvalidOperation`] with this text (not an `IOException`, so no `catch
/// (IOException)` filter in the port swallows it).
pub const NULL_REFERENCE: &str = "Object reference not set to an instance of an object.";

impl Error {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), win32_code: None, source: None, native_exit_code: None }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Io, message)
    }

    pub fn invalid_data(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidData, message)
    }

    pub fn invalid_operation(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidOperation, message)
    }

    pub fn argument(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Argument, message)
    }

    pub fn json(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Json, message)
    }

    pub fn not_supported(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotSupported, message)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Timeout, message)
    }

    /// `OperationCanceledException` with the default message.
    pub fn cancelled() -> Self {
        Self::new(ErrorKind::OperationCanceled, OPERATION_CANCELED)
    }

    /// `checked(...)` arithmetic failure.
    pub fn overflow() -> Self {
        Self::new(ErrorKind::Overflow, "Arithmetic operation resulted in an overflow.")
    }

    /// `new Win32Exception(code)`: the system message for `code`.
    pub fn win32(code: u32) -> Self {
        Self::from(Win32Error::system(code))
    }

    /// `new Win32Exception(code, message)`.
    pub fn win32_with(code: u32, message: impl Into<String>) -> Self {
        Self { kind: ErrorKind::Win32, message: message.into(), win32_code: Some(code), source: None, native_exit_code: None }
    }

    /// The exception a .NET file API raises for Win32 `code` on `path`
    /// (`Win32Marshal.GetExceptionForWin32Error`).
    pub fn from_win32_path(code: u32, path: &str) -> Self {
        Self::from(DotNetIoError::new(code, path))
    }

    /// Attaches a Win32 code (the `HResult & 0xffff` a `catch` filter would read).
    pub fn with_win32_code(mut self, code: u32) -> Self {
        self.win32_code = Some(code);
        self
    }

    /// Attaches the underlying error (the 1.0.7 `innerException`).
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Arc::new(source));
        self
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// How the program behind the failure ended.
    pub fn native_exit_code(&self) -> Option<i32> {
        self.native_exit_code
    }

    /// `ex is IOException`.
    pub fn is_io_exception(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::Io
                | ErrorKind::FileNotFound
                | ErrorKind::DirectoryNotFound
                | ErrorKind::PathTooLong
                | ErrorKind::EndOfStream
        )
    }

    /// `ex is OperationCanceledException`.
    pub fn is_cancelled(&self) -> bool {
        self.kind == ErrorKind::OperationCanceled
    }

    /// `ex is ArgumentException` (including `ArgumentNullException` and
    /// `ArgumentOutOfRangeException`).
    pub fn is_argument_exception(&self) -> bool {
        matches!(self.kind, ErrorKind::Argument | ErrorKind::ArgumentNull | ErrorKind::ArgumentOutOfRange)
    }

    /// `ex is InvalidOperationException` (including `ObjectDisposedException` and
    /// `ContainerManifestException`).
    pub fn is_invalid_operation(&self) -> bool {
        matches!(self.kind, ErrorKind::InvalidOperation | ErrorKind::ObjectDisposed | ErrorKind::ContainerManifest)
    }

    /// `(ex.HResult & 0xffff) == 32`: a sharing violation.
    pub fn is_sharing_violation(&self) -> bool {
        self.win32_code == Some(apfs_win::error::ERROR_SHARING_VIOLATION)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("Error");
        s.field("kind", &self.kind).field("message", &self.message);
        if let Some(code) = self.win32_code {
            s.field("win32_code", &code);
        }
        s.finish()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.message == other.message && self.win32_code == other.win32_code
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<crate::cancel::Cancelled> for Error {
    fn from(_: crate::cancel::Cancelled) -> Self {
        Self::cancelled()
    }
}

impl From<DotNetIoError> for Error {
    fn from(error: DotNetIoError) -> Self {
        let kind = match error.kind() {
            DotNetIoKind::FileNotFound => ErrorKind::FileNotFound,
            DotNetIoKind::DirectoryNotFound => ErrorKind::DirectoryNotFound,
            DotNetIoKind::UnauthorizedAccess => ErrorKind::UnauthorizedAccess,
            DotNetIoKind::PathTooLong => ErrorKind::PathTooLong,
            DotNetIoKind::OperationCanceled => ErrorKind::OperationCanceled,
            DotNetIoKind::Io => ErrorKind::Io,
        };
        Self { kind, message: error.to_string(), win32_code: Some(error.code), source: None, native_exit_code: None }
    }
}

impl From<apfs_win::dotnet::PathApiError> for Error {
    fn from(error: apfs_win::dotnet::PathApiError) -> Self {
        match error {
            apfs_win::dotnet::PathApiError::Argument(message) => Self::argument(message),
            apfs_win::dotnet::PathApiError::Io(io) => Self::from(io),
        }
    }
}

impl From<Win32Error> for Error {
    fn from(error: Win32Error) -> Self {
        Self { kind: ErrorKind::Win32, message: error.to_string(), win32_code: Some(error.code), source: None, native_exit_code: None }
    }
}

impl From<apfs_win::launch::HostLaunchError> for Error {
    /// The 1.0.7 exception each guarded-launch failure surfaces as.
    fn from(error: apfs_win::launch::HostLaunchError) -> Self {
        use apfs_win::launch::HostLaunchError as Launch;
        match error {
            Launch::InvalidOperation(message) => Self::invalid_operation(message),
            Launch::Argument(message) => Self::argument(message),
            Launch::Win32(error) => Self::from(error),
            other => {
                let message = other.to_string();
                Self::io(message).with_source(other)
            }
        }
    }
}

impl From<apfs_win::sentinels::SentinelError> for Error {
    fn from(error: apfs_win::sentinels::SentinelError) -> Self {
        match error {
            apfs_win::sentinels::SentinelError::Argument(message) => Self::argument(message),
            apfs_win::sentinels::SentinelError::Io(io) => Self::from(io),
        }
    }
}

impl From<apfs_win::paths::PathValidationError> for Error {
    fn from(error: apfs_win::paths::PathValidationError) -> Self {
        use apfs_win::paths::PathValidationError as P;
        match error {
            P::Argument(message) => Self::argument(message),
            P::Io(message) => Self::io(message),
            P::Api(api) => Self::from(api),
        }
    }
}

/// A std I/O failure, mapped the way .NET maps the same Win32 code (without a path).
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        match error.raw_os_error() {
            Some(code) if code >= 0 => {
                let mut mapped = Self::from(DotNetIoError::new(code as u32, ""));
                mapped.source = Some(Arc::new(error));
                mapped
            }
            _ => match error.kind() {
                std::io::ErrorKind::NotFound => Self::new(ErrorKind::FileNotFound, error.to_string()),
                std::io::ErrorKind::PermissionDenied => Self::new(ErrorKind::UnauthorizedAccess, error.to_string()),
                std::io::ErrorKind::UnexpectedEof => Self::new(ErrorKind::EndOfStream, error.to_string()),
                std::io::ErrorKind::InvalidData => Self::new(ErrorKind::Io, error.to_string()),
                _ => Self::io(error.to_string()),
            },
        }
    }
}

impl From<apfs_model::element::ElementError> for Error {
    fn from(error: apfs_model::element::ElementError) -> Self {
        use apfs_model::element::ElementError as E;
        match error {
            E::InvalidOperation(message) => Self::new(ErrorKind::InvalidOperation, &message),
            E::KeyNotFound(message) => Self::new(ErrorKind::KeyNotFound, &message),
            E::Format(message) => Self::new(ErrorKind::Format, &message),
        }
    }
}

impl From<apfs_model::Error> for Error {
    fn from(error: apfs_model::Error) -> Self {
        use apfs_model::Error as M;
        let kind = match &error {
            M::Io(_) => ErrorKind::Io,
            M::InvalidData(_) => ErrorKind::InvalidData,
            M::InvalidOperation(_) => ErrorKind::InvalidOperation,
            M::Argument(_) => ErrorKind::Argument,
            M::Format(_) => ErrorKind::Format,
            M::Json(_) => ErrorKind::Json,
            M::Cryptographic(_) => ErrorKind::Cryptographic,
            M::UnauthorizedAccess(_) => ErrorKind::UnauthorizedAccess,
            M::FileNotFound(_) => ErrorKind::FileNotFound,
            M::OperationCanceled => ErrorKind::OperationCanceled,
            M::ObjectDisposed(_) => ErrorKind::ObjectDisposed,
            M::KeyNotFound(_) => ErrorKind::KeyNotFound,
            M::Overflow(_) => ErrorKind::Overflow,
            M::Timeout(_) => ErrorKind::Timeout,
        };
        Self::new(kind, error.message())
    }
}

impl From<apfs_win::tool_runner::ToolRunError> for Error {
    /// The 1.0.7 exception each `ProcessObserverRunner` failure surfaces as.
    fn from(error: apfs_win::tool_runner::ToolRunError) -> Self {
        use apfs_win::tool_runner::ToolRunError as E;
        let message = error.to_string();
        match error {
            E::Argument(_) => Self::argument(message),
            E::NotSupported(_) => Self::not_supported(message),
            E::Canceled(_) => Self::new(ErrorKind::OperationCanceled, message),
            E::Start { code, .. } => Self { kind: ErrorKind::Win32, message, win32_code: Some(code), source: None, native_exit_code: None },
            E::Timeout(_) => Self::timeout(message),
            E::OutputLimit(_) => Self::invalid_operation(message),
            E::InvalidData(_) => Self::invalid_data(message),
            // ObserverCleanupException is an IOException.
            E::Cleanup { .. } => Self::io(message),
            E::Input(_) => Self::io(message),
            E::Io(win32) => Self { kind: ErrorKind::Io, message, win32_code: Some(win32.code), source: None, native_exit_code: None },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_family_follows_the_dotnet_hierarchy() {
        assert!(Error::io("x").is_io_exception());
        assert!(Error::new(ErrorKind::FileNotFound, "x").is_io_exception());
        assert!(!Error::invalid_data("x").is_io_exception());
        assert!(!Error::new(ErrorKind::UnauthorizedAccess, "x").is_io_exception());
        assert!(!Error::win32(5).is_io_exception());
    }

    #[test]
    fn win32_path_errors_keep_the_dotnet_text_and_code() {
        let error = Error::from_win32_path(32, r"D:\x");
        assert_eq!(error.kind(), ErrorKind::Io);
        assert!(error.is_sharing_violation());
        assert_eq!(
            error.message(),
            r"The process cannot access the file 'D:\x' because it is being used by another process."
        );
        let missing = Error::from_win32_path(2, r"D:\y");
        assert_eq!(missing.kind(), ErrorKind::FileNotFound);
        assert_eq!(missing.message(), r"Could not find file 'D:\y'.");
    }

    #[test]
    fn std_io_errors_map_by_win32_code() {
        let error = Error::from(std::io::Error::from_raw_os_error(32));
        assert!(error.is_sharing_violation());
        assert!(error.is_io_exception());
        assert_eq!(Error::from(std::io::Error::from_raw_os_error(5)).kind(), ErrorKind::UnauthorizedAccess);
    }
}

