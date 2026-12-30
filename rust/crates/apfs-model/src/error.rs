//! One error type that keeps the .NET exception kind and message the 1.0.7 code produced, so callers
//! (service, CLI, tray) can map them to the same refusal text and codes.

use std::fmt;

/// The .NET exception class a 1.0.7 Core member would have thrown, with its message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// `System.IO.IOException`.
    Io(String),
    /// `System.IO.InvalidDataException`.
    InvalidData(String),
    /// `System.InvalidOperationException`.
    InvalidOperation(String),
    /// `System.ArgumentException` (and subclasses).
    Argument(String),
    /// `System.FormatException`.
    Format(String),
    /// `System.Text.Json.JsonException`.
    Json(String),
    /// `System.Security.Cryptography.CryptographicException`.
    Cryptographic(String),
    /// `System.UnauthorizedAccessException`.
    UnauthorizedAccess(String),
    /// `System.IO.FileNotFoundException`.
    FileNotFound(String),
    /// `System.OperationCanceledException` (token cancelled).
    OperationCanceled,
    /// `System.ObjectDisposedException`.
    ObjectDisposed(String),
    /// `System.Collections.Generic.KeyNotFoundException`.
    KeyNotFound(String),
    /// `System.OverflowException`.
    Overflow(String),
    /// `System.TimeoutException`.
    Timeout(String),
}

impl Error {
    pub fn message(&self) -> &str {
        match self {
            Error::Io(m)
            | Error::InvalidData(m)
            | Error::InvalidOperation(m)
            | Error::Argument(m)
            | Error::Format(m)
            | Error::Json(m)
            | Error::Cryptographic(m)
            | Error::UnauthorizedAccess(m)
            | Error::FileNotFound(m)
            | Error::ObjectDisposed(m)
            | Error::KeyNotFound(m)
            | Error::Overflow(m)
            | Error::Timeout(m) => m,
            Error::OperationCanceled => "The operation was canceled.",
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Error::Io(message.into())
    }

    pub fn invalid_data(message: impl Into<String>) -> Self {
        Error::InvalidData(message.into())
    }

    pub fn invalid_operation(message: impl Into<String>) -> Self {
        Error::InvalidOperation(message.into())
    }

    pub fn argument(message: impl Into<String>) -> Self {
        Error::Argument(message.into())
    }

    /// `checked(...)` arithmetic failure.
    pub fn overflow() -> Self {
        Error::Overflow("Arithmetic operation resulted in an overflow.".into())
    }

}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => Error::FileNotFound(error.to_string()),
            std::io::ErrorKind::PermissionDenied => Error::UnauthorizedAccess(error.to_string()),
            _ => Error::Io(error.to_string()),
        }
    }
}

impl From<crate::element::ElementError> for Error {
    fn from(error: crate::element::ElementError) -> Self {
        use crate::element::ElementError as E;
        match error {
            E::InvalidOperation(m) => Error::InvalidOperation(m),
            E::KeyNotFound(m) => Error::KeyNotFound(m),
            E::Format(m) => Error::Format(m),
        }
    }
}

impl From<crate::element::ParseError> for Error {
    fn from(error: crate::element::ParseError) -> Self {
        Error::Json(error.0)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// `CancellationToken.ThrowIfCancellationRequested()`.
pub fn throw_if_cancelled(token: &tokio_util::sync::CancellationToken) -> Result<()> {
    if token.is_cancelled() {
        Err(Error::OperationCanceled)
    } else {
        Ok(())
    }
}
