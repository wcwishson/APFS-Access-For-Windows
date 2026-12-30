//! The host lifetime lease file and the startup gate.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

use windows_sys::core::GUID;
use windows_sys::Win32::System::Com::CoCreateGuid;

use crate::dotnet::{combine, get_directory_name};
use crate::error::BoxError;
use crate::launch::StartupGate;
use crate::ordinal::is_white_space_only;

/// `FileOptions.DeleteOnClose`.
const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

/// `ArgumentException.ThrowIfNullOrWhiteSpace(filePath)`.
pub const FILE_PATH_BLANK: &str =
    "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'filePath')";
/// `ArgumentException.ThrowIfNullOrWhiteSpace(directory)`.
pub const DIRECTORY_BLANK: &str =
    "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'directory')";
/// `ObjectDisposedException.ThrowIf(_disposed, this)` in `HostStartupGate.Authorize`.
pub const STARTUP_GATE_DISPOSED: &str =
    "Cannot access a disposed object.\nObject name: 'ApfsAccess.Backend.Native.HostStartupGate'.";

/// Errors from creating a sentinel or gate.
#[derive(Debug)]
pub enum SentinelError {
    /// `ArgumentException` for a blank path.
    Argument(&'static str),
    /// File-system failure.
    Io(std::io::Error),
}

impl std::fmt::Display for SentinelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Argument(message) => f.write_str(message),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SentinelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Argument(_) => None,
        }
    }
}

impl From<std::io::Error> for SentinelError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// `ObjectDisposedException` from an authorization after `Dispose`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectDisposedError(pub &'static str);

impl std::fmt::Display for ObjectDisposedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ObjectDisposedError {}

/// `Guid.NewGuid().ToString("N")` (CoCreateGuid, 32 lowercase hex digits).
pub fn new_guid_n() -> String {
    let mut guid = GUID { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
    // SAFETY: `guid` is a writable GUID; CoCreateGuid needs no COM initialization.
    let result = unsafe { CoCreateGuid(&mut guid) };
    assert!(result >= 0, "CoCreateGuid failed with HRESULT {result:#x}");
    let mut text = format!("{:08x}{:04x}{:04x}", guid.data1, guid.data2, guid.data3);
    for byte in guid.data4 {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// `HostLifetimeSentinel`: a `CreateNew` file shared read/write/delete and deleted on close.
/// The host polls for it; dropping the sentinel (or this process ending) removes it.
#[derive(Debug)]
pub struct HostLifetimeSentinel {
    lease: Mutex<Option<File>>,
}

impl HostLifetimeSentinel {
    pub fn create(file_path: &str) -> Result<Self, SentinelError> {
        if is_white_space_only(file_path) {
            return Err(SentinelError::Argument(FILE_PATH_BLANK));
        }
        if let Some(parent) = get_directory_name(file_path).filter(|parent| !parent.is_empty()) {
            std::fs::create_dir_all(PathBuf::from(parent))?;
        }
        let mut lease = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(7)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(file_path)?;
        lease.write_all(b"alive")?;
        lease.flush()?;
        Ok(Self { lease: Mutex::new(Some(lease)) })
    }

    /// `Dispose()`: closes the lease (the file disappears).
    pub fn dispose(&self) {
        let lease = self.lease.lock().unwrap_or_else(|poison| poison.into_inner()).take();
        drop(lease);
    }
}

#[derive(Debug, Default)]
struct GateState {
    authorized: bool,
    disposed: bool,
}

/// `HostStartupGate`: a `startup_{guid}.gate` file holding `pending` until the guarded launch
/// authorizes it by writing the token; disposing an unauthorized gate deletes the file.
#[derive(Debug)]
pub struct HostStartupGate {
    file_path: String,
    authorization_token: String,
    state: Mutex<GateState>,
}

impl HostStartupGate {
    pub fn create(directory: &str) -> Result<Self, SentinelError> {
        if is_white_space_only(directory) {
            return Err(SentinelError::Argument(DIRECTORY_BLANK));
        }
        std::fs::create_dir_all(directory)?;
        let file_path = combine(directory, &format!("startup_{}.gate", new_guid_n()));
        let authorization_token = new_guid_n();
        std::fs::write(&file_path, b"pending")?;
        Ok(Self { file_path, authorization_token, state: Mutex::new(GateState::default()) })
    }

    pub fn file_path(&self) -> &str {
        &self.file_path
    }

    pub fn authorization_token(&self) -> &str {
        &self.authorization_token
    }

    /// `Authorize()`: writes the token once; fails after `Dispose`.
    pub fn authorize(&self) -> Result<(), BoxError> {
        let mut state = self.state.lock().unwrap_or_else(|poison| poison.into_inner());
        if state.disposed {
            return Err(Box::new(ObjectDisposedError(STARTUP_GATE_DISPOSED)));
        }
        if state.authorized {
            return Ok(());
        }
        std::fs::write(&self.file_path, self.authorization_token.as_bytes())?;
        state.authorized = true;
        Ok(())
    }

    /// `Dispose()`: an unauthorized gate file is deleted (errors ignored).
    pub fn dispose(&self) {
        let mut state = self.state.lock().unwrap_or_else(|poison| poison.into_inner());
        if state.disposed {
            return;
        }
        state.disposed = true;
        if state.authorized {
            return;
        }
        let _ = std::fs::remove_file(&self.file_path);
    }
}

impl Drop for HostStartupGate {
    fn drop(&mut self) {
        self.dispose();
    }
}

impl StartupGate for HostStartupGate {
    fn authorize(&self) -> Result<(), BoxError> {
        HostStartupGate::authorize(self)
    }
}
