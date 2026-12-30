//! Local-path hygiene (spec 6.4):
//! - [`validate_local_path`] = `NativeSnapshotBrowseLaunch.ValidateLocalPath`
//! - [`validate_local_file`] = `NativeApfsSnapshotReader.ValidateLocalFile`
//! - [`validate_identity`] = `NativeApfsSnapshotReader.ValidateIdentity`
//!
//! These two validators used .NET file APIs, so
//! they are built on [`crate::dotnet`]. Strict UTF-8 encodability
//! (`new UTF8Encoding(false, true).GetBytes(path)`) holds for every `&str` by construction.

use std::fmt;
use std::os::windows::io::{AsHandle, BorrowedHandle};

use crate::dotnet::{
    directory_exists, drive_type_of_path, file_exists, file_info_directory_chain, file_system_info_attributes,
    get_attributes, get_directory_name, get_full_path, is_path_fully_qualified, open_handle, PathApiError,
    DRIVE_REMOTE, FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_READ,
    GENERIC_READ,
};
use crate::files::{final_path_name, FINAL_PATH_CAPACITY};
use crate::ordinal::equals_ignore_case;

pub const LOCAL_PATH_SYNTAX: &str = "Use an absolute ordinary local path without aliases or streams.";
pub const LOCAL_PATH_REPARSE: &str = "Snapshot session and copy-out paths cannot contain reparse points.";
pub const LOCAL_FILE_SYNTAX: &str =
    "Use an absolute regular local image path without device, UNC, ADS, or alias syntax.";
pub const LOCAL_FILE_NOT_REGULAR: &str = "The image must be an existing regular local file.";
pub const LOCAL_FILE_REPARSE: &str = "Reparse paths are not supported for snapshot inventory.";
pub const LOCAL_FILE_NETWORK: &str = "Network images are not supported.";
pub const IDENTITY_UNAVAILABLE: &str = "Cannot establish the image's local file identity.";
pub const IDENTITY_ALIAS: &str = "Use the resolved local file path, without short-name or reparse aliases.";

/// Failure of a path validator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathValidationError {
    /// `ArgumentException(message)`.
    Argument(&'static str),
    /// `IOException(message)`.
    Io(&'static str),
    /// An exception from an underlying .NET API (`Path.GetFullPath`, `File.GetAttributes`,
    /// `FileSystemInfo.Attributes`, `File.OpenHandle`, `new DriveInfo`).
    Api(PathApiError),
}

impl fmt::Display for PathValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Argument(message) | Self::Io(message) => f.write_str(message),
            Self::Api(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PathValidationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Api(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PathApiError> for PathValidationError {
    fn from(error: PathApiError) -> Self {
        Self::Api(error)
    }
}

/// The shared spelling rule: `X:\` or `X:/` drive-letter root, at least one more character,
/// no `:` after the root, no NUL, and no empty, `.`, `..`, or space/dot-terminated segment.
fn has_local_drive_spelling(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    if path[2..].contains(':') || path.contains('\0') {
        return false;
    }
    !path[3..]
        .split(['\\', '/'])
        .any(|segment| segment.is_empty() || segment == "." || segment == ".." || segment.ends_with(' ') || segment.ends_with('.'))
}

/// `NativeSnapshotBrowseLaunch.ValidateLocalPath(path)`: returns `Path.GetFullPath(path)`.
pub fn validate_local_path(path: &str) -> Result<String, PathValidationError> {
    if !has_local_drive_spelling(path) {
        return Err(PathValidationError::Argument(LOCAL_PATH_SYNTAX));
    }
    let full = get_full_path(path)?;
    let mut current = Some(full.clone());
    while let Some(candidate) = current {
        if (directory_exists(&candidate) || file_exists(&candidate))
            && get_attributes(&candidate)? & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(PathValidationError::Argument(LOCAL_PATH_REPARSE));
        }
        current = get_directory_name(&candidate);
    }
    Ok(full)
}

pub fn validate_local_file(path: &str) -> Result<(), PathValidationError> {
    if !has_local_drive_spelling(path) || !is_path_fully_qualified(path) {
        return Err(PathValidationError::Argument(LOCAL_FILE_SYNTAX));
    }
    if !file_exists(path)
        || get_attributes(path)? & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(PathValidationError::Argument(LOCAL_FILE_NOT_REGULAR));
    }
    for directory in file_info_directory_chain(path)? {
        if file_system_info_attributes(&directory)? & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PathValidationError::Argument(LOCAL_FILE_REPARSE));
        }
    }
    if drive_type_of_path(path)? == DRIVE_REMOTE {
        return Err(PathValidationError::Argument(LOCAL_FILE_NETWORK));
    }
    let handle = open_handle(path, GENERIC_READ, FILE_SHARE_READ, 0)?;
    validate_identity(handle.as_handle(), path)
}

/// `NativeApfsSnapshotReader.ValidateIdentity(handle, path)`: the handle's final path must be
/// `\\?\` + `Path.GetFullPath(path)` (OrdinalIgnoreCase), so short-name, junction and
/// other aliases are refused.
pub fn validate_identity(handle: BorrowedHandle<'_>, path: &str) -> Result<(), PathValidationError> {
    let Some(resolved) = final_path_name(handle, 0, FINAL_PATH_CAPACITY) else {
        return Err(PathValidationError::Io(IDENTITY_UNAVAILABLE));
    };
    let expected = format!("\\\\?\\{}", get_full_path(path)?);
    if !equals_ignore_case(&resolved, &expected) {
        return Err(PathValidationError::Argument(IDENTITY_ALIAS));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spelling_rule_matches_the_csharp_predicate() {
        for good in ["C:\\a", "c:/a/b", "Z:\\dir\\file.img", "C:\\a b\\c"] {
            assert!(has_local_drive_spelling(good), "{good}");
        }
        for bad in [
            "", "C:\\", "C:a\\b", "1:\\a", "\\\\?\\C:\\a", "\\\\server\\share\\a", "C:\\a:b", "C:\\a\\",
            "C:\\a\\\\b", "C:\\.\\a", "C:\\a\\..\\b", "C:\\a \\b", "C:\\a.\\b", "C:\\a\0b", "C:\\a\\b.",
        ] {
            assert!(!has_local_drive_spelling(bad), "{bad:?}");
        }
    }
}
