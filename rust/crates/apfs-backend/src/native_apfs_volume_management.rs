//! The store-root and
//! source-identity validators the recovery storage and ownership ports need.

use std::os::windows::io::{AsHandle, BorrowedHandle};

use apfs_model::volume_topology::{self, MAXIMUM_IMAGE_BYTES};
use apfs_win::dotnet::{
    directory_info_parent, drive_type_of_path, file_system_info_attributes, get_full_path, DRIVE_REMOTE,
    FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};

use crate::error::{Error, Result};

pub const JOURNAL_ROOT_SYNTAX: &str = "Use an absolute local journal root without device, UNC, ADS, or alias syntax.";
pub const JOURNAL_ROOT_MISSING: &str = "The journal root directory must exist.";
pub const REPARSE_ROOTS: &str = "Reparse management roots are not supported.";
pub const NETWORK_ROOTS: &str = "Management roots must be local.";
pub const EXACT_LOCAL_FILE: &str = "Image must be an exact local file.";
pub const IMAGE_IDENTITY_UNAVAILABLE: &str = "VolumeManagementImageIdentityUnavailable";
pub const BOUNDED_IMAGE_SIZE_EXCEEDED: &str = "VolumeManagementBoundedImageSizeExceeded";

fn require(ok: bool, why: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::invalid_data(why))
    }
}

/// `ValidateJournalRoot(root)`: an absolute `X:\...` local path with ordinary segments that names
/// an existing directory. Both failures are `ArgumentException`s.
pub fn validate_journal_root(root: &str) -> Result<()> {
    let bytes = root.as_bytes();
    let syntax_ok = apfs_model::net::utf16_len(root) >= 4
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
        && !root[2..].contains(':')
        && !root.contains('\0')
        && apfs_win::dotnet::is_path_fully_qualified(root)
        && !root[3..]
            .split(['\\', '/'])
            .any(|p| p.is_empty() || p == "." || p == ".." || p.ends_with(' ') || p.ends_with('.'));
    if !syntax_ok {
        return Err(Error::argument(JOURNAL_ROOT_SYNTAX));
    }
    if !apfs_win::dotnet::directory_exists(root) {
        return Err(Error::argument(JOURNAL_ROOT_MISSING));
    }
    Ok(())
}

/// `ValidateStoreRoot(path)`: a valid journal root with no reparse point on it or any ancestor,
/// on a drive that is not a network drive.
pub fn validate_store_root(path: &str) -> Result<()> {
    validate_journal_root(path)?;
    let mut directory = Some(get_full_path(path)?);
    while let Some(current) = directory {
        if file_system_info_attributes(&current)? & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::io(REPARSE_ROOTS));
        }
        directory = directory_info_parent(&current);
    }
    if drive_type_of_path(path)? == DRIVE_REMOTE {
        return Err(Error::io(NETWORK_ROOTS));
    }
    Ok(())
}

/// The folder for recovery files is there and safe to use, and no repair of an earlier release
/// was cut off.
pub fn require_clear_root(root: Option<&str>) -> Result<()> {
    let root = root.ok_or_else(|| Error::io("A folder for recovery files is needed before anything is changed."))?;
    validate_store_root(root)?;
    Ok(apfs_model::image_repair::require_no_pending(Some(root))?)
}

/// `SourceIdentity(image, offset, bounded)`: opens the validated local file (read, share
/// read/write) and returns [`source_identity_handle`].
pub fn source_identity(image: &str, offset: &str, bounded: bool) -> Result<String> {
    require(volume_topology::local_path(Some(image)) && volume_topology::number(Some(offset), true), EXACT_LOCAL_FILE)?;
    apfs_win::paths::validate_local_file(image)?;
    let handle = apfs_win::dotnet::open_handle(image, apfs_win::dotnet::GENERIC_READ, 1 | 2, 0)?;
    source_identity_handle(handle.as_handle(), image, offset, bounded)
}

/// `SourceIdentity(handle, image, offset, bounded)`: `x16(volume serial) + hex(file id) +
/// x16(offset) + x16(size)` for a single-link regular file whose size exceeds the offset (and,
/// when bounded, whose window is at most 256 MiB).
pub fn source_identity_handle(handle: BorrowedHandle<'_>, image: &str, offset: &str, bounded: bool) -> Result<String> {
    require(volume_topology::local_path(Some(image)) && volume_topology::number(Some(offset), true), EXACT_LOCAL_FILE)?;
    apfs_win::paths::validate_identity(handle, image)?;
    let id = apfs_win::files::file_id_info(handle);
    let info = apfs_win::files::file_information(handle);
    let (Ok(id), Ok(info)) = (id, info) else {
        return Err(Error::io(IMAGE_IDENTITY_UNAVAILABLE));
    };
    if info.number_of_links != 1
        || info.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE | FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(Error::io(IMAGE_IDENTITY_UNAVAILABLE));
    }
    let size = info.file_size;
    let start: u64 = offset.parse().map_err(|_| Error::invalid_data(EXACT_LOCAL_FILE))?;
    require(size > start && (!bounded || size - start <= MAXIMUM_IMAGE_BYTES), BOUNDED_IMAGE_SIZE_EXCEEDED)?;
    Ok(format!("{:016x}{}{:016x}{:016x}", id.volume_serial_number, id.file_id_hex_lower(), start, size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn source_identity_binds_file_id_offset_and_size() {
        let temp = TempDir::new("source-identity");
        let image = temp.join("image.apfs");
        std::fs::write(&image, vec![0u8; 8192]).unwrap();
        let identity = source_identity(&image, "0", true).unwrap();
        assert_eq!(identity.len(), 80);
        assert!(identity.ends_with("00000000000000000000000000002000"));
        assert_eq!(&source_identity(&image, "4096", true).unwrap()[..48], &identity[..48]);
        assert_eq!(source_identity(&image, "8192", true).unwrap_err().message(), BOUNDED_IMAGE_SIZE_EXCEEDED);
        assert_eq!(source_identity("relative.apfs", "0", true).unwrap_err().message(), EXACT_LOCAL_FILE);
        assert_eq!(source_identity(&image, "01", true).unwrap_err().message(), EXACT_LOCAL_FILE);
        require_clear_root(Some(temp.path())).unwrap();
        assert!(require_clear_root(None).is_err());
        // What an unfinished repair of an earlier release left behind.
        std::fs::write(temp.join("managed-image-repair-1.json"), "{").unwrap();
        assert!(require_clear_root(Some(temp.path())).is_err());
    }

    #[test]
    fn journal_root_syntax() {
        for bad in ["", "C:", r"C:\", r"\\server\share\x", r"C:\a\..\b", r"C:\a.\b", r"C:\a \b", r"C:\a\\b", r"C:\a:b", "1:\\ab"] {
            assert_eq!(validate_journal_root(bad).unwrap_err().message(), JOURNAL_ROOT_SYNTAX, "{bad}");
        }
        assert_eq!(
            validate_journal_root(r"C:\definitely-not-a-real-apfs-dir-0b8c").unwrap_err().message(),
            JOURNAL_ROOT_MISSING
        );
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        validate_journal_root(&windows).unwrap();
    }
}
