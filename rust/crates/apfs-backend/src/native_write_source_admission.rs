//! The discovery-time hint that a write source is a
//! verified local image file (or an allow-listed raw pilot drive). MetadataStore still proves
//! source identity and native feature admission on the handles the transaction actually uses.

use std::os::windows::io::AsHandle;

use apfs_model::options::ServiceHostOptions;
use apfs_win::files::{
    create_file, file_basic_info, file_id_info, file_standard_info, file_type, final_path_name_with_length,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_TYPE_DISK, OPEN_EXISTING,
    VOLUME_NAME_GUID,
};

const SHARE_READ_WRITE_DELETE: u32 = 7;
const ATTRIBUTE_READ_ONLY: u32 = 0x1;
const ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ATTRIBUTE_DEVICE: u32 = 0x40;
const ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// The `StringBuilder(512)` first attempt and the 32768 retry ceiling.
const FINAL_PATH_FIRST_CAPACITY: u32 = 512;
const FINAL_PATH_RETRY_LIMIT: u32 = 32768;

pub const UNVERIFIED_SOURCE: &str =
    "Native writes in this build require a verified local image file. Physical-device write validation is not complete.";
pub const READ_ONLY_IMAGE: &str =
    "The image file is read only. Native writes are unavailable while its read-only attribute is set.";

/// `GetBlockReason(source, options)`: `None` when the source may be offered for native writes.
pub fn get_block_reason(source: &str, options: Option<&ServiceHostOptions>) -> Option<String> {
    // Raw-physical pilot spelling admits at the spelling layer only when raw-physical writes are
    // explicitly enabled and the exact device is allow-listed; the opened handle must then prove a
    // real disk device. This never authorizes a write by itself.
    if is_raw_physical_drive_spelling(source) {
        if !is_admitted_raw_drive_spelling(source, options) {
            return Some(UNVERIFIED_SOURCE.into());
        }
        let Ok(handle) =
            create_file(source, FILE_READ_ATTRIBUTES, SHARE_READ_WRITE_DELETE, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS)
        else {
            return Some(UNVERIFIED_SOURCE.into());
        };
        return (file_type(handle.as_handle()) != FILE_TYPE_DISK).then(|| UNVERIFIED_SOURCE.into());
    }
    image_block_reason(source)
}

pub fn is_admitted_raw_drive_spelling(source: &str, options: Option<&ServiceHostOptions>) -> bool {
    let Some(options) = options else { return false };
    is_raw_physical_drive_spelling(source)
        && options.native_write_allow_raw_physical_devices
        && (options.native_write_hardware_pilot_device_allow_list.is_empty() || is_allow_listed_raw_drive(source, Some(options)))
}

/// `IsAllowListedRawDrive(source, options)`: pure spelling plus allow-list match (no handle).
/// Both `\\.\` and `\\?\` spellings are canonicalized to `\\.\` before comparing.
pub fn is_allow_listed_raw_drive(source: &str, options: Option<&ServiceHostOptions>) -> bool {
    let Some(options) = options else { return false };
    if !is_raw_physical_drive_spelling(source)
        || !options.native_write_allow_raw_physical_devices
        || options.native_write_hardware_pilot_device_allow_list.is_empty()
    {
        return false;
    }
    let device = canonicalize_raw_drive_spelling(source);
    options.native_write_hardware_pilot_device_allow_list.iter().any(|entry| {
        let entry = canonicalize_raw_drive_spelling(entry);
        let token = entry.trim();
        !token.is_empty() && token.eq_ignore_ascii_case(&device)
    })
}

pub fn canonicalize_raw_drive_spelling(source: &str) -> String {
    match source.strip_prefix(r"\\?\") {
        Some(rest) => format!(r"\\.\{rest}"),
        None => source.to_string(),
    }
}

/// `IsRawPhysicalDriveSpelling(source)`: `\\.\PhysicalDriveN` or `\\?\PhysicalDriveN`, N all ASCII
/// digits.
pub fn is_raw_physical_drive_spelling(source: &str) -> bool {
    const PREFIX: &str = r"\\.\PhysicalDrive";
    let path = canonicalize_raw_drive_spelling(source);
    if path.len() < PREFIX.len() || !path.is_char_boundary(PREFIX.len()) || !path[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return false;
    }
    let tail = &path[PREFIX.len()..];
    !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())
}

fn image_block_reason(source: &str) -> Option<String> {
    // Avoid connecting to named pipes or other device endpoints during discovery. This spelling
    // check only refuses; the opened handle must prove admission.
    let local = source.strip_prefix(r"\\?\").unwrap_or(source);
    let bytes = local.as_bytes();
    if local.chars().count() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return Some(UNVERIFIED_SOURCE.into());
    }
    let unverified = || Some(UNVERIFIED_SOURCE.to_string());
    let Ok(handle) = create_file(
        source,
        FILE_READ_ATTRIBUTES,
        SHARE_READ_WRITE_DELETE,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    ) else {
        return unverified();
    };
    let h = handle.as_handle();
    if file_type(h) != FILE_TYPE_DISK {
        return unverified();
    }
    let Ok(standard) = file_standard_info(h) else { return unverified() };
    if standard.directory != 0 || standard.delete_pending != 0 || standard.number_of_links == 0 {
        return unverified();
    }
    let Ok(basic) = file_basic_info(h) else { return unverified() };
    if basic.file_attributes & (ATTRIBUTE_DIRECTORY | ATTRIBUTE_DEVICE | ATTRIBUTE_REPARSE_POINT) != 0 || file_id_info(h).is_err() {
        return unverified();
    }

    let mut capacity = FINAL_PATH_FIRST_CAPACITY;
    let (mut length, mut resolved) = final_path_name_with_length(h, VOLUME_NAME_GUID, capacity);
    if length >= capacity && length < FINAL_PATH_RETRY_LIMIT {
        capacity = length + 1;
        (length, resolved) = final_path_name_with_length(h, VOLUME_NAME_GUID, capacity);
    }
    if length == 0 || length >= capacity {
        return unverified();
    }
    const VOLUME_PREFIX: &str = r"\\?\Volume{";
    let starts = resolved.len() >= VOLUME_PREFIX.len()
        && resolved.is_char_boundary(VOLUME_PREFIX.len())
        && resolved[..VOLUME_PREFIX.len()].eq_ignore_ascii_case(VOLUME_PREFIX);
    let Some(volume_end) = resolved.find(r"}\") else { return unverified() };
    if !starts || volume_end + 2 >= resolved.len() || resolved[volume_end + 2..].contains(':') {
        return unverified();
    }
    (basic.file_attributes & ATTRIBUTE_READ_ONLY != 0).then(|| READ_ONLY_IMAGE.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pilot(allow: &[&str]) -> ServiceHostOptions {
        ServiceHostOptions {
            native_write_allow_raw_physical_devices: true,
            native_write_hardware_pilot_device_allow_list: allow.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn raw_drive_spellings_are_recognized_in_both_forms() {
        assert!(is_raw_physical_drive_spelling(r"\\.\PhysicalDrive2"));
        assert!(is_raw_physical_drive_spelling(r"\\?\physicaldrive12"));
        assert!(!is_raw_physical_drive_spelling(r"\\.\PhysicalDrive"));
        assert!(!is_raw_physical_drive_spelling(r"\\.\PhysicalDrive2x"));
        assert!(!is_raw_physical_drive_spelling(r"D:\x.img"));
    }

    #[test]
    fn the_pilot_allow_list_matches_either_spelling() {
        let options = pilot(&[r"\\?\PhysicalDrive2"]);
        assert!(is_allow_listed_raw_drive(r"\\.\physicaldrive2", Some(&options)));
        assert!(!is_allow_listed_raw_drive(r"\\.\PhysicalDrive3", Some(&options)));
        assert!(is_admitted_raw_drive_spelling(r"\\.\PhysicalDrive7", Some(&pilot(&[]))));
        assert!(!is_admitted_raw_drive_spelling(r"\\.\PhysicalDrive2", Some(&ServiceHostOptions::default())));
        assert!(!is_admitted_raw_drive_spelling(r"\\.\PhysicalDrive2", None));
    }

    #[test]
    fn unadmitted_raw_drives_and_non_local_spellings_are_refused_without_opening() {
        assert_eq!(get_block_reason(r"\\.\PhysicalDrive2", None).as_deref(), Some(UNVERIFIED_SOURCE));
        assert_eq!(get_block_reason(r"\\.\pipe\x", None).as_deref(), Some(UNVERIFIED_SOURCE));
        assert_eq!(get_block_reason("relative.img", None).as_deref(), Some(UNVERIFIED_SOURCE));
    }

    #[test]
    fn a_local_image_file_is_admitted_and_a_read_only_one_is_explained() {
        let dir = std::env::temp_dir().join(format!("apfs-src-adm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("a.img");
        std::fs::write(&image, [0u8; 16]).unwrap();
        let path = image.to_string_lossy().to_string();
        assert_eq!(get_block_reason(&path, None), None);
        let mut permissions = std::fs::metadata(&image).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&image, permissions.clone()).unwrap();
        assert_eq!(get_block_reason(&path, None).as_deref(), Some(READ_ONLY_IMAGE));
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&image, permissions).unwrap();
        assert_eq!(get_block_reason(&dir.to_string_lossy(), None).as_deref(), Some(UNVERIFIED_SOURCE));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
