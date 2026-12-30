//! The tray's "quit requested" marker file.

use crate::net::{is_null_or_white_space, path_combine, Guid};
use crate::time;
use apfs_json::NetDateTime;

const MARKER_FILE_NAME: &str = "quit-requested";

pub fn resolve_marker_path() -> String {
    let runtime_root = std::env::var("APFSACCESS_RUNTIME_ROOT").ok();
    let base_root = match runtime_root {
        Some(root) if !is_null_or_white_space(Some(&root)) => root,
        _ => path_combine(&[&crate::win::known_folder_local_app_data(), "ApfsAccess"]),
    };
    path_combine(&[&base_root, "temp", "ApfsAccess", MARKER_FILE_NAME])
}

pub fn write_marker(timestamp_utc: NetDateTime, marker_path: Option<&str>) -> bool {
    let write = || -> crate::Result<()> {
        let path = marker_path.map(str::to_string).unwrap_or_else(resolve_marker_path);
        if let Some(directory) = crate::net::get_directory_name(&path) {
            if !is_null_or_white_space(Some(&directory)) {
                std::fs::create_dir_all(&directory)?;
            }
        }
        let temp_path = format!("{path}.{}.tmp", Guid::new_v4().to_n());
        std::fs::write(&temp_path, time::format_round_trip(timestamp_utc))?;
        crate::win::move_file_replace(&temp_path, &path)
    };
    write().is_ok()
}
