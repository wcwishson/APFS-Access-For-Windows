//! Records of a repair that an earlier release started on an image file. Repairing is no longer
//! part of the program, but nothing may write to an image while its repair is unfinished.

use std::os::windows::fs::MetadataExt;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::net::{sha256_hex_lower, starts_with_ignore_case};

pub const PREFIX: &str = "managed-image-repair-";
const LARGEST: u64 = 256 * 1024;
const REPARSE_POINT: u32 = 0x400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    schema: i32,
    digest: String,
    payload: String,
}

/// Refuses when a repair recorded in `root` was cut off, or when a record cannot be trusted.
pub fn require_no_pending(root: Option<&str>) -> Result<()> {
    let Some(root) = root else { return Ok(()) };
    for entry in std::fs::read_dir(root).map_err(|e| crate::win::io_error_from_std(e, root))? {
        let entry = entry?;
        if !starts_with_ignore_case(&entry.file_name().to_string_lossy(), PREFIX) {
            continue;
        }
        match state(&entry.path()).as_deref() {
            Some("offered" | "repaired" | "refused" | "expired") => {}
            Some("applying" | "recovery-required") => {
                return Err(Error::io("ImageRepairAcceptedLineageRequiresReconciliation"));
            }
            _ => return Err(Error::InvalidData("ImageRepairIncompleteIntentPreserved".into())),
        }
    }
    Ok(())
}

fn state(path: &std::path::Path) -> Option<String> {
    let about = std::fs::symlink_metadata(path).ok()?;
    let is_plain = about.is_file() && about.file_attributes() & REPARSE_POINT == 0 && about.len() <= LARGEST;
    if !is_plain || path.extension()? != "json" {
        return None;
    }
    let frame: Frame = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if frame.schema != 1 || frame.digest != sha256_hex_lower(&frame.payload) {
        return None;
    }
    let record: serde_json::Value = serde_json::from_str(&frame.payload).ok()?;
    record["state"].as_str().map(str::to_string)
}
