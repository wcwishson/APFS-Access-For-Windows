//! The spelling of numbers, UUIDs and image paths in volume records.

use crate::net::{is_ascii_hex_lower, parse_canonical_u64};
use crate::verify_scope;

pub const MAXIMUM_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

/// `VolumeTopologyProfile.Number`: canonical decimal u64 (nonzero unless `zero`).
pub fn number(text: Option<&str>, zero: bool) -> bool {
    matches!(text.and_then(parse_canonical_u64), Some(v) if zero || v != 0)
}

/// `VolumeTopologyProfile.Uuid`: 32 lowercase hex chars, not all zero.
pub fn uuid(text: Option<&str>) -> bool {
    matches!(text, Some(t) if t.chars().count() == 32 && t.chars().all(is_ascii_hex_lower) && t.chars().any(|c| c != '0'))
}

pub fn local_path(path: Option<&str>) -> bool {
    path.is_some_and(verify_scope::is_local_image_path)
}
