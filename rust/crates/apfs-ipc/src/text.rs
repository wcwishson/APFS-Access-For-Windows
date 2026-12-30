//! `StringComparison.OrdinalIgnoreCase` (see apfs-win), used for every case-insensitive member
//! name and path comparison in this crate.

pub use apfs_win::ordinal::{cmp_ignore_case, equals_ignore_case as eq_ic, starts_with_ignore_case};

/// A key equal for two names exactly when [`eq_ic`] says so (`StringComparer.OrdinalIgnoreCase`
/// as a hash-set comparer).
pub fn ordinal_key(name: &str) -> String {
    name.chars().map(apfs_win::ordinal::fold).collect()
}

/// `string.IsNullOrWhiteSpace`.
pub fn is_blank(value: Option<&str>) -> bool {
    apfs_model::net::is_null_or_white_space(value)
}
