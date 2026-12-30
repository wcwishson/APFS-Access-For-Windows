//! UTF-16 helpers.

/// NUL-terminated UTF-16 copy of `text` (what P/Invoke marshals for a `string` argument).
pub fn to_wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 units of `text` without a terminator.
pub(crate) fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// Converts UTF-16 from Windows into a Rust string; unpaired surrogates become U+FFFD.
pub(crate) fn from_wide(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

/// Units up to (not including) the first NUL.
pub(crate) fn until_nul(units: &[u16]) -> &[u16] {
    match units.iter().position(|unit| *unit == 0) {
        Some(end) => &units[..end],
        None => units,
    }
}
