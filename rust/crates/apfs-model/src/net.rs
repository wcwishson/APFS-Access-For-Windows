//! .NET base-library semantics the Core contracts depend on: System.Guid parsing and layouts,
//! integer parsing styles, ordinal (UTF-16) comparison, OrdinalIgnoreCase, char classes,
//! invariant casing, TimeSpan text and hex/SHA-256 helpers.

use apfs_win::ordinal::{fold, lower, upper};
pub use apfs_win::ordinal::{contains_ignore_case, equals_ignore_case as eq_ignore_case, starts_with_ignore_case};
use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;

// ---------------------------------------------------------------------------------------------
// System.Guid
// ---------------------------------------------------------------------------------------------

/// A System.Guid. `bytes` hold the value in the order its "D" text reads (big-endian fields).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Guid {
    bytes: [u8; 16],
}

impl Guid {
    /// `Guid.ToByteArray()` / `TryWriteBytes` layout: the first three fields little-endian.
    pub fn to_bytes_le(self) -> [u8; 16] {
        let b = self.bytes;
        [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]
    }

    /// `new Guid(byte[])` (little-endian first three fields).
    pub fn from_bytes_le(b: [u8; 16]) -> Self {
        Guid { bytes: [b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]] }
    }

    /// `Guid.NewGuid()` (version 4, RFC 4122 variant).
    pub fn new_v4() -> Self {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("system random generator");
        bytes[6] = (bytes[6] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Guid { bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.bytes == [0; 16]
    }

    /// `ToString("N")`.
    pub fn to_n(&self) -> String {
        hex_lower(&self.bytes)
    }

    /// `ToString("D")` / `ToString()`.
    pub fn to_d(&self) -> String {
        let n = self.to_n();
        format!("{}-{}-{}-{}-{}", &n[0..8], &n[8..12], &n[12..16], &n[16..20], &n[20..32])
    }

    /// `Guid.TryParse`: trims white space, then picks the D, N, B, P or X format by shape.
    pub fn try_parse(text: &str) -> Option<Guid> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let trimmed = trim_utf16_whitespace(&units);
        if trimmed.is_empty() {
            return None;
        }
        let contains_dash = trimmed.contains(&(b'-' as u16));
        match trimmed[0] {
            0x28 => parse_exact_p(trimmed),
            0x7B => {
                if contains_dash {
                    parse_exact_b(trimmed)
                } else {
                    parse_exact_x(trimmed)
                }
            }
            _ => {
                if contains_dash {
                    parse_exact_d(trimmed)
                } else {
                    parse_exact_n(trimmed)
                }
            }
        }
    }

    /// `Guid.TryParseExact(text, "D")`.
    pub fn try_parse_exact_d(text: &str) -> Option<Guid> {
        let units: Vec<u16> = text.encode_utf16().collect();
        parse_exact_d(&units)
    }

    /// `Utf8Parser.TryParse(.., 'D')` as used by `Utf8JsonReader.TryGetGuid`: 36 chars, plain hex.
    pub fn try_parse_json(text: &str) -> Option<Guid> {
        let units: Vec<u16> = text.encode_utf16().collect();
        if units.len() != 36 || units[8] != 0x2D || units[13] != 0x2D || units[18] != 0x2D || units[23] != 0x2D {
            return None;
        }
        let hex: Vec<u16> =
            units.iter().enumerate().filter(|(i, _)| !matches!(i, 8 | 13 | 18 | 23)).map(|(_, u)| *u).collect();
        Some(Guid { bytes: decode_hex_bytes(&hex)?.try_into().ok()? })
    }

    /// `Guid.TryParseExact(text, "N")`.
    pub fn try_parse_exact_n(text: &str) -> Option<Guid> {
        let units: Vec<u16> = text.encode_utf16().collect();
        parse_exact_n(&units)
    }

    /// `Guid.Parse`, with the `FormatException` message .NET picks for the failing shape.
    pub fn parse(text: &str) -> crate::Result<Guid> {
        Guid::try_parse(text).ok_or_else(|| crate::Error::Format(guid_parse_failure(text).to_string()))
    }
}

const GUID_UNRECOGNIZED: &str = "Unrecognized Guid format.";
const GUID_INV_LEN: &str = "Guid should contain 32 digits with 4 dashes (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).";
const GUID_INVALID_CHAR: &str = "Guid string should only contain hexadecimal characters.";
const GUID_DASHES: &str = "Dashes are in the wrong position for GUID parsing.";

/// The failure `Guid.TryParseGuid` records for text that did not parse (D, N, B and P shapes
/// exactly; the rare X shape reports the generic message).
fn guid_parse_failure(text: &str) -> &'static str {
    let units: Vec<u16> = text.encode_utf16().collect();
    let t = trim_utf16_whitespace(&units);
    if t.is_empty() {
        return GUID_UNRECOGNIZED;
    }
    let dash = t.contains(&(b'-' as u16));
    fn d_failure(t: &[u16]) -> &'static str {
        if t.len() != 36 {
            GUID_INV_LEN
        } else if [8, 13, 18, 23].iter().any(|&i| t[i] != b'-' as u16) {
            GUID_DASHES
        } else {
            GUID_INVALID_CHAR
        }
    }
    let wrapped = |open: u8, close: u8| {
        if t.len() != 38 || t[0] != open as u16 || t[37] != close as u16 {
            GUID_INV_LEN
        } else {
            d_failure(&t[1..37])
        }
    };
    match t[0] {
        0x28 => wrapped(b'(', b')'),
        0x7B if dash => wrapped(b'{', b'}'),
        0x7B => GUID_UNRECOGNIZED,
        _ if dash => d_failure(t),
        _ if t.len() != 32 => GUID_INV_LEN,
        _ => GUID_INVALID_CHAR,
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_d())
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_d())
    }
}

/// System.Text.Json writes a Guid as its "D" string and reads the "D" format (and other
/// Guid.TryParse shapes accepted by Utf8Parser 'D' only; JsonSerializer requires "D").
impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_d())
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Guid;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a GUID string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Guid, E> {
                // Utf8JsonReader.TryGetGuid accepts the 36-character "D" layout with plain hex only.
                Guid::try_parse_json(v).ok_or_else(|| E::custom("The JSON value is not in a supported Guid format."))
            }
        }
        deserializer.deserialize_str(V)
    }
}

fn trim_utf16_whitespace(units: &[u16]) -> &[u16] {
    let mut start = 0;
    let mut end = units.len();
    while start < end && is_white_space_unit(units[start]) {
        start += 1;
    }
    while end > start && is_white_space_unit(units[end - 1]) {
        end -= 1;
    }
    &units[start..end]
}

fn hex_value(unit: u16) -> Option<u8> {
    match unit {
        0x30..=0x39 => Some((unit - 0x30) as u8),
        0x41..=0x46 => Some((unit - 0x41 + 10) as u8),
        0x61..=0x66 => Some((unit - 0x61 + 10) as u8),
        _ => None,
    }
}

fn decode_hex_bytes(units: &[u16]) -> Option<Vec<u8>> {
    if !units.len().is_multiple_of(2) {
        return None;
    }
    units.chunks(2).map(|pair| Some(hex_value(pair[0])? << 4 | hex_value(pair[1])?)).collect()
}

fn parse_exact_n(units: &[u16]) -> Option<Guid> {
    if units.len() != 32 {
        return None;
    }
    let bytes = decode_hex_bytes(units)?;
    Some(Guid { bytes: bytes.try_into().ok()? })
}

/// Guid's lenient component parser: optional '+', optional "0x", hex digits (value truncated).
fn parse_hex_component(units: &[u16], overflow: &mut bool) -> Option<u32> {
    let mut s = units;
    if !s.is_empty() {
        if s[0] == b'+' as u16 {
            s = &s[1..];
        }
        if s.len() > 1 && s[0] == b'0' as u16 && (s[1] | 0x20) == b'x' as u16 {
            s = &s[2..];
        }
    }
    let mut i = 0;
    while i < s.len() && s[i] == b'0' as u16 {
        i += 1;
    }
    let mut processed = 0;
    let mut value: u32 = 0;
    while i < s.len() {
        match hex_value(s[i]) {
            Some(digit) => {
                value = value.wrapping_mul(16).wrapping_add(digit as u32);
                processed += 1;
            }
            None => {
                if processed > 8 {
                    *overflow = true;
                }
                return None;
            }
        }
        i += 1;
    }
    if processed > 8 {
        *overflow = true;
    }
    Some(value)
}

fn parse_exact_d(units: &[u16]) -> Option<Guid> {
    if units.len() != 36 || units[8] != 0x2D || units[13] != 0x2D || units[18] != 0x2D || units[23] != 0x2D {
        return None;
    }
    let mut hex: Vec<u16> = Vec::with_capacity(32);
    for (i, unit) in units.iter().enumerate() {
        if !matches!(i, 8 | 13 | 18 | 23) {
            hex.push(*unit);
        }
    }
    if let Some(bytes) = decode_hex_bytes(&hex) {
        return Some(Guid { bytes: bytes.try_into().ok()? });
    }
    // The 'D' fallback allows a leading '+' or "0x" on the first five blocks.
    let mut overflow = false;
    let a = parse_hex_component(&units[0..8], &mut overflow)?;
    let b = parse_hex_component(&units[9..13], &mut overflow)? as u16;
    let c = parse_hex_component(&units[14..18], &mut overflow)? as u16;
    let de = parse_hex_component(&units[19..23], &mut overflow)? as u16;
    let fg = parse_hex_component(&units[24..28], &mut overflow)? as u16;
    // The last eight digits are plain hex (AllowHexSpecifier).
    let tail = &units[28..36];
    let mut hijk: u32 = 0;
    for unit in tail {
        hijk = hijk.checked_mul(16)? + hex_value(*unit)? as u32;
    }
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&a.to_be_bytes());
    bytes[4..6].copy_from_slice(&b.to_be_bytes());
    bytes[6..8].copy_from_slice(&c.to_be_bytes());
    bytes[8..10].copy_from_slice(&de.to_be_bytes());
    bytes[10..12].copy_from_slice(&fg.to_be_bytes());
    bytes[12..16].copy_from_slice(&hijk.to_be_bytes());
    Some(Guid { bytes })
}

fn parse_exact_b(units: &[u16]) -> Option<Guid> {
    if units.len() != 38 || units[0] != 0x7B || units[37] != 0x7D {
        return None;
    }
    parse_exact_d(&units[1..37])
}

fn parse_exact_p(units: &[u16]) -> Option<Guid> {
    if units.len() != 38 || units[0] != 0x28 || units[37] != 0x29 {
        return None;
    }
    parse_exact_d(&units[1..37])
}

fn is_hex_prefix(units: &[u16], i: usize) -> bool {
    i + 1 < units.len() && units[i] == b'0' as u16 && (units[i + 1] | 0x20) == b'x' as u16
}

fn index_of(units: &[u16], from: usize, needle: u16) -> Option<usize> {
    if from > units.len() {
        return None;
    }
    units[from..].iter().position(|u| *u == needle)
}

fn parse_exact_x(input: &[u16]) -> Option<Guid> {
    let units: Vec<u16> = input.iter().copied().filter(|u| !is_white_space_unit(*u)).collect();
    let g = &units[..];
    if g.is_empty() || g[0] != 0x7B || !is_hex_prefix(g, 1) {
        return None;
    }
    let mut overflow = false;
    let mut num_start = 3;
    let mut num_len = index_of(g, num_start, b',' as u16)?;
    if num_len == 0 {
        return None;
    }
    let a = parse_hex_component(&g[num_start..num_start + num_len], &mut overflow)?;
    if overflow || !is_hex_prefix(g, num_start + num_len + 1) {
        return None;
    }
    num_start = num_start + num_len + 3;
    num_len = index_of(g, num_start, b',' as u16)?;
    if num_len == 0 {
        return None;
    }
    let b = parse_hex_component(&g[num_start..num_start + num_len], &mut overflow)? as u16;
    if overflow || !is_hex_prefix(g, num_start + num_len + 1) {
        return None;
    }
    num_start = num_start + num_len + 3;
    num_len = index_of(g, num_start, b',' as u16)?;
    if num_len == 0 {
        return None;
    }
    let c = parse_hex_component(&g[num_start..num_start + num_len], &mut overflow)? as u16;
    if overflow {
        return None;
    }
    if g.len() <= num_start + num_len + 1 || g[num_start + num_len + 1] != 0x7B {
        return None;
    }
    num_len += 1;
    let mut tail = [0u8; 8];
    for (i, slot) in tail.iter_mut().enumerate() {
        if !is_hex_prefix(g, num_start + num_len + 1) {
            return None;
        }
        num_start = num_start + num_len + 3;
        let terminator = if i < 7 { b',' } else { b'}' } as u16;
        num_len = index_of(g, num_start, terminator)?;
        if num_len == 0 {
            return None;
        }
        let value = parse_hex_component(&g[num_start..num_start + num_len], &mut overflow)?;
        if overflow || value > 0xFF {
            return None;
        }
        *slot = value as u8;
    }
    if num_start + num_len + 1 >= g.len() || g[num_start + num_len + 1] != 0x7D {
        return None;
    }
    if num_start + num_len + 1 != g.len() - 1 {
        return None;
    }
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&a.to_be_bytes());
    bytes[4..6].copy_from_slice(&b.to_be_bytes());
    bytes[6..8].copy_from_slice(&c.to_be_bytes());
    bytes[8..16].copy_from_slice(&tail);
    Some(Guid { bytes })
}

// ---------------------------------------------------------------------------------------------
// Integer parsing (NumberStyles, invariant culture)
// ---------------------------------------------------------------------------------------------

/// `ulong.TryParse(text, NumberStyles.None, InvariantCulture)`: ASCII digits only.
pub fn parse_u64_none(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value: u64 = 0;
    for b in text.bytes() {
        value = value.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(value)
}

/// `uint.TryParse(text, NumberStyles.None, InvariantCulture)`.
pub fn parse_u32_none(text: &str) -> Option<u32> {
    parse_u64_none(text).and_then(|v| u32::try_from(v).ok())
}

/// The canonical decimal check used across Core: NumberStyles.None parse plus round-trip text.
pub fn parse_canonical_u64(text: &str) -> Option<u64> {
    let value = parse_u64_none(text)?;
    (value.to_string() == text).then_some(value)
}

fn is_number_white(c: char) -> bool {
    c == ' ' || ('\u{9}'..='\u{d}').contains(&c)
}

/// Digits with optional sign and surrounding white space (NumberStyles.Integer, invariant).
/// Returns (negative, magnitude). Trailing NUL characters are ignored as .NET does.
fn parse_integer_style(text: &str) -> Option<(bool, u128)> {
    let mut s = text.trim_start_matches(is_number_white);
    let trimmed_end = s.trim_end_matches('\0');
    s = trimmed_end.trim_end_matches(is_number_white);
    let mut negative = false;
    if let Some(rest) = s.strip_prefix('-') {
        negative = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value: u128 = 0;
    for b in s.bytes() {
        value = value.checked_mul(10)?.checked_add((b - b'0') as u128)?;
        if value > u64::MAX as u128 + 1 {
            return None;
        }
    }
    Some((negative, value))
}

/// `ulong.TryParse(text, out value)` (NumberStyles.Integer, culture "-"/"+"): "-0" parses as 0.
pub fn parse_u64_integer(text: &str) -> Option<u64> {
    let (negative, value) = parse_integer_style(text)?;
    if negative {
        return (value == 0).then_some(0);
    }
    u64::try_from(value).ok()
}

/// `int.TryParse(text, out value)` (NumberStyles.Integer).
pub fn parse_i32_integer(text: &str) -> Option<i32> {
    let (negative, value) = parse_integer_style(text)?;
    if negative {
        if value > 2_147_483_648 {
            return None;
        }
        Some((-(value as i64)) as i32)
    } else {
        i32::try_from(value).ok()
    }
}

// ---------------------------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------------------------

/// `string.CompareOrdinal` / `StringComparer.Ordinal`: UTF-16 code unit order.
pub fn ordinal_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

pub fn to_upper_invariant(s: &str) -> String {
    s.chars().map(upper).collect()
}

pub fn to_lower_invariant(s: &str) -> String {
    s.chars().map(lower).collect()
}

/// Optional-aware OrdinalIgnoreCase equality (`string.Equals(null, null, ...)` is true).
pub fn eq_ignore_case_opt(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => eq_ignore_case(a, b),
        _ => false,
    }
}

/// `text.IndexOf(value, StringComparison.OrdinalIgnoreCase)` in chars (None when absent).
pub fn index_of_ignore_case(text: &str, value: &str) -> Option<usize> {
    let t: Vec<char> = text.chars().map(fold).collect();
    let v: Vec<char> = value.chars().map(fold).collect();
    if v.is_empty() {
        return Some(0);
    }
    if v.len() > t.len() {
        return None;
    }
    (0..=t.len() - v.len()).find(|i| t[*i..*i + v.len()] == v[..])
}

/// `char.IsWhiteSpace` for a UTF-16 unit.
pub fn is_white_space_unit(unit: u16) -> bool {
    char::from_u32(unit as u32).is_some_and(char::is_whitespace)
}

pub fn is_null_or_white_space(s: Option<&str>) -> bool {
    s.is_none_or(|s| s.chars().all(char::is_whitespace))
}

pub fn is_null_or_empty(s: Option<&str>) -> bool {
    s.is_none_or(str::is_empty)
}

/// `char.IsControl` (category Cc: U+0000..U+001F, U+007F..U+009F).
pub fn is_control(c: char) -> bool {
    c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(&c)
}

/// `char.IsLetterOrDigit` for a char of a .NET string. Supplementary characters are two UTF-16
/// surrogates in .NET and neither is a letter or digit.
pub fn is_letter_or_digit(c: char) -> bool {
    use unicode_general_category::{get_general_category, GeneralCategory as G};
    if (c as u32) > 0xFFFF {
        return false;
    }
    matches!(
        get_general_category(c),
        G::UppercaseLetter
            | G::LowercaseLetter
            | G::TitlecaseLetter
            | G::ModifierLetter
            | G::OtherLetter
            | G::DecimalNumber
    )
}

/// `char.IsAsciiHexDigitLower`.
pub fn is_ascii_hex_lower(c: char) -> bool {
    c.is_ascii_digit() || ('a'..='f').contains(&c)
}

/// UTF-16 length of a string (.NET `string.Length`).
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

// ---------------------------------------------------------------------------------------------
// Hex, hashing, TimeSpan
// ---------------------------------------------------------------------------------------------

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

/// `Convert.ToHexString` (upper case).
pub fn hex_upper(bytes: &[u8]) -> String {
    hex_lower(bytes).to_ascii_uppercase()
}

/// `Convert.FromHexString` (either case, even length).
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let units: Vec<u16> = text.encode_utf16().collect();
    decode_hex_bytes(&units)
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lower-case hex SHA-256 of the UTF-8 bytes of `text`.
pub fn sha256_hex_lower(text: &str) -> String {
    hex_lower(&sha256(text.as_bytes()))
}

/// 100 ns ticks per unit.
pub const TICKS_PER_SECOND: i64 = 10_000_000;
pub const TICKS_PER_MINUTE: i64 = 60 * TICKS_PER_SECOND;
pub const TICKS_PER_DAY: i64 = 24 * 60 * TICKS_PER_MINUTE;

/// A System.TimeSpan (100 ns ticks).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct TimeSpan {
    pub ticks: i64,
}

impl TimeSpan {
    pub const fn from_ticks(ticks: i64) -> Self {
        TimeSpan { ticks }
    }
}

/// `TimeSpan.ToString()` ("c" format): `[-][d.]hh:mm:ss[.fffffff]`.
impl fmt::Display for TimeSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let negative = self.ticks < 0;
        let ticks = self.ticks.unsigned_abs();
        let days = ticks / TICKS_PER_DAY as u64;
        let rem = ticks % TICKS_PER_DAY as u64;
        let hours = rem / (3600 * TICKS_PER_SECOND as u64);
        let minutes = rem / (TICKS_PER_MINUTE as u64) % 60;
        let seconds = rem / (TICKS_PER_SECOND as u64) % 60;
        let fraction = rem % TICKS_PER_SECOND as u64;
        if negative {
            f.write_str("-")?;
        }
        if days > 0 {
            write!(f, "{days}.")?;
        }
        write!(f, "{hours:02}:{minutes:02}:{seconds:02}")?;
        if fraction > 0 {
            write!(f, ".{fraction:07}")?;
        }
        Ok(())
    }
}

/// The value as .NET's `Enum.ToString()` would write it: the member name, or the number when
/// the value is not a defined member.
pub trait EnumName {
}

// ---------------------------------------------------------------------------------------------
// Strings and Windows paths (System.IO.Path on Windows)
// ---------------------------------------------------------------------------------------------

/// `string.Trim()` (char.IsWhiteSpace; the same code points as Unicode White_Space).
pub fn trim(s: &str) -> &str {
    s.trim()
}

fn is_separator_unit(unit: u16) -> bool {
    unit == b'\\' as u16 || unit == b'/' as u16
}

fn is_valid_drive_unit(unit: u16) -> bool {
    unit < 128 && (unit as u8).is_ascii_alphabetic()
}

/// `PathInternal.IsExtended`: `\\?\` (or `\??\`).
fn is_extended(p: &[u16]) -> bool {
    p.len() >= 4
        && p[0] == b'\\' as u16
        && (p[1] == b'\\' as u16 || p[1] == b'?' as u16)
        && p[2] == b'?' as u16
        && p[3] == b'\\' as u16
}

/// `PathInternal.IsDevice`: extended, or `\\.\` / `\\?\` with either separator.
fn is_device(p: &[u16]) -> bool {
    is_extended(p)
        || (p.len() >= 4
            && is_separator_unit(p[0])
            && is_separator_unit(p[1])
            && (p[2] == b'.' as u16 || p[2] == b'?' as u16)
            && is_separator_unit(p[3]))
}

fn is_device_unc(p: &[u16]) -> bool {
    p.len() >= 8
        && is_device(p)
        && is_separator_unit(p[7])
        && p[4] == b'U' as u16
        && p[5] == b'N' as u16
        && p[6] == b'C' as u16
}

/// `PathInternal.GetRootLength` (Windows).
fn root_length(p: &[u16]) -> usize {
    let len = p.len();
    let mut i = 0;
    let device = is_device(p);
    let device_unc = device && is_device_unc(p);
    if (!device || device_unc) && len > 0 && is_separator_unit(p[0]) {
        if device_unc || (len > 1 && is_separator_unit(p[1])) {
            i = if device_unc { 8 } else { 2 };
            let mut n = 2;
            while i < len && (!is_separator_unit(p[i]) || {
                n -= 1;
                n > 0
            }) {
                i += 1;
            }
        } else {
            i = 1;
        }
    } else if device {
        i = 4;
        while i < len && !is_separator_unit(p[i]) {
            i += 1;
        }
        if i < len && i > 4 && is_separator_unit(p[i]) {
            i += 1;
        }
    } else if len >= 2 && p[1] == b':' as u16 && is_valid_drive_unit(p[0]) {
        i = 2;
        if len > 2 && is_separator_unit(p[2]) {
            i += 1;
        }
    }
    i
}

fn is_effectively_empty(p: &[u16]) -> bool {
    p.iter().all(|u| *u == b' ' as u16)
}

fn from_units(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

/// `Path.IsPathRooted` (Windows).
pub fn is_path_rooted(path: &str) -> bool {
    let p: Vec<u16> = path.encode_utf16().collect();
    (!p.is_empty() && is_separator_unit(p[0])) || (p.len() >= 2 && is_valid_drive_unit(p[0]) && p[1] == b':' as u16)
}

/// `Path.Combine(params string[])` (Windows): a rooted later part restarts the result, empty
/// parts are skipped, and `\` joins parts that do not already meet at a separator.
pub fn path_combine(parts: &[&str]) -> String {
    let start = parts.iter().rposition(|p| !p.is_empty() && is_path_rooted(p)).unwrap_or(0);
    let mut out = String::new();
    for part in &parts[start..] {
        if part.is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with(['\\', '/']) {
            out.push('\\');
        }
        out.push_str(part);
    }
    out
}

/// `PathInternal.NormalizeDirectorySeparators` (Windows).
fn normalize_directory_separators(p: &[u16]) -> Vec<u16> {
    if p.is_empty() {
        return Vec::new();
    }
    let normalized = !p.iter().enumerate().any(|(i, &c)| {
        is_separator_unit(c) && (c != b'\\' as u16 || (i > 0 && i + 1 < p.len() && is_separator_unit(p[i + 1])))
    });
    if normalized {
        return p.to_vec();
    }
    let mut out = Vec::with_capacity(p.len());
    let mut start = 0;
    if is_separator_unit(p[0]) {
        start = 1;
        out.push(b'\\' as u16);
    }
    for i in start..p.len() {
        let mut c = p[i];
        if is_separator_unit(c) {
            if i + 1 < p.len() && is_separator_unit(p[i + 1]) {
                continue;
            }
            c = b'\\' as u16;
        }
        out.push(c);
    }
    out
}

/// `Path.GetDirectoryName(string)` (Windows).
pub fn get_directory_name(path: &str) -> Option<String> {
    let p: Vec<u16> = path.encode_utf16().collect();
    if is_effectively_empty(&p) {
        return None;
    }
    let root = root_length(&p);
    let mut end = p.len();
    if end <= root {
        return None;
    }
    loop {
        if end <= root {
            break;
        }
        end -= 1;
        if is_separator_unit(p[end]) {
            break;
        }
    }
    while end > root && is_separator_unit(p[end - 1]) {
        end -= 1;
    }
    Some(from_units(&normalize_directory_separators(&p[..end])))
}

/// `Path.GetPathRoot(string)` for a fully qualified path (the root slice, separators
/// normalized).
pub fn get_path_root(path: &str) -> Option<String> {
    let p: Vec<u16> = path.encode_utf16().collect();
    if is_effectively_empty(&p) {
        return None;
    }
    let root = root_length(&p);
    (root > 0).then(|| from_units(&normalize_directory_separators(&p[..root])))
}

/// `PathInternal.IsRoot`: the path is exactly its root.
fn is_root(p: &[u16]) -> bool {
    p.len() == root_length(p)
}

/// `Path.TrimEndingDirectorySeparator`.
fn trim_ending_separator(p: &[u16]) -> &[u16] {
    if p.len() > 1 && is_separator_unit(p[p.len() - 1]) && !is_root(p) {
        &p[..p.len() - 1]
    } else {
        p
    }
}

/// The `DirectoryInfo.FullName` chain from `directory` (already full) up to its root:
/// `new DirectoryInfo(d)`, then `.Parent` until null.
pub fn directory_chain(directory: &str) -> Result<Vec<String>, crate::Error> {
    let mut out = Vec::new();
    let mut current: Vec<u16> = get_full_path(directory)?.encode_utf16().collect();
    loop {
        out.push(from_units(&current));
        let base = if is_root(&current) { current.clone() } else { trim_ending_separator(&current).to_vec() };
        match get_directory_name(&from_units(&base)) {
            Some(parent) => current = parent.encode_utf16().collect(),
            None => break,
        }
    }
    Ok(out)
}

/// `Path.GetFullPath(string)` (Windows): `GetFullPathNameW`, then short (8.3) segments expanded
/// with `GetLongPathNameW` over the longest existing prefix, as .NET's `PathHelper.Normalize`.
pub fn get_full_path(path: &str) -> Result<String, crate::Error> {
    use crate::Error;
    if path.is_empty() {
        return Err(Error::argument("The value cannot be an empty string. (Parameter 'path')"));
    }
    let units: Vec<u16> = path.encode_utf16().collect();
    if is_effectively_empty(&units) {
        return Err(Error::argument("The path is empty. (Parameter 'path')"));
    }
    if units.contains(&0) {
        return Err(Error::argument("Null character in path. (Parameter 'path')"));
    }
    if is_extended(&units) {
        return Ok(path.to_string());
    }
    let full = crate::win::full_path_name(&units).map_err(|code| crate::win::io_error_for(code, path))?;
    if !full.contains(&(b'~' as u16)) {
        return Ok(from_units(&full));
    }
    Ok(from_units(&expand_short_names(full)))
}

/// `PathHelper.TryExpandShortFileName`.
fn expand_short_names(output: Vec<u16>) -> Vec<u16> {
    let mut root = root_length(&output);
    let device = is_device(&output);
    let mut input: Vec<u16>;
    let mut dos_unc = false;
    let mut root_difference = 0;
    let mut was_dot_device = false;
    if device {
        input = output.clone();
        if output[2] == b'.' as u16 {
            was_dot_device = true;
            input[2] = b'?' as u16;
        }
    } else {
        dos_unc = output.len() > 1 && output[0] == b'\\' as u16 && output[1] == b'\\' as u16;
        input = Vec::with_capacity(output.len() + 8);
        if dos_unc {
            input.extend("\\\\?\\UNC\\".encode_utf16());
            input.extend_from_slice(&output[2..]);
            root_difference = 6;
        } else {
            input.extend("\\\\?\\".encode_utf16());
            input.extend_from_slice(&output);
            root_difference = 4;
        }
    }
    root += root_difference;
    let input_length = input.len();
    let mut found = input.len() - 1;
    let mut result: Option<Vec<u16>> = None;
    loop {
        let attempt = crate::win::long_path_name(&input[..found + 1].iter().copied().take_while(|u| *u != 0).collect::<Vec<_>>());
        if input[found] == 0 {
            input[found] = b'\\' as u16;
        }
        match attempt {
            Ok(mut long) => {
                if found < input_length - 1 {
                    long.extend_from_slice(&input[found..]);
                }
                result = Some(long);
                break;
            }
            Err(code) if code == 2 || code == 3 => {
                found -= 1;
                while found > root && input[found] != b'\\' as u16 {
                    found -= 1;
                }
                if found == root {
                    break;
                }
                input[found] = 0;
            }
            Err(_) => break,
        }
    }
    let mut chosen = result.unwrap_or(input);
    if was_dot_device {
        chosen[2] = b'.' as u16;
    }
    if dos_unc {
        chosen[6] = b'\\' as u16;
    }
    chosen[root_difference..].to_vec()
}
