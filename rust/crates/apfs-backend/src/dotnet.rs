//! .NET parsing details the ported readers depend on: `JsonElement.TryGet*` number rules,
//! `NumberStyles` integer parsing, `Enum.TryParse`, and `StreamReader` BOM detection.
//! Crate-private.

use apfs_model::element::{JsonElement, JsonValueKind};

/// `JsonElement.TryGetUInt64`: a JSON number whose whole text is unsigned decimal digits
/// (`Utf8Parser` accepts no sign, fraction or exponent) that fits in 64 bits.
pub(crate) fn try_get_u64(element: &JsonElement) -> Option<u64> {
    if element.kind() != JsonValueKind::Number {
        return None;
    }
    let text = element.raw_text();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

/// `JsonElement.TryGetInt64`.
pub(crate) fn try_get_i64(element: &JsonElement) -> Option<i64> {
    if element.kind() != JsonValueKind::Number {
        return None;
    }
    element.get_i64().ok()
}

/// `JsonElement.TryGetInt32`.
pub(crate) fn try_get_i32(element: &JsonElement) -> Option<i32> {
    if element.kind() != JsonValueKind::Number {
        return None;
    }
    element.get_i32().ok()
}

/// `ulong.TryParse(text, NumberStyles.None, InvariantCulture)`: ASCII digits only; trailing NUL
/// characters are ignored as .NET's number parser does.
pub(crate) fn parse_u64_none(text: &str) -> Option<u64> {
    apfs_model::net::parse_u64_none(text.trim_end_matches('\0'))
}

/// `new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true).ReadToEnd()`
/// and `File.ReadAllText(path)`: UTF-32 LE/BE, UTF-16 LE/BE and UTF-8 byte order marks select the
/// decoder (the mark itself is dropped); otherwise UTF-8. Invalid input decodes to U+FFFD.
pub(crate) fn decode_text_detecting_bom(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return decode_utf32(&bytes[4..], false);
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return decode_utf32(&bytes[4..], true);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&bytes[2..], false);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn decode_utf16(bytes: &[u8], big_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| if big_endian { u16::from_be_bytes(*pair) } else { u16::from_le_bytes(*pair) })
        .collect();
    let mut text = String::from_utf16_lossy(&units);
    if !bytes.len().is_multiple_of(2) {
        text.push('\u{FFFD}');
    }
    text
}

fn decode_utf32(bytes: &[u8], big_endian: bool) -> String {
    let mut text = String::new();
    for quad in bytes.as_chunks::<4>().0 {
        let value = if big_endian { u32::from_be_bytes(*quad) } else { u32::from_le_bytes(*quad) };
        text.push(char::from_u32(value).unwrap_or('\u{FFFD}'));
    }
    if !bytes.len().is_multiple_of(4) {
        text.push('\u{FFFD}');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_integer_rules_follow_utf8_parser() {
        let parse = |t: &str| JsonElement::parse(t).unwrap();
        assert_eq!(try_get_u64(&parse("18446744073709551615")), Some(u64::MAX));
        assert_eq!(try_get_u64(&parse("18446744073709551616")), None);
        assert_eq!(try_get_u64(&parse("-0")), None);
        assert_eq!(try_get_u64(&parse("1.0")), None);
        assert_eq!(try_get_u64(&parse("1e3")), None);
        assert_eq!(try_get_i64(&parse("-0")), Some(0));
        assert_eq!(try_get_i32(&parse("2147483648")), None);
        assert_eq!(try_get_i32(&parse("\"1\"")), None);
    }

    #[test]
    fn bom_detection() {
        assert_eq!(decode_text_detecting_bom(b"\xEF\xBB\xBF{}"), "{}");
        assert_eq!(decode_text_detecting_bom(b"\xFF\xFE{\0}\0"), "{}");
        assert_eq!(decode_text_detecting_bom(b"\xFE\xFF\0{\0}"), "{}");
        assert_eq!(decode_text_detecting_bom(b"\xFF\xFE\0\0{\0\0\0"), "{");
        assert_eq!(decode_text_detecting_bom(b"a\xFFb"), "a\u{FFFD}b");
    }
}
