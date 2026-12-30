//! A read-only JSON tree with System.Text.Json `JsonDocument` / `JsonElement` semantics:
//! RFC 8259 grammar only (no comments, no trailing commas), duplicate members kept in order,
//! `GetProperty` resolves the last duplicate, a maximum nesting depth, `GetRawText` returns the
//! exact source slice, and numbers keep their source text. Writing re-escapes strings with the
//! System.Text.Json encoder (through apfs-json) and copies number text verbatim, like
//! `JsonElement.WriteTo`.

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonValueKind {
    Object,
    Array,
    String,
    Number,
    True,
    False,
    Null,
}

#[derive(Clone)]
enum Node {
    Null,
    True,
    False,
    Number,
    String(String),
    Array(Vec<JsonElement>),
    Object(Vec<(String, JsonElement)>),
}

/// One element of a parsed document. Cloning shares the source text.
#[derive(Clone)]
pub struct JsonElement {
    source: Arc<str>,
    start: usize,
    end: usize,
    node: Node,
}

/// Errors from element accessors, mirroring the .NET exception each accessor throws.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElementError {
    /// InvalidOperationException (wrong value kind, invalid UTF-16 text).
    InvalidOperation(String),
    /// KeyNotFoundException (GetProperty on a missing member).
    KeyNotFound(String),
    /// FormatException (number not representable in the requested type).
    Format(String),
}

impl fmt::Display for ElementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ElementError::InvalidOperation(m) | ElementError::KeyNotFound(m) | ElementError::Format(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ElementError {}

/// JsonException from parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// `JsonDocumentOptions` (only the members Core uses).
#[derive(Clone, Copy, Debug)]
pub struct DocumentOptions {
    /// MaxDepth; 0 means the default of 64.
    pub max_depth: usize,
}

impl Default for DocumentOptions {
    fn default() -> Self {
        DocumentOptions { max_depth: 64 }
    }
}

impl JsonElement {
    /// `JsonDocument.Parse(string)` with default options.
    pub fn parse(text: &str) -> Result<JsonElement, ParseError> {
        Self::parse_with(text, DocumentOptions::default())
    }

    pub fn parse_with(text: &str, options: DocumentOptions) -> Result<JsonElement, ParseError> {
        let max_depth = if options.max_depth == 0 { 64 } else { options.max_depth };
        let source: Arc<str> = Arc::from(text);
        let mut parser = Parser { source: source.clone(), bytes: text.as_bytes(), at: 0, max_depth };
        parser.skip_ws();
        if parser.at >= parser.bytes.len() {
            return Err(ParseError("The input does not contain any JSON tokens.".into()));
        }
        let root = parser.value(0)?;
        parser.skip_ws();
        if parser.at != parser.bytes.len() {
            return Err(parser.error("'{0}' is invalid after a single JSON value. Expected end of data."));
        }
        Ok(root)
    }

    /// `JsonDocument.Parse(ReadOnlyMemory<byte>)`: strict UTF-8. `skip_bom` reproduces the Stream
    /// overloads, which drop a leading UTF-8 byte order mark.
    pub fn parse_bytes(bytes: &[u8], options: DocumentOptions, skip_bom: bool) -> Result<JsonElement, ParseError> {
        let bytes = if skip_bom && bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { &bytes[3..] } else { bytes };
        let text = std::str::from_utf8(bytes).map_err(|_| ParseError("The input is not valid UTF-8.".into()))?;
        Self::parse_with(text, options)
    }

    /// `JsonSerializer.SerializeToElement(value)` (default options, compact).
    pub fn from_serialize<T: Serialize + ?Sized>(value: &T) -> Result<JsonElement, ParseError> {
        let text = apfs_json::to_compact(value).map_err(|e| ParseError(e.to_string()))?;
        JsonElement::parse(&text)
    }

    pub fn kind(&self) -> JsonValueKind {
        match self.node {
            Node::Null => JsonValueKind::Null,
            Node::True => JsonValueKind::True,
            Node::False => JsonValueKind::False,
            Node::Number => JsonValueKind::Number,
            Node::String(_) => JsonValueKind::String,
            Node::Array(_) => JsonValueKind::Array,
            Node::Object(_) => JsonValueKind::Object,
        }
    }

    /// `GetRawText()`: the exact source slice of this element.
    pub fn raw_text(&self) -> &str {
        &self.source[self.start..self.end]
    }

    fn kind_error(&self, expected: &str) -> ElementError {
        ElementError::InvalidOperation(format!(
            "The requested operation requires an element of type '{expected}', but the target element has type '{:?}'.",
            self.kind()
        ))
    }

    /// `TryGetProperty`: last duplicate wins. Errors when this is not an object.
    pub fn try_get_property(&self, name: &str) -> Result<Option<&JsonElement>, ElementError> {
        match &self.node {
            Node::Object(members) => Ok(members.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v)),
            _ => Err(self.kind_error("Object")),
        }
    }

    /// `GetProperty`: KeyNotFoundException when missing.
    pub fn get_property(&self, name: &str) -> Result<&JsonElement, ElementError> {
        self.try_get_property(name)?
            .ok_or_else(|| ElementError::KeyNotFound("The given key was not present in the dictionary.".into()))
    }

    /// `GetString()`: the text for strings, None for null, error otherwise.
    pub fn get_string(&self) -> Result<Option<&str>, ElementError> {
        match &self.node {
            Node::String(s) => Ok(Some(s)),
            Node::Null => Ok(None),
            _ => Err(self.kind_error("String")),
        }
    }

    pub fn get_boolean(&self) -> Result<bool, ElementError> {
        match self.node {
            Node::True => Ok(true),
            Node::False => Ok(false),
            _ => Err(self.kind_error("Boolean")),
        }
    }

    fn integer_text(&self) -> Result<&str, ElementError> {
        match self.node {
            Node::Number => Ok(self.raw_text()),
            _ => Err(self.kind_error("Number")),
        }
    }

    /// `GetInt32()`: Utf8Parser over the whole number text (no fraction or exponent).
    pub fn get_i32(&self) -> Result<i32, ElementError> {
        let text = self.integer_text()?;
        parse_whole_integer(text)
            .and_then(|v| i32::try_from(v).ok())
            .ok_or_else(|| ElementError::Format("One of the identified items was in an invalid format.".into()))
    }

    /// `GetInt64()`.
    pub fn get_i64(&self) -> Result<i64, ElementError> {
        let text = self.integer_text()?;
        parse_whole_integer(text)
            .and_then(|v| i64::try_from(v).ok())
            .ok_or_else(|| ElementError::Format("One of the identified items was in an invalid format.".into()))
    }

    /// `GetUInt64()`: a whole number in `0..=u64::MAX` (no sign, fraction or exponent).
    pub fn get_u64(&self) -> Result<u64, ElementError> {
        self.try_get_u64()?
            .ok_or_else(|| ElementError::Format("One of the identified items was in an invalid format.".into()))
    }

    /// `TryGetUInt64(out value)`: `None` for a number that is not a whole `u64`; still an
    /// `InvalidOperationException` for a non-number.
    pub fn try_get_u64(&self) -> Result<Option<u64>, ElementError> {
        let text = self.integer_text()?;
        Ok(parse_whole_integer(text).filter(|_| !text.starts_with('-')).and_then(|v| u64::try_from(v).ok()))
    }

    /// `EnumerateArray()`.
    pub fn array(&self) -> Result<&[JsonElement], ElementError> {
        match &self.node {
            Node::Array(items) => Ok(items),
            _ => Err(self.kind_error("Array")),
        }
    }

    /// `GetArrayLength()`.
    pub fn array_length(&self) -> Result<usize, ElementError> {
        self.array().map(<[JsonElement]>::len)
    }

    /// `EnumerateObject()`: every member, duplicates included, in document order.
    pub fn properties(&self) -> Result<&[(String, JsonElement)], ElementError> {
        match &self.node {
            Node::Object(members) => Ok(members),
            _ => Err(self.kind_error("Object")),
        }
    }

    /// The apfs-json value tree (for typed reads through `apfs_json::read::from_value`).
    pub fn to_value(&self) -> apfs_json::Value {
        match &self.node {
            Node::Null => apfs_json::Value::Null,
            Node::True => apfs_json::Value::Bool(true),
            Node::False => apfs_json::Value::Bool(false),
            Node::Number => apfs_json::Value::Number(
                self.raw_text().parse::<serde_json::Number>().unwrap_or_else(|_| serde_json::Number::from(0)),
            ),
            Node::String(s) => apfs_json::Value::String(s.clone()),
            Node::Array(items) => apfs_json::Value::Array(items.iter().map(JsonElement::to_value).collect()),
            Node::Object(members) => {
                apfs_json::Value::Object(members.iter().map(|(k, v)| (k.clone(), v.to_value())).collect())
            }
        }
    }

    /// Compact text as `JsonElement.WriteTo` on a default Utf8JsonWriter produces it.
    pub fn to_compact_string(&self) -> String {
        apfs_json::to_compact(self).expect("element serialization")
    }
}

fn parse_whole_integer(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.len() > 30 {
        return None;
    }
    let value: i128 = digits.parse().ok()?;
    Some(if negative { -value } else { value })
}

impl fmt::Debug for JsonElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JsonElement({})", self.raw_text())
    }
}

/// Structural equality on the re-serialized form (the 1.0.7 struct has reference semantics; no
/// Core contract compares elements).
impl PartialEq for JsonElement {
    fn eq(&self, other: &Self) -> bool {
        self.to_compact_string() == other.to_compact_string()
    }
}

struct Parser<'a> {
    source: Arc<str>,
    bytes: &'a [u8],
    at: usize,
    max_depth: usize,
}

impl Parser<'_> {
    fn error(&self, message: &str) -> ParseError {
        ParseError(format!("{message} BytePositionInLine: {}.", self.at))
    }

    fn skip_ws(&mut self) {
        while self.at < self.bytes.len() && matches!(self.bytes[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    fn element(&self, start: usize, node: Node) -> JsonElement {
        JsonElement { source: self.source.clone(), start, end: self.at, node }
    }

    fn literal(&mut self, word: &[u8], node: Node) -> Result<JsonElement, ParseError> {
        let start = self.at;
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(self.element(start, node))
        } else {
            Err(self.error("Invalid literal."))
        }
    }

    fn value(&mut self, depth: usize) -> Result<JsonElement, ParseError> {
        if self.at >= self.bytes.len() {
            return Err(self.error("Expected a value."));
        }
        match self.bytes[self.at] {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => {
                let start = self.at;
                let text = self.string()?;
                Ok(self.element(start, Node::String(text)))
            }
            b't' => self.literal(b"true", Node::True),
            b'f' => self.literal(b"false", Node::False),
            b'n' => self.literal(b"null", Node::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(self.error("Unexpected character.")),
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonElement, ParseError> {
        if depth >= self.max_depth {
            return Err(self.error("The maximum configured depth has been exceeded."));
        }
        let start = self.at;
        self.at += 1;
        let mut members = Vec::new();
        self.skip_ws();
        if self.at < self.bytes.len() && self.bytes[self.at] == b'}' {
            self.at += 1;
            return Ok(self.element(start, Node::Object(members)));
        }
        loop {
            self.skip_ws();
            if self.at >= self.bytes.len() || self.bytes[self.at] != b'"' {
                return Err(self.error("Expected a property name."));
            }
            let name = self.string()?;
            self.skip_ws();
            if self.at >= self.bytes.len() || self.bytes[self.at] != b':' {
                return Err(self.error("Expected ':'."));
            }
            self.at += 1;
            self.skip_ws();
            let value = self.value(depth + 1)?;
            members.push((name, value));
            self.skip_ws();
            match self.bytes.get(self.at) {
                Some(b',') => {
                    self.at += 1;
                }
                Some(b'}') => {
                    self.at += 1;
                    return Ok(self.element(start, Node::Object(members)));
                }
                _ => return Err(self.error("Expected ',' or '}'.")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<JsonElement, ParseError> {
        if depth >= self.max_depth {
            return Err(self.error("The maximum configured depth has been exceeded."));
        }
        let start = self.at;
        self.at += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.at < self.bytes.len() && self.bytes[self.at] == b']' {
            self.at += 1;
            return Ok(self.element(start, Node::Array(items)));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.bytes.get(self.at) {
                Some(b',') => {
                    self.at += 1;
                }
                Some(b']') => {
                    self.at += 1;
                    return Ok(self.element(start, Node::Array(items)));
                }
                _ => return Err(self.error("Expected ',' or ']'.")),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_digit() {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<JsonElement, ParseError> {
        let start = self.at;
        if self.bytes[self.at] == b'-' {
            self.at += 1;
        }
        match self.bytes.get(self.at) {
            Some(b'0') => {
                self.at += 1;
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.error("Invalid number.")),
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(self.error("Invalid number."));
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(self.error("Invalid number."));
            }
        }
        // A number must be followed by a delimiter (checked by the caller's grammar).
        if let Some(b) = self.bytes.get(self.at) {
            if !matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r') {
                return Err(self.error("Invalid number."));
            }
        }
        Ok(self.element(start, Node::Number))
    }

    fn hex4(&mut self) -> Result<u16, ParseError> {
        if self.at + 4 > self.bytes.len() {
            return Err(self.error("Invalid escape."));
        }
        let text = std::str::from_utf8(&self.bytes[self.at..self.at + 4]).map_err(|_| self.error("Invalid escape."))?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(self.error("Invalid escape."));
        }
        self.at += 4;
        u16::from_str_radix(text, 16).map_err(|_| self.error("Invalid escape."))
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.at += 1;
        let mut out = String::new();
        let mut run_start = self.at;
        loop {
            let Some(&b) = self.bytes.get(self.at) else {
                return Err(self.error("Unterminated string."));
            };
            match b {
                b'"' => {
                    out.push_str(&self.source[run_start..self.at]);
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.source[run_start..self.at]);
                    self.at += 1;
                    let Some(&e) = self.bytes.get(self.at) else {
                        return Err(self.error("Unterminated string."));
                    };
                    self.at += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let unit = self.hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                // A high surrogate must be followed by an escaped low surrogate.
                                if self.bytes.get(self.at) != Some(&b'\\') || self.bytes.get(self.at + 1) != Some(&b'u') {
                                    return Err(self.error("Cannot read invalid UTF-16 JSON text as string."));
                                }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(self.error("Cannot read invalid UTF-16 JSON text as string."));
                                }
                                let code = 0x10000 + (((unit as u32) - 0xD800) << 10) + ((low as u32) - 0xDC00);
                                out.push(char::from_u32(code).ok_or_else(|| self.error("Invalid escape."))?);
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(self.error("Cannot read invalid UTF-16 JSON text as string."));
                            } else {
                                out.push(char::from_u32(unit as u32).ok_or_else(|| self.error("Invalid escape."))?);
                            }
                        }
                        _ => return Err(self.error("Invalid escape.")),
                    }
                    run_start = self.at;
                }
                0x00..=0x1F => return Err(self.error("Invalid control character in string.")),
                _ => {
                    self.at += 1;
                }
            }
        }
    }
}

/// Re-serialization like `JsonElement.WriteTo`: strings and names re-escaped by the writer's
/// encoder, number text copied, every member (duplicates included) in order.
impl Serialize for JsonElement {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.node {
            Node::Null => serializer.serialize_unit(),
            Node::True => serializer.serialize_bool(true),
            Node::False => serializer.serialize_bool(false),
            Node::Number => {
                let raw = serde_json::value::RawValue::from_string(self.raw_text().to_string())
                    .map_err(serde::ser::Error::custom)?;
                raw.serialize(serializer)
            }
            Node::String(s) => serializer.serialize_str(s),
            Node::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Node::Object(members) => {
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (k, v) in members {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

/// Typed reads of a JsonElement member. The tree is rebuilt from the deserializer's tokens; the
/// text of non-integer numbers is the shortest round-trip form (the source text is not
/// available through serde).
impl<'de> Deserialize<'de> for JsonElement {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let builder = deserializer.deserialize_any(BuildVisitor)?;
        JsonElement::parse(&builder).map_err(de::Error::custom)
    }
}

struct BuildVisitor;

impl<'de> Visitor<'de> for BuildVisitor {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<String, E> {
        Ok(if v { "true".into() } else { "false".into() })
    }
    fn visit_i64<E>(self, v: i64) -> Result<String, E> {
        Ok(v.to_string())
    }
    fn visit_u64<E>(self, v: u64) -> Result<String, E> {
        Ok(v.to_string())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<String, E> {
        if !v.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Ok(apfs_json::format_double(v))
    }
    fn visit_str<E>(self, v: &str) -> Result<String, E> {
        Ok(serde_json::to_string(v).expect("string"))
    }
    fn visit_unit<E>(self) -> Result<String, E> {
        Ok("null".into())
    }
    fn visit_none<E>(self) -> Result<String, E> {
        Ok("null".into())
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
        d.deserialize_any(BuildVisitor)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<String, A::Error> {
        let mut out = String::from("[");
        let mut first = true;
        while let Some(item) = seq.next_element_seed(Seed)? {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&item);
        }
        out.push(']');
        Ok(out)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<String, A::Error> {
        let mut out = String::from("{");
        let mut first = true;
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(Seed)?;
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&serde_json::to_string(&key).expect("key"));
            out.push(':');
            out.push_str(&value);
        }
        out.push('}');
        Ok(out)
    }
}

struct Seed;

impl<'de> de::DeserializeSeed<'de> for Seed {
    type Value = String;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_any(BuildVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_duplicates_and_resolves_last() {
        let e = JsonElement::parse(r#"{"a":1,"a":2}"#).unwrap();
        assert_eq!(e.properties().unwrap().len(), 2);
        assert_eq!(e.get_property("a").unwrap().raw_text(), "2");
        assert_eq!(e.to_compact_string(), r#"{"a":1,"a":2}"#);
    }

    #[test]
    fn rejects_non_rfc_input() {
        for bad in ["", "[1,]", "{\"a\":1,}", "01", "+1", ".5", "1.", "[1] 2", "//c\n1", "\"\u{1}\"", "{'a':1}"] {
            assert!(JsonElement::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn depth_limit_matches_json_document() {
        let ok = "[".repeat(64) + &"]".repeat(64);
        let bad = "[".repeat(65) + &"]".repeat(65);
        assert!(JsonElement::parse(&ok).is_ok());
        assert!(JsonElement::parse(&bad).is_err());
        let sixteen = "[".repeat(16) + &"]".repeat(16);
        let seventeen = "[".repeat(17) + &"]".repeat(17);
        assert!(JsonElement::parse_with(&sixteen, DocumentOptions { max_depth: 16 }).is_ok());
        assert!(JsonElement::parse_with(&seventeen, DocumentOptions { max_depth: 16 }).is_err());
    }

    #[test]
    fn raw_text_and_rewrite() {
        let e = JsonElement::parse(" { \"x\" : [ 1.50 , \"\\u00e9<\" ] } ").unwrap();
        assert_eq!(e.raw_text(), "{ \"x\" : [ 1.50 , \"\\u00e9<\" ] }");
        assert_eq!(e.to_compact_string(), "{\"x\":[1.50,\"\\u00E9\\u003C\"]}");
        assert_eq!(e.get_property("x").unwrap().array().unwrap()[0].get_i32(), Err(ElementError::Format(
            "One of the identified items was in an invalid format.".into())));
    }

    #[test]
    fn unsigned_64_bit_reads_whole_numbers_only() {
        let e = JsonElement::parse("[0,18446744073709551615,18446744073709551616,-1,1.0,1e3,\"1\"]").unwrap();
        let items = e.array().unwrap();
        assert_eq!(items[0].get_u64(), Ok(0));
        assert_eq!(items[1].get_u64(), Ok(u64::MAX));
        for item in &items[2..6] {
            assert_eq!(item.try_get_u64(), Ok(None), "{item:?}");
            assert!(matches!(item.get_u64(), Err(ElementError::Format(_))));
        }
        assert!(matches!(items[6].try_get_u64(), Err(ElementError::InvalidOperation(_))));
    }
}
