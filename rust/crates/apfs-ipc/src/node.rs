//! A mutable JSON tree with System.Text.Json `JsonNode` / `JsonObject` semantics as the pipe
//! uses them: members keep document order, numbers keep their source text (a payload re-written by
//! the codec is byte-identical in its numbers), strings are re-escaped by the writer's encoder,
//! and objects created by the codec match member names case-insensitively
//! (`JsonNodeOptions.PropertyNameCaseInsensitive` follows the serializer options).

use apfs_model::element::{JsonElement, JsonValueKind};
use crate::text::eq_ic as eq_ignore_case;
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};

#[derive(Clone, Debug, PartialEq)]
pub enum JsonNode {
    Null,
    Bool(bool),
    /// The number's JSON text.
    Number(String),
    String(String),
    Array(Vec<JsonNode>),
    Object(JsonObject),
}

/// `JsonObject`: ordered members, unique names (case-insensitively for codec objects).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonObject {
    members: Vec<(String, JsonNode)>,
}

impl JsonObject {
    pub fn new() -> Self {
        JsonObject::default()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &JsonNode)> {
        self.members.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn members(&self) -> &[(String, JsonNode)] {
        &self.members
    }

    /// The indexer getter: exact name first, then OrdinalIgnoreCase.
    pub fn get(&self, name: &str) -> Option<&JsonNode> {
        self.position(name).map(|i| &self.members[i].1)
    }

    fn position(&self, name: &str) -> Option<usize> {
        self.members
            .iter()
            .position(|(k, _)| k == name)
            .or_else(|| self.members.iter().position(|(k, _)| eq_ignore_case(k, name)))
    }

    /// The indexer setter: replaces a matching member in place, else appends.
    pub fn insert(&mut self, name: impl Into<String>, value: JsonNode) {
        let name = name.into();
        match self.position(&name) {
            Some(i) => self.members[i].1 = value,
            None => self.members.push((name, value)),
        }
    }

    /// Appends without checking names (the parser path; duplicates are refused before).
    pub(crate) fn push_raw(&mut self, name: String, value: JsonNode) {
        self.members.push((name, value));
    }

    /// `ToJsonString()` with the default writer.
    pub fn to_json_string(&self) -> String {
        apfs_json::to_compact(self).expect("JSON object serialization")
    }
}

impl JsonNode {
    pub fn is_null(&self) -> bool {
        matches!(self, JsonNode::Null)
    }

    pub fn as_object(&self) -> Option<&JsonObject> {
        match self {
            JsonNode::Object(o) => Some(o),
            _ => None,
        }
    }

    /// `GetValue<string>()` (strings only).
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonNode::String(s) => Some(s),
            _ => None,
        }
    }

    /// `GetValue<long>()`: Utf8Parser over the whole number text.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonNode::Number(text) => parse_signed(text).and_then(|v| i64::try_from(v).ok()),
            _ => None,
        }
    }

    /// `GetValue<int>()`.
    pub fn as_i32(&self) -> Option<i32> {
        self.as_i64().and_then(|v| i32::try_from(v).ok())
    }

    /// The node built from a parsed element (numbers keep their text).
    pub fn from_element(element: &JsonElement) -> JsonNode {
        match element.kind() {
            JsonValueKind::Null => JsonNode::Null,
            JsonValueKind::True => JsonNode::Bool(true),
            JsonValueKind::False => JsonNode::Bool(false),
            JsonValueKind::Number => JsonNode::Number(element.raw_text().to_string()),
            JsonValueKind::String => JsonNode::String(element.get_string().ok().flatten().unwrap_or_default().to_string()),
            JsonValueKind::Array => {
                JsonNode::Array(element.array().map(|items| items.iter().map(JsonNode::from_element).collect()).unwrap_or_default())
            }
            JsonValueKind::Object => {
                let mut object = JsonObject::new();
                for (k, v) in element.properties().unwrap_or_default() {
                    object.push_raw(k.clone(), JsonNode::from_element(v));
                }
                JsonNode::Object(object)
            }
        }
    }

    /// `JsonNode.Parse(text)` (strict RFC 8259, depth 64).
    pub fn parse(text: &str) -> Result<JsonNode, String> {
        JsonElement::parse(text).map(|e| JsonNode::from_element(&e)).map_err(|e| e.0)
    }

    /// `SerializeToNode(value)`: the value written by the STJ writer, read back.
    pub fn from_serialize<T: Serialize + ?Sized>(value: &T) -> Result<JsonNode, String> {
        let text = apfs_json::to_compact(value).map_err(|e| e.to_string())?;
        JsonNode::parse(&text)
    }

    /// `ToJsonString()` with the default writer.
    pub fn to_json_string(&self) -> String {
        apfs_json::to_compact(self).expect("JSON node serialization")
    }
}

/// Utf8Parser signed integer: optional `-`, digits only.
pub(crate) fn parse_signed(text: &str) -> Option<i128> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if digits.is_empty() || digits.len() > 30 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: i128 = digits.parse().ok()?;
    Some(if negative { -value } else { value })
}

/// Utf8Parser unsigned integer: digits only.
pub(crate) fn parse_unsigned(text: &str) -> Option<u128> {
    if text.is_empty() || text.len() > 30 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl Serialize for JsonNode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            JsonNode::Null => serializer.serialize_unit(),
            JsonNode::Bool(b) => serializer.serialize_bool(*b),
            JsonNode::Number(text) => serde_json::value::RawValue::from_string(text.clone())
                .map_err(serde::ser::Error::custom)?
                .serialize(serializer),
            JsonNode::String(s) => serializer.serialize_str(s),
            JsonNode::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            JsonNode::Object(o) => o.serialize(serializer),
        }
    }
}

impl Serialize for JsonObject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.members.len()))?;
        for (k, v) in &self.members {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl From<&str> for JsonNode {
    fn from(value: &str) -> Self {
        JsonNode::String(value.to_string())
    }
}

impl From<String> for JsonNode {
    fn from(value: String) -> Self {
        JsonNode::String(value)
    }
}

impl From<bool> for JsonNode {
    fn from(value: bool) -> Self {
        JsonNode::Bool(value)
    }
}

impl From<i64> for JsonNode {
    fn from(value: i64) -> Self {
        JsonNode::Number(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_number_text_and_reescapes_strings() {
        let node = JsonNode::parse(r#"{"x":1.50,"y":-0,"s":"é<"}"#).unwrap();
        assert_eq!(node.to_json_string(), r#"{"x":1.50,"y":-0,"s":"\u00E9\u003C"}"#);
        let object = node.as_object().unwrap();
        assert_eq!(object.get("X"), Some(&JsonNode::Number("1.50".into())));
    }
}
