//! Typed reads with the pipe's System.Text.Json semantics, over a [`JsonNode`]:
//! - member names match exactly, then OrdinalIgnoreCase (`PropertyNameCaseInsensitive`);
//! - integers are read from the number text by Utf8Parser rules (`-0` is 0 for signed types, no
//!   sign for unsigned types, no fraction or exponent), never through a double;
//! - strings, booleans and numbers never convert into each other, and `null` is only accepted by
//!   nullable members;
//! - `JsonElement` members ([`RawJson`]) receive the member's exact JSON text.

use crate::node::{parse_signed, parse_unsigned, JsonNode};
use apfs_model::element::JsonElement;
use crate::text::eq_ic as eq_ignore_case;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;

/// The JsonException a typed read produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeError(pub String);

impl fmt::Display for DeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeError {}

impl de::Error for DeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        DeError(msg.to_string())
    }
}

/// `node.Deserialize<T>(pipe options)`.
pub fn from_node<T: DeserializeOwned>(node: &JsonNode) -> Result<T, DeError> {
    T::deserialize(NodeDeserializer { node })
}

pub(crate) const RAW_TOKEN: &str = "$apfs_ipc::RawJson";

/// A `JsonElement` member: the exact JSON (numbers keep their text) of what was read.
#[derive(Clone, Debug, PartialEq)]
pub struct RawJson(pub JsonElement);

impl RawJson {
    pub fn parse(text: &str) -> Result<RawJson, String> {
        JsonElement::parse(text).map(RawJson).map_err(|e| e.0)
    }

    pub fn element(&self) -> &JsonElement {
        &self.0
    }

    pub fn text(&self) -> String {
        self.0.to_compact_string()
    }
}

impl Serialize for RawJson {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RawJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawJson;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<RawJson, E> {
                RawJson::parse(v).map_err(E::custom)
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<RawJson, D::Error> {
                <JsonElement as Deserialize>::deserialize(d).map(RawJson)
            }
        }
        deserializer.deserialize_newtype_struct(RAW_TOKEN, V)
    }
}

#[derive(Clone, Copy)]
pub struct NodeDeserializer<'a> {
    pub node: &'a JsonNode,
}

impl NodeDeserializer<'_> {
    fn kind(&self) -> &'static str {
        match self.node {
            JsonNode::Null => "Null",
            JsonNode::Bool(true) => "True",
            JsonNode::Bool(false) => "False",
            JsonNode::Number(_) => "Number",
            JsonNode::String(_) => "String",
            JsonNode::Array(_) => "StartArray",
            JsonNode::Object(_) => "StartObject",
        }
    }

    fn mismatch(&self, expected: &str) -> DeError {
        DeError(format!("The JSON value could not be converted to {expected} (token {}).", self.kind()))
    }

    fn signed(&self, expected: &str, min: i128, max: i128) -> Result<i128, DeError> {
        match self.node {
            JsonNode::Number(text) => parse_signed(text).filter(|v| (min..=max).contains(v)).ok_or_else(|| self.mismatch(expected)),
            _ => Err(self.mismatch(expected)),
        }
    }

    fn unsigned(&self, expected: &str, max: u128) -> Result<u128, DeError> {
        match self.node {
            JsonNode::Number(text) => parse_unsigned(text).filter(|v| *v <= max).ok_or_else(|| self.mismatch(expected)),
            _ => Err(self.mismatch(expected)),
        }
    }

    fn double(&self) -> Result<f64, DeError> {
        match self.node {
            JsonNode::Number(text) => text.parse::<f64>().ok().filter(|v| v.is_finite()).ok_or_else(|| self.mismatch("System.Double")),
            _ => Err(self.mismatch("System.Double")),
        }
    }
}

macro_rules! signed_method {
    ($method:ident, $visit:ident, $ty:ty, $name:literal) => {
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
            let v = self.signed($name, <$ty>::MIN as i128, <$ty>::MAX as i128)?;
            visitor.$visit(v as $ty)
        }
    };
}

macro_rules! unsigned_method {
    ($method:ident, $visit:ident, $ty:ty, $name:literal) => {
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
            let v = self.unsigned($name, <$ty>::MAX as u128)?;
            visitor.$visit(v as $ty)
        }
    };
}

impl<'de> Deserializer<'de> for NodeDeserializer<'_> {
    type Error = DeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Null => visitor.visit_unit(),
            JsonNode::Bool(b) => visitor.visit_bool(*b),
            JsonNode::Number(text) => {
                if let Some(u) = parse_unsigned(text).and_then(|v| u64::try_from(v).ok()) {
                    visitor.visit_u64(u)
                } else if let Some(i) = parse_signed(text).and_then(|v| i64::try_from(v).ok()) {
                    visitor.visit_i64(i)
                } else {
                    visitor.visit_f64(self.double()?)
                }
            }
            JsonNode::String(s) => visitor.visit_str(s),
            JsonNode::Array(items) => visitor.visit_seq(Items { items: items.iter() }),
            JsonNode::Object(o) => visitor.visit_map(Members { items: o.members().iter(), fields: None, pending: None }),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Bool(b) => visitor.visit_bool(*b),
            _ => Err(self.mismatch("System.Boolean")),
        }
    }

    signed_method!(deserialize_i8, visit_i8, i8, "System.SByte");
    signed_method!(deserialize_i16, visit_i16, i16, "System.Int16");
    signed_method!(deserialize_i32, visit_i32, i32, "System.Int32");
    signed_method!(deserialize_i64, visit_i64, i64, "System.Int64");
    signed_method!(deserialize_i128, visit_i128, i128, "System.Int128");
    unsigned_method!(deserialize_u8, visit_u8, u8, "System.Byte");
    unsigned_method!(deserialize_u16, visit_u16, u16, "System.UInt16");
    unsigned_method!(deserialize_u32, visit_u32, u32, "System.UInt32");
    unsigned_method!(deserialize_u64, visit_u64, u64, "System.UInt64");
    unsigned_method!(deserialize_u128, visit_u128, u128, "System.UInt128");

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        visitor.visit_f32(self.double()? as f32)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        visitor.visit_f64(self.double()?)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::String(s) if s.encode_utf16().count() == 1 => visitor.visit_char(s.chars().next().unwrap_or_default()),
            _ => Err(self.mismatch("System.Char")),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::String(s) => visitor.visit_str(s),
            _ => Err(self.mismatch("System.String")),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Null => visitor.visit_unit(),
            _ => Err(self.mismatch("null")),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, DeError> {
        if name == RAW_TOKEN {
            return visitor.visit_string(self.node.to_json_string());
        }
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Array(items) => visitor.visit_seq(Items { items: items.iter() }),
            _ => Err(self.mismatch("a collection")),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, _len: usize, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Object(o) => visitor.visit_map(Members { items: o.members().iter(), fields: None, pending: None }),
            _ => Err(self.mismatch("a dictionary")),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::Object(o) => visitor.visit_map(Members { items: o.members().iter(), fields: Some(fields), pending: None }),
            _ => Err(self.mismatch(name)),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, DeError> {
        match self.node {
            JsonNode::String(s) => {
                let canonical = canonical(s, variants);
                visitor.visit_enum(Variant { name: canonical.to_string(), payload: None })
            }
            JsonNode::Object(o) if o.members().len() == 1 => {
                let (k, v) = &o.members()[0];
                visitor.visit_enum(Variant { name: canonical(k, variants).to_string(), payload: Some(v) })
            }
            _ => Err(self.mismatch(name)),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, DeError> {
        visitor.visit_unit()
    }
}

fn canonical<'n>(name: &'n str, fields: &'static [&'static str]) -> &'n str {
    if let Some(exact) = fields.iter().find(|f| **f == name) {
        return exact;
    }
    if let Some(found) = fields.iter().find(|f| eq_ignore_case(f, name)) {
        return found;
    }
    name
}

struct Members<'a> {
    items: std::slice::Iter<'a, (String, JsonNode)>,
    fields: Option<&'static [&'static str]>,
    pending: Option<&'a JsonNode>,
}

impl<'de> MapAccess<'de> for Members<'_> {
    type Error = DeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, DeError> {
        match self.items.next() {
            None => Ok(None),
            Some((name, value)) => {
                self.pending = Some(value);
                let name = match self.fields {
                    Some(fields) => canonical(name, fields),
                    None => name.as_str(),
                };
                seed.deserialize(name.to_string().into_deserializer()).map(Some)
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, DeError> {
        let node = self.pending.take().ok_or_else(|| DeError("value requested before key".into()))?;
        seed.deserialize(NodeDeserializer { node })
    }
}

struct Items<'a> {
    items: std::slice::Iter<'a, JsonNode>,
}

impl<'de> SeqAccess<'de> for Items<'_> {
    type Error = DeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, DeError> {
        match self.items.next() {
            None => Ok(None),
            Some(node) => seed.deserialize(NodeDeserializer { node }).map(Some),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.items.len())
    }
}

struct Variant<'a> {
    name: String,
    payload: Option<&'a JsonNode>,
}

impl<'de, 'a> EnumAccess<'de> for Variant<'a> {
    type Error = DeError;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self), DeError> {
        let value = seed.deserialize(self.name.clone().into_deserializer())?;
        Ok((value, self))
    }
}

impl<'de> VariantAccess<'de> for Variant<'_> {
    type Error = DeError;

    fn unit_variant(self) -> Result<(), DeError> {
        match self.payload {
            None | Some(JsonNode::Null) => Ok(()),
            Some(_) => Err(DeError("unexpected payload for unit variant".into())),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, DeError> {
        let node = self.payload.ok_or_else(|| DeError("missing variant payload".into()))?;
        seed.deserialize(NodeDeserializer { node })
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, DeError> {
        let node = self.payload.ok_or_else(|| DeError("missing variant payload".into()))?;
        NodeDeserializer { node }.deserialize_seq(visitor)
    }

    fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, DeError> {
        let node = self.payload.ok_or_else(|| DeError("missing variant payload".into()))?;
        NodeDeserializer { node }.deserialize_struct("", fields, visitor)
    }
}

/// A non-nullable reference member: JSON `null` reads as the type's default (1.0.7 null).
pub fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::for_tests::from_str;

    #[derive(Deserialize, Debug, Default)]
    #[serde(rename_all = "PascalCase", default)]
    struct Probe {
        count: i32,
        size: Option<u64>,
        name: Option<String>,
        raw: Option<RawJson>,
    }

    #[test]
    fn stj_integer_and_name_rules() {
        let p: Probe = from_str(r#"{"COUNT":-0,"size":18446744073709551615,"Raw":{"a":1.50}}"#).unwrap();
        assert_eq!(p.count, 0);
        assert_eq!(p.size, Some(u64::MAX));
        assert_eq!(p.raw.unwrap().text(), r#"{"a":1.50}"#);
        assert!(from_str::<Probe>(r#"{"count":1.0}"#).is_err());
        assert!(from_str::<Probe>(r#"{"count":"1"}"#).is_err());
        assert!(from_str::<Probe>(r#"{"size":-0}"#).is_err());
        assert!(from_str::<Probe>(r#"{"count":null}"#).is_err());
        assert!(from_str::<Probe>(r#"{"name":1}"#).is_err());
    }
}
