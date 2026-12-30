//! Reading with System.Text.Json semantics: an ordered value tree that keeps duplicate keys
//! (so they can be refused), optional case-insensitive member matching for typed reads, and a
//! depth limit of 64 like JsonSerializerOptions.MaxDepth.

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use std::fmt;

/// A parsed JSON value that keeps member order and duplicate members.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl serde::Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(value) => serializer.serialize_bool(*value),
            Value::Number(value) => value.serialize(serializer),
            Value::String(value) => serializer.serialize_str(value),
            Value::Array(values) => serializer.collect_seq(values),
            Value::Object(members) => serializer.collect_map(members.iter().map(|(name, value)| (name, value))),
        }
    }
}

impl Value {
    /// Member lookup like JsonElement.TryGetProperty (exact, ordinal; last duplicate wins).
    pub fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(n) => n.as_i64(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
}

impl<'de> de::Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::Number(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::Number(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
                serde_json::Number::from_f64(v).map(Value::Number).ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }
            fn visit_string<E>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut members = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    members.push((key, value));
                }
                Ok(Value::Object(members))
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

/// How duplicate member names are treated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplicates {
    /// JsonSerializer default: the last occurrence wins.
    LastWins,
    /// Refuse a repeated name (exact, ordinal) anywhere in the document.
    RejectOrdinal,
    /// Refuse names that differ only by case anywhere in the document (the IPC rule).
    RejectIgnoreCase,
}

/// Reading options; mirror the JsonSerializerOptions each 1.0.7 reader uses.
#[derive(Clone, Copy, Debug)]
pub struct ReadOptions {
    /// PropertyNameCaseInsensitive (also applies to string enum names).
    pub case_insensitive: bool,
    pub duplicates: Duplicates,
    /// JsonSerializerOptions.MaxDepth (64 by default).
    pub max_depth: usize,
}

impl Default for ReadOptions {
    fn default() -> Self {
        Self { case_insensitive: false, duplicates: Duplicates::LastWins, max_depth: 64 }
    }
}

impl ReadOptions {
    /// The strict IPC reader: case-insensitive names, duplicates refused case-insensitively.
    pub const STRICT_IPC: ReadOptions =
        ReadOptions { case_insensitive: true, duplicates: Duplicates::RejectIgnoreCase, max_depth: 64 };
}

/// Read error with a path to the offending member.
#[derive(Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

/// Parses text into a [`Value`], applying the duplicate and depth rules.
pub fn parse(text: &str, options: &ReadOptions) -> Result<Value, Error> {
    let value: Value = serde_json::from_str(text).map_err(|e| Error(format!("invalid JSON: {e}")))?;
    check(&value, options, 0)?;
    Ok(value)
}

/// Parses UTF-8 bytes (a leading BOM is refused, as the pipe codec does).
pub fn parse_bytes(bytes: &[u8], options: &ReadOptions) -> Result<Value, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error("invalid UTF-8".into()))?;
    parse(text, options)
}

fn check(value: &Value, options: &ReadOptions, depth: usize) -> Result<(), Error> {
    match value {
        Value::Array(items) => {
            if depth + 1 > options.max_depth {
                return Err(Error(format!("maximum depth {} exceeded", options.max_depth)));
            }
            items.iter().try_for_each(|item| check(item, options, depth + 1))
        }
        Value::Object(members) => {
            if depth + 1 > options.max_depth {
                return Err(Error(format!("maximum depth {} exceeded", options.max_depth)));
            }
            match options.duplicates {
                Duplicates::LastWins => {}
                Duplicates::RejectOrdinal => {
                    for (i, (name, _)) in members.iter().enumerate() {
                        if members[..i].iter().any(|(other, _)| other == name) {
                            return Err(Error(format!("duplicate member '{name}'")));
                        }
                    }
                }
                Duplicates::RejectIgnoreCase => {
                    for (i, (name, _)) in members.iter().enumerate() {
                        if members[..i].iter().any(|(other, _)| eq_ignore_case(other, name)) {
                            return Err(Error(format!("duplicate member '{name}'")));
                        }
                    }
                }
            }
            members.iter().try_for_each(|(_, v)| check(v, options, depth + 1))
        }
        _ => Ok(()),
    }
}

/// OrdinalIgnoreCase: compare by simple uppercase mapping per UTF-16 unit.
pub fn eq_ignore_case(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    let upper = |s: &str| -> Vec<char> { s.chars().map(simple_upper).collect() };
    upper(a) == upper(b)
}

fn simple_upper(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// Typed read of text with the given options.
pub fn from_str<T: DeserializeOwned>(text: &str, options: &ReadOptions) -> Result<T, Error> {
    let value = parse(text, options)?;
    from_value(&value, options)
}

/// Typed read of an already parsed value.
pub fn from_value<T: DeserializeOwned>(value: &Value, options: &ReadOptions) -> Result<T, Error> {
    T::deserialize(ValueDeserializer { value, options })
}

/// serde Deserializer over a [`Value`]. Duplicate members resolve to the last occurrence; struct
/// member names and enum variant names match case-insensitively when the options say so.
pub struct ValueDeserializer<'a> {
    value: &'a Value,
    options: &'a ReadOptions,
}

impl<'a> ValueDeserializer<'a> {
    fn type_error(&self, expected: &str) -> Error {
        Error(format!("expected {expected}, found {}", self.value.kind()))
    }
}

fn last_wins(members: &[(String, Value)]) -> Vec<(&str, &Value)> {
    let mut out: Vec<(&str, &Value)> = Vec::with_capacity(members.len());
    for (name, value) in members {
        if let Some(slot) = out.iter_mut().find(|(n, _)| *n == name.as_str()) {
            slot.1 = value;
        } else {
            out.push((name.as_str(), value));
        }
    }
    out
}

fn canonical_name<'n>(name: &'n str, fields: &'static [&'static str], case_insensitive: bool) -> &'n str
where
    'static: 'n,
{
    if let Some(exact) = fields.iter().find(|f| **f == name) {
        return exact;
    }
    if case_insensitive {
        if let Some(found) = fields.iter().find(|f| eq_ignore_case(f, name)) {
            return found;
        }
    }
    name
}

struct Members<'a> {
    items: std::vec::IntoIter<(&'a str, &'a Value)>,
    pending: Option<&'a Value>,
    fields: Option<&'static [&'static str]>,
    options: &'a ReadOptions,
}

impl<'de, 'a> MapAccess<'de> for Members<'a> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Error> {
        match self.items.next() {
            None => Ok(None),
            Some((name, value)) => {
                self.pending = Some(value);
                let name = match self.fields {
                    Some(fields) => canonical_name(name, fields, self.options.case_insensitive),
                    None => name,
                };
                seed.deserialize(name.to_owned().into_deserializer()).map(Some)
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let value = self.pending.take().ok_or_else(|| Error("value requested before key".into()))?;
        seed.deserialize(ValueDeserializer { value, options: self.options })
    }
}

struct Items<'a> {
    items: std::slice::Iter<'a, Value>,
    options: &'a ReadOptions,
}

impl<'de, 'a> SeqAccess<'de> for Items<'a> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Error> {
        match self.items.next() {
            None => Ok(None),
            Some(value) => seed.deserialize(ValueDeserializer { value, options: self.options }).map(Some),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.items.len())
    }
}

struct Variant<'a> {
    name: String,
    payload: Option<&'a Value>,
    options: &'a ReadOptions,
}

impl<'de, 'a> EnumAccess<'de> for Variant<'a> {
    type Error = Error;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self), Error> {
        let name = seed.deserialize(self.name.clone().into_deserializer())?;
        Ok((name, self))
    }
}

impl<'de, 'a> VariantAccess<'de> for Variant<'a> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        match self.payload {
            None | Some(Value::Null) => Ok(()),
            Some(_) => Err(Error("unexpected payload for unit variant".into())),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        let value = self.payload.ok_or_else(|| Error("missing variant payload".into()))?;
        seed.deserialize(ValueDeserializer { value, options: self.options })
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        let value = self.payload.ok_or_else(|| Error("missing variant payload".into()))?;
        ValueDeserializer { value, options: self.options }.deserialize_seq(visitor)
    }

    fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, Error> {
        let value = self.payload.ok_or_else(|| Error("missing variant payload".into()))?;
        ValueDeserializer { value, options: self.options }.deserialize_struct("", fields, visitor)
    }
}

impl<'de, 'a> Deserializer<'de> for ValueDeserializer<'a> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            Value::Null => visitor.visit_unit(),
            Value::Bool(b) => visitor.visit_bool(*b),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    visitor.visit_u64(u)
                } else if let Some(i) = n.as_i64() {
                    visitor.visit_i64(i)
                } else {
                    visitor.visit_f64(n.as_f64().unwrap_or(f64::NAN))
                }
            }
            Value::String(s) => visitor.visit_str(s),
            Value::Array(items) => visitor.visit_seq(Items { items: items.iter(), options: self.options }),
            Value::Object(members) => visitor.visit_map(Members {
                items: last_wins(members).into_iter(),
                pending: None,
                fields: None,
                options: self.options,
            }),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        match self.value {
            Value::Object(members) => visitor.visit_map(Members {
                items: last_wins(members).into_iter(),
                pending: None,
                fields: Some(fields),
                options: self.options,
            }),
            _ => Err(self.type_error("object")),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let (name, payload) = match self.value {
            Value::String(s) => (s.as_str(), None),
            Value::Object(members) if members.len() == 1 => (members[0].0.as_str(), Some(&members[0].1)),
            _ => return Err(self.type_error("enum name")),
        };
        let name = canonical_name(name, variants, self.options.case_insensitive).to_owned();
        visitor.visit_enum(Variant { name, payload, options: self.options })
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.value {
            Value::Array(items) => visitor.visit_seq(Items { items: items.iter(), options: self.options }),
            _ => Err(self.type_error("array")),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct tuple tuple_struct map identifier ignored_any
    }
}
