//! `JsonNamingPolicy.CamelCase` as a serialization adapter.
//!
//! Core records derive serde with their 1.0.7 property names (PascalCase), which is the shape
//! `JsonSerializer` writes with default options (contract hashes, the permission store). The
//! pipe codec, the image-repair store and CLI JSON use `PropertyNamingPolicy = CamelCase`;
//! wrapping a value in [`CamelCase`] renames every struct field with System.Text.Json's exact
//! camel-casing algorithm (`UUID` -> `uuid`, `IOStats` -> `ioStats`). Dictionary keys are not
//! renamed (STJ's DictionaryKeyPolicy is null), and names given explicitly with
//! `[JsonPropertyName]` are already camel case, which the algorithm leaves unchanged.

use serde::ser::{
    Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant, Serializer,
};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// Serializes the wrapped value with camel-cased member names.
pub struct CamelCase<'a, T: ?Sized>(pub &'a T);

impl<T: Serialize + ?Sized> Serialize for CamelCase<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(CamelSerializer::<S, false> { inner: serializer })
    }
}

/// [`CamelCase`] with enum members written by name (`JsonStringEnumConverter`), as the CLI prints them.
pub struct CamelCaseNames<'a, T: ?Sized>(pub &'a T);

impl<T: Serialize + ?Sized> Serialize for CamelCaseNames<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(CamelSerializer::<S, true> { inner: serializer })
    }
}

/// Marks a `net_enum!` member in `serialize_newtype_struct`: a number unless names are asked for.
pub const ENUM_TAG: &str = "enum:";

/// `JsonCamelCaseNamingPolicy.ConvertName`.
pub fn camel_case(name: &str) -> String {
    let mut chars: Vec<char> = name.chars().collect();
    if chars.is_empty() || !chars[0].is_uppercase() {
        return name.to_string();
    }
    for i in 0..chars.len() {
        if i == 1 && !chars[i].is_uppercase() {
            break;
        }
        let has_next = i + 1 < chars.len();
        if i > 0 && has_next && !chars[i + 1].is_uppercase() {
            if chars[i + 1] == ' ' {
                chars[i] = apfs_win::ordinal::lower(chars[i]);
            }
            break;
        }
        chars[i] = apfs_win::ordinal::lower(chars[i]);
    }
    chars.into_iter().collect()
}

/// Interned camel-case names (serde field keys must be `&'static str`; the set is finite).
fn camel_static(name: &'static str) -> &'static str {
    static CACHE: OnceLock<Mutex<HashMap<&'static str, &'static str>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(found) = guard.get(name) {
        return found;
    }
    let converted = camel_case(name);
    let value: &'static str = if converted == name { name } else { Box::leak(converted.into_boxed_str()) };
    guard.insert(name, value);
    value
}

struct Wrap<'a, T: ?Sized, const NAMES: bool>(&'a T);

impl<T: Serialize + ?Sized, const NAMES: bool> Serialize for Wrap<'_, T, NAMES> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(CamelSerializer::<S, NAMES> { inner: serializer })
    }
}

struct CamelSerializer<S, const NAMES: bool> {
    inner: S,
}

struct Compound<C, const NAMES: bool> {
    inner: C,
}

impl<S: Serializer, const NAMES: bool> Serializer for CamelSerializer<S, NAMES> {
    type Ok = S::Ok;
    type Error = S::Error;
    type SerializeSeq = Compound<S::SerializeSeq, NAMES>;
    type SerializeTuple = Compound<S::SerializeTuple, NAMES>;
    type SerializeTupleStruct = Compound<S::SerializeTupleStruct, NAMES>;
    type SerializeTupleVariant = Compound<S::SerializeTupleVariant, NAMES>;
    type SerializeMap = Compound<S::SerializeMap, NAMES>;
    type SerializeStruct = Compound<S::SerializeStruct, NAMES>;
    type SerializeStructVariant = Compound<S::SerializeStructVariant, NAMES>;

    fn serialize_bool(self, v: bool) -> Result<S::Ok, S::Error> {
        self.inner.serialize_bool(v)
    }
    fn serialize_i8(self, v: i8) -> Result<S::Ok, S::Error> {
        self.inner.serialize_i8(v)
    }
    fn serialize_i16(self, v: i16) -> Result<S::Ok, S::Error> {
        self.inner.serialize_i16(v)
    }
    fn serialize_i32(self, v: i32) -> Result<S::Ok, S::Error> {
        self.inner.serialize_i32(v)
    }
    fn serialize_i64(self, v: i64) -> Result<S::Ok, S::Error> {
        self.inner.serialize_i64(v)
    }
    fn serialize_i128(self, v: i128) -> Result<S::Ok, S::Error> {
        self.inner.serialize_i128(v)
    }
    fn serialize_u8(self, v: u8) -> Result<S::Ok, S::Error> {
        self.inner.serialize_u8(v)
    }
    fn serialize_u16(self, v: u16) -> Result<S::Ok, S::Error> {
        self.inner.serialize_u16(v)
    }
    fn serialize_u32(self, v: u32) -> Result<S::Ok, S::Error> {
        self.inner.serialize_u32(v)
    }
    fn serialize_u64(self, v: u64) -> Result<S::Ok, S::Error> {
        self.inner.serialize_u64(v)
    }
    fn serialize_u128(self, v: u128) -> Result<S::Ok, S::Error> {
        self.inner.serialize_u128(v)
    }
    fn serialize_f32(self, v: f32) -> Result<S::Ok, S::Error> {
        self.inner.serialize_f32(v)
    }
    fn serialize_f64(self, v: f64) -> Result<S::Ok, S::Error> {
        self.inner.serialize_f64(v)
    }
    fn serialize_char(self, v: char) -> Result<S::Ok, S::Error> {
        self.inner.serialize_char(v)
    }
    fn serialize_str(self, v: &str) -> Result<S::Ok, S::Error> {
        self.inner.serialize_str(v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<S::Ok, S::Error> {
        self.inner.serialize_bytes(v)
    }
    fn serialize_none(self) -> Result<S::Ok, S::Error> {
        self.inner.serialize_none()
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<S::Ok, S::Error> {
        self.inner.serialize_some(&Wrap::<_, NAMES>(value))
    }
    fn serialize_unit(self) -> Result<S::Ok, S::Error> {
        self.inner.serialize_unit()
    }
    fn serialize_unit_struct(self, name: &'static str) -> Result<S::Ok, S::Error> {
        self.inner.serialize_unit_struct(name)
    }
    fn serialize_unit_variant(self, name: &'static str, index: u32, variant: &'static str) -> Result<S::Ok, S::Error> {
        self.inner.serialize_unit_variant(name, index, variant)
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, name: &'static str, value: &T) -> Result<S::Ok, S::Error> {
        if let (true, Some(member)) = (NAMES, name.strip_prefix(ENUM_TAG)) {
            return self.inner.serialize_str(member);
        }
        self.inner.serialize_newtype_struct(name, &Wrap::<_, NAMES>(value))
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<S::Ok, S::Error> {
        self.inner.serialize_newtype_variant(name, index, variant, &Wrap::<_, NAMES>(value))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, S::Error> {
        Ok(Compound { inner: self.inner.serialize_seq(len)? })
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, S::Error> {
        Ok(Compound { inner: self.inner.serialize_tuple(len)? })
    }
    fn serialize_tuple_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, S::Error> {
        Ok(Compound { inner: self.inner.serialize_tuple_struct(name, len)? })
    }
    fn serialize_tuple_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, S::Error> {
        Ok(Compound { inner: self.inner.serialize_tuple_variant(name, index, variant, len)? })
    }
    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, S::Error> {
        Ok(Compound { inner: self.inner.serialize_map(len)? })
    }
    fn serialize_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeStruct, S::Error> {
        Ok(Compound { inner: self.inner.serialize_struct(name, len)? })
    }
    fn serialize_struct_variant(
        self,
        name: &'static str,
        index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, S::Error> {
        Ok(Compound { inner: self.inner.serialize_struct_variant(name, index, variant, len)? })
    }
    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

impl<C: SerializeSeq, const NAMES: bool> SerializeSeq for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_element(&Wrap::<_, NAMES>(value))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

impl<C: SerializeTuple, const NAMES: bool> SerializeTuple for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_element(&Wrap::<_, NAMES>(value))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

impl<C: SerializeTupleStruct, const NAMES: bool> SerializeTupleStruct for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_field(&Wrap::<_, NAMES>(value))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

impl<C: SerializeTupleVariant, const NAMES: bool> SerializeTupleVariant for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_field(&Wrap::<_, NAMES>(value))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

impl<C: SerializeMap, const NAMES: bool> SerializeMap for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), C::Error> {
        self.inner.serialize_key(key)
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_value(&Wrap::<_, NAMES>(value))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

impl<C: SerializeStruct, const NAMES: bool> SerializeStruct for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_field(camel_static(key), &Wrap::<_, NAMES>(value))
    }
    fn skip_field(&mut self, key: &'static str) -> Result<(), C::Error> {
        self.inner.skip_field(camel_static(key))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

impl<C: SerializeStructVariant, const NAMES: bool> SerializeStructVariant for Compound<C, NAMES> {
    type Ok = C::Ok;
    type Error = C::Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), C::Error> {
        self.inner.serialize_field(camel_static(key), &Wrap::<_, NAMES>(value))
    }
    fn skip_field(&mut self, key: &'static str) -> Result<(), C::Error> {
        self.inner.skip_field(camel_static(key))
    }
    fn end(self) -> Result<C::Ok, C::Error> {
        self.inner.end()
    }
}

#[cfg(test)]
mod tests {
    use super::camel_case;

    #[test]
    fn matches_system_text_json_policy() {
        for (input, expected) in [
            ("VolumeId", "volumeId"),
            ("UUID", "uuid"),
            ("IOStats", "ioStats"),
            ("ID", "id"),
            ("A", "a"),
            ("already", "already"),
            ("ABc", "aBc"),
            ("URLValue", "urlValue"),
            ("X Y", "x Y"),
            ("", ""),
        ] {
            assert_eq!(camel_case(input), expected, "{input}");
        }
    }
}
