//! Serde helpers that reproduce System.Text.Json converters and attributes used by Core records.

use crate::net::{parse_canonical_u64, TimeSpan, TICKS_PER_DAY, TICKS_PER_SECOND};
use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::{Serialize, Serializer};
use std::fmt;

/// `ApfsUInt64StringConverter`: a u64 written as its decimal string; reading requires the
/// canonical decimal spelling.
pub mod u64_string {
    use super::*;

    pub const MESSAGE: &str = "Expected a canonical unsigned 64-bit decimal string.";

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = u64;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(MESSAGE)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<u64, E> {
                parse_canonical_u64(v).ok_or_else(|| E::custom(MESSAGE))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<u64, E> {
                Err(E::custom(MESSAGE))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<u64, E> {
                Err(E::custom(MESSAGE))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<u64, E> {
                Err(E::custom(MESSAGE))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<u64, E> {
                Err(E::custom(MESSAGE))
            }
            fn visit_unit<E: de::Error>(self) -> Result<u64, E> {
                Err(E::custom(MESSAGE))
            }
            fn visit_none<E: de::Error>(self) -> Result<u64, E> {
                Err(E::custom(MESSAGE))
            }
            // The 1.0.7 converter refuses every non-string token with the same message.
            fn visit_seq<A: de::SeqAccess<'de>>(self, _: A) -> Result<u64, A::Error> {
                Err(de::Error::custom(MESSAGE))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, _: A) -> Result<u64, A::Error> {
                Err(de::Error::custom(MESSAGE))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// `[JsonRequired]` on a nullable member: the member must be present, `null` is allowed.
/// (Serde treats a missing `Option` as `None` unless a `deserialize_with` is given.)
pub fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// `TimeSpan` is written with the invariant "c" format, as System.Text.Json does.
impl Serialize for TimeSpan {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for TimeSpan {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = TimeSpan;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a TimeSpan in the constant (\"c\") format")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<TimeSpan, E> {
                parse_time_span_c(v).ok_or_else(|| E::custom("The JSON value is not in a supported TimeSpan format."))
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// `TimeSpan.ParseExact(text, "c")` grammar: `[-]{ d | [d.]hh:mm[:ss[.fffffff]] }`.
pub fn parse_time_span_c(text: &str) -> Option<TimeSpan> {
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    fn digits(s: &str) -> Option<i64> {
        if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let ticks = if !body.contains(':') {
        let days = digits(body)?;
        if days > 10_675_199 {
            return None;
        }
        days * TICKS_PER_DAY
    } else {
        let (days, clock) = match body.split_once(':') {
            Some((head, _)) if head.contains('.') => {
                let (d, rest) = body.split_once('.')?;
                (digits(d)?, rest)
            }
            _ => (0, body),
        };
        let mut parts = clock.splitn(3, ':');
        let hours = digits(parts.next()?)?;
        let minutes = digits(parts.next()?)?;
        let (seconds, fraction) = match parts.next() {
            None => (0, 0),
            Some(rest) => match rest.split_once('.') {
                None => (digits(rest)?, 0),
                Some((s, f)) => {
                    if f.is_empty() || f.len() > 7 || !f.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    let mut value: i64 = f.parse().ok()?;
                    for _ in f.len()..7 {
                        value *= 10;
                    }
                    (digits(s)?, value)
                }
            },
        };
        if hours > 23 || minutes > 59 || seconds > 59 || days > 10_675_199 {
            return None;
        }
        days * TICKS_PER_DAY + ((hours * 60 + minutes) * 60 + seconds) * TICKS_PER_SECOND + fraction
    };
    Some(TimeSpan::from_ticks(if negative { -ticks } else { ticks }))
}

/// `JsonSerializer.Serialize(value)` with default options (compact).
pub fn to_json<T: Serialize + ?Sized>(value: &T) -> String {
    apfs_json::to_compact(value).expect("Core records always serialize")
}

/// `"selected-v1:" + lower hex SHA-256(UTF-8 JSON)`.
pub fn selected_contract(json: &str) -> String {
    format!("selected-v1:{}", crate::net::sha256_hex_lower(json))
}

pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

/// A non-nullable 1.0.7 reference member (string or record) read by System.Text.Json: JSON `null`
/// is accepted and leaves the member null, which every Core validator treats like the empty
/// value. Use with `#[serde(default, deserialize_with = "...")]` so a missing member behaves the
/// same way (STJ leaves missing constructor parameters at their default).
pub fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

