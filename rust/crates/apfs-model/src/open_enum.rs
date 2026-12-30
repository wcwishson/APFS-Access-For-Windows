//! A 1.0.7 enum member as System.Text.Json reads it without a string converter: any Int32 is
//! accepted, including values the enum does not define (1.0.7 enums are open, and validation code
//! calls `Enum.IsDefined`). Records whose 1.0.7 validation sees undefined values use
//! [`NetEnum<E>`] instead of the closed Rust enum so an undefined value reaches that validation
//! exactly as it does in 1.0.7; [`NetEnum::get`] returns the defined member, if any.
//!
//! Every enum declared with `net_enum!` implements [`NetEnumType`].

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::marker::PhantomData;

/// A Core enum declared with `net_enum!` (an `i32` representation).
pub trait NetEnumType: Copy + Serialize + fmt::Debug + 'static {
    fn to_i32(self) -> i32;
    fn from_i32(value: i32) -> Option<Self>;
    fn member_name(self) -> &'static str;
}

/// An open 1.0.7 enum value: a defined member of `E` or any other Int32.
pub struct NetEnum<E> {
    value: i32,
    _member: PhantomData<E>,
}

impl<E: NetEnumType> NetEnum<E> {
    pub fn new(member: E) -> Self {
        NetEnum { value: member.to_i32(), _member: PhantomData }
    }

    /// The defined member, if the value is one.
    pub fn get(self) -> Option<E> {
        E::from_i32(self.value)
    }

    pub fn is(self, member: E) -> bool {
        self.value == member.to_i32()
    }
}

impl<E> NetEnum<E> {
    /// `(E)value` for any Int32.
    pub const fn from_raw(value: i32) -> Self {
        NetEnum { value, _member: PhantomData }
    }
}

impl<E> Clone for NetEnum<E> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<E> Copy for NetEnum<E> {}

impl<E> PartialEq for NetEnum<E> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<E> Eq for NetEnum<E> {}

impl<E> std::hash::Hash for NetEnum<E> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl<E: NetEnumType> PartialEq<E> for NetEnum<E> {
    fn eq(&self, other: &E) -> bool {
        self.value == other.to_i32()
    }
}

/// `default(E)`: the value 0.
impl<E> Default for NetEnum<E> {
    fn default() -> Self {
        NetEnum { value: 0, _member: PhantomData }
    }
}

impl<E: NetEnumType> From<E> for NetEnum<E> {
    fn from(member: E) -> Self {
        NetEnum::new(member)
    }
}

impl<E: NetEnumType> fmt::Debug for NetEnum<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.get() {
            Some(member) => f.write_str(member.member_name()),
            None => write!(f, "{}", self.value),
        }
    }
}

/// `Enum.ToString()`: the member name, or the number for an undefined value.
impl<E: NetEnumType> fmt::Display for NetEnum<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl<E: NetEnumType> Serialize for NetEnum<E> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.get() {
            Some(member) => member.serialize(serializer),
            None => serializer.serialize_i32(self.value),
        }
    }
}

impl<'de, E> Deserialize<'de> for NetEnum<E> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(NetEnum { value: i32::deserialize(deserializer)?, _member: PhantomData })
    }
}
