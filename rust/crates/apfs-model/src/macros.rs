//! Declarative helpers for .NET integer enums.

/// Declares a 1.0.7 enum serialized as its integer value (System.Text.Json default), with
/// `Enum.ToString()` names through [`crate::net::EnumName`] and `Display`.
#[macro_export]
macro_rules! net_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($(#[$vmeta:meta])* $variant:ident = $value:expr),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde_repr::Deserialize_repr)]
        #[repr(i32)]
        $vis enum $name {
            $($(#[$vmeta])* $variant = $value),+
        }

        impl $name {
            /// Every defined member in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// `Enum.ToString()` for a defined member.
            pub fn name(self) -> &'static str {
                match self {
                    $($name::$variant => stringify!($variant)),+
                }
            }

            /// The member with this integer value, if defined.
            pub fn from_i32(value: i32) -> Option<Self> {
                match value {
                    $(v if v == $value => Some($name::$variant),)+
                    _ => None,
                }
            }

        }

        /// `default(T)`: the member with value 0.
        impl Default for $name {
            fn default() -> Self {
                Self::from_i32(0).expect("every Core enum defines a zero member")
            }
        }

        impl $crate::open_enum::NetEnumType for $name {
            fn to_i32(self) -> i32 {
                self as i32
            }
            fn from_i32(value: i32) -> Option<Self> {
                <$name>::from_i32(value)
            }
            fn member_name(self) -> &'static str {
                self.name()
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let tag = match self {
                    $($name::$variant => concat!("enum:", stringify!($variant))),+
                };
                serializer.serialize_newtype_struct(tag, &(*self as i32))
            }
        }

        impl $crate::net::EnumName for $name {
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}
