//! JSON for APFS Access with System.Text.Json's exact output, so files, pipe frames, fingerprints
//! and CLI output stay byte-identical to the 1.0.7 1.0.7 build.

pub mod datetime;
pub mod read;
pub mod write;

pub use datetime::{DateTimeKind, NetDateTime, NetDateTimeOffset};
pub use read::{from_str, from_value, parse, Duplicates, ReadOptions, Value};
pub use write::{format_double, to_compact, to_indented, to_string, to_vec, Layout, StjFormatter};
