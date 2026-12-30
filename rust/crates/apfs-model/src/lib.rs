//! The records, topology identities, policies, report parsers,
//! durable stores and credential transport shared by the service, CLI, tray and backend.
//!
//! JSON goes through `apfs-json` so every record writes the bytes System.Text.Json writes; the
//! golden tests under `tests/golden` hold the 1.0.7 output these modules are compared against.

#[macro_use]
mod macros;

pub mod error;
pub mod net;
pub mod open_enum;
pub mod element;
pub mod naming;
pub mod wire;
pub mod time;
pub mod win;

pub mod models;
pub mod topology;
pub mod graph;
pub mod capabilities;
pub mod admission;
pub mod verify_scope;
pub mod volume_topology;
pub mod encrypted;
pub mod recovery_reasons;
pub mod options;
pub mod write_gate;
pub mod rw_profile;
pub mod credential;
pub mod quit_marker;
pub mod image_repair;
pub mod physical_permissions;
pub mod drive_letters;

pub use error::{Error, Result};
