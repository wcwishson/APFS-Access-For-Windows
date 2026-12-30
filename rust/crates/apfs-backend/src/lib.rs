//! Finds APFS volumes on drives and in disk images, mounts and ejects them through FsHost, and
//! runs the packaged tools that read or change them. Calls block and take a
//! [`cancel::CancelToken`]; the background service in apfs-service runs them on its threads.
#![warn(unsafe_op_in_unsafe_fn)]

pub mod cancel;
pub mod env;
pub mod error;
pub mod platform;
pub mod state;
pub mod sync;
mod dotnet;
#[cfg(test)]
mod test_support;
mod win;

pub mod apfs_device_layout;
pub mod apfs_container_manifest;
pub mod apfs_container_status;
pub mod container_control_channel;
pub mod container_runtime_diagnostics;
pub mod drive_check;
pub mod native_apfs_backend;
pub mod native_apfs_backend_container_detach;
pub mod native_apfs_backend_container_lifecycle;
pub mod native_apfs_backend_discovery;
pub mod native_apfs_backend_host;
pub mod native_apfs_backend_live;
pub mod native_apfs_backend_unmount;
pub mod native_apfs_backend_mount;
pub mod native_apfs_backend_start;
pub mod native_apfs_backend_status;
pub mod native_apfs_observer;
pub mod native_apfs_snapshot_reader;
pub mod native_apfs_volume_management;
pub mod native_image_snapshot_launch;
pub mod native_ordinary_image_ownership;
pub mod native_recovery_storage;
pub mod native_write_source_admission;
pub mod observer_topology_metadata_validation;
pub mod runtime_status;

pub use cancel::{CancelToken, Cancelled};
pub use error::{Error, ErrorKind, Result};
