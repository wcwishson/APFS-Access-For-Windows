//! The unsafe Win32 layer of APFS Access. Everything here is a blocking API: callers
//! that need deadlines or cancellation pass a [`CancellationSignal`].
//!
//! [`dotnet`], [`ordinal`] and [`error`] keep the behaviour of .NET that settings, paths and
//! recorded answers depend on.
#![warn(unsafe_op_in_unsafe_fn)]

pub mod admin;
pub mod cancel;
pub mod command_line;
pub mod dialog;
pub mod disk_events;
pub mod disks;
pub mod dotnet;
pub mod drives;
pub mod environment;
pub mod error;
pub mod files;
pub mod guardian;
pub mod http;
pub mod instance;
pub mod launch;
pub mod ordinal;
pub mod paths;
pub mod process;
pub mod registry;
pub mod sentinels;
pub mod stderr_tail;
pub mod tool_location;
pub mod tool_runner;
pub mod tool_stream;
pub mod volumes;
pub mod wide;

pub use cancel::{CancellationSignal, NeverCancelled};
pub use error::{BoxError, DotNetIoError, Win32Error};
pub use guardian::{GuardianCleanupHooks, HostProcessGuardian, OwnershipReleased};
pub use launch::{
    ChildProcess, HostLaunch, HostLaunchError, HostLauncher, HostStartInfo, StartupGate, Win32HostLauncher,
};
pub use tool_runner::{ProcessToolRunner, ToolInput, ToolRunError, ToolRunOptions, ToolRunResult, ToolRunner};
