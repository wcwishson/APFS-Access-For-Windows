//! The seams the 1.0.7 backend reached through `_lifecycleTestHooks`, static process APIs and
//! `DateTime.UtcNow`: process launching, tool running and time. Production code takes an
//! [`Platform`] and tests inject fakes.
//!
//! [`HostLauncher`] and [`ToolRunner`] are the apfs-win traits (guarded `CreateProcessW` launch
//! and `ProcessObserverRunner`); this module only adds [`Clock`] and the bundle.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub use apfs_win::launch::{
    ChildProcess, HostLaunch, HostLaunchError, HostLauncher, HostStartInfo, StartupGate, Win32HostLauncher,
};
pub use apfs_win::tool_runner::{ProcessToolRunner, ToolInput, ToolRunError, ToolRunOptions, ToolRunResult, ToolRunner};

/// Ticks between 0001-01-01 and 1601-01-01 (the FILETIME epoch).
const FILETIME_UNIX_EPOCH_OFFSET_100NS: i64 = 116_444_736_000_000_000;

/// Wall-clock and monotonic time.
pub trait Clock: Send + Sync {
    fn utc_now(&self) -> SystemTime;

    /// `DateTime.UtcNow.ToFileTimeUtc()`.
    fn utc_now_file_time(&self) -> i64 {
        system_time_to_file_time(self.utc_now())
    }
}

/// The real clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn utc_now(&self) -> SystemTime {
        SystemTime::now()
    }

}

/// `DateTime.ToFileTimeUtc()` for a `SystemTime` (100 ns units since 1601-01-01).
pub fn system_time_to_file_time(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => FILETIME_UNIX_EPOCH_OFFSET_100NS + (after.as_nanos() / 100) as i64,
        Err(before) => FILETIME_UNIX_EPOCH_OFFSET_100NS - (before.duration().as_nanos() / 100) as i64,
    }
}

/// The injected platform services.
#[derive(Clone)]
pub struct Platform {
    pub launcher: Arc<dyn HostLauncher>,
    pub tools: Arc<dyn ToolRunner>,
    pub clock: Arc<dyn Clock>,
}

impl Platform {
    /// The production services: guarded Win32 launch, `ProcessObserverRunner`, system clock.
    pub fn system() -> Self {
        Self {
            launcher: Arc::new(Win32HostLauncher::new()),
            tools: Arc::new(ProcessToolRunner::new()),
            clock: Arc::new(SystemClock),
        }
    }
}

impl std::fmt::Debug for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Platform").finish_non_exhaustive()
    }
}
