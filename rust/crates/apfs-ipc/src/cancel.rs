//! Cancellation for the blocking pipe API (the stand-in for a .NET `CancellationToken`).
//!
//! On Windows this is apfs-win's polled [`CancellationSignal`], so one signal type flows through
//! the Win32 layer, the pipe layer and the service. Blocking calls poll it every few milliseconds.

pub use apfs_win::cancel::{CancellationSignal, NeverCancelled};

use apfs_model::error::{Error, Result};

/// `CancellationToken.ThrowIfCancellationRequested()`.
pub fn throw_if_cancelled(cancel: &dyn CancellationSignal) -> Result<()> {
    if cancel.is_cancelled() {
        Err(Error::OperationCanceled)
    } else {
        Ok(())
    }
}

/// A cancellation source that is also cancelled by a deadline (`CancelAfter`) or by a parent
/// signal (`CreateLinkedTokenSource`).
pub struct Linked<'a> {
    parent: &'a dyn CancellationSignal,
    deadline: Option<std::time::Instant>,
    own: std::sync::atomic::AtomicBool,
}

impl<'a> Linked<'a> {
    /// `CreateLinkedTokenSource(parent)`.
    pub fn new(parent: &'a dyn CancellationSignal) -> Self {
        Linked { parent, deadline: None, own: std::sync::atomic::AtomicBool::new(false) }
    }

    /// `CreateLinkedTokenSource(parent)` plus `CancelAfter(timeout)`.
    pub fn with_timeout(parent: &'a dyn CancellationSignal, timeout: std::time::Duration) -> Self {
        Linked { parent, deadline: Some(std::time::Instant::now() + timeout), own: std::sync::atomic::AtomicBool::new(false) }
    }

    pub fn cancel(&self) {
        self.own.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl CancellationSignal for Linked<'_> {
    fn is_cancelled(&self) -> bool {
        self.own.load(std::sync::atomic::Ordering::SeqCst)
            || self.parent.is_cancelled()
            || self.deadline.is_some_and(|at| std::time::Instant::now() >= at)
    }
}
