//! Cancellation passed into blocking calls (the Rust stand-in for a .NET `CancellationToken`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A polled cancellation source. Implementations must be cheap and thread-safe: the
/// blocking primitives in this crate poll it every few milliseconds.
pub trait CancellationSignal: Sync {
    fn is_cancelled(&self) -> bool;
}

/// `CancellationToken.None`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NeverCancelled;

impl CancellationSignal for NeverCancelled {
    fn is_cancelled(&self) -> bool {
        false
    }
}

impl CancellationSignal for AtomicBool {
    fn is_cancelled(&self) -> bool {
        self.load(Ordering::SeqCst)
    }
}

impl<T: CancellationSignal + Send + ?Sized> CancellationSignal for Arc<T> {
    fn is_cancelled(&self) -> bool {
        (**self).is_cancelled()
    }
}

impl<T: CancellationSignal + ?Sized> CancellationSignal for &T {
    fn is_cancelled(&self) -> bool {
        (**self).is_cancelled()
    }
}

