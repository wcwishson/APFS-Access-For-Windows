//! `CancelToken`: the blocking stand-in for a .NET `CancellationToken` (plus the optional
//! `CancellationTokenSource(TimeSpan)` deadline). Every 1.0.7 `Task.Delay` / poll loop in the backend
//! becomes a loop over [`CancelToken::sleep`] with an explicit deadline.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// `OperationCanceledException` raised by [`CancelToken::check`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(crate::error::OPERATION_CANCELED)
    }
}

impl std::error::Error for Cancelled {}

#[derive(Debug, Default)]
struct Shared {
    cancelled: AtomicBool,
    lock: Mutex<()>,
    wake: Condvar,
}

/// Arc-shared cancellation flag with an optional deadline. Clones observe the same flag; a
/// deadline applies to the token it was set on and to clones made afterwards.
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    shared: Arc<Shared>,
    deadline: Option<Instant>,
}

impl CancelToken {
    /// A fresh, uncancelled token (`new CancellationTokenSource().Token`).
    pub fn new() -> Self {
        Self::default()
    }

    /// `CancellationToken.None`: a token nobody cancels.
    pub fn none() -> Self {
        Self::default()
    }

    /// `new CancellationTokenSource(timeout)`: cancelled once `timeout` elapses.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self { shared: Arc::default(), deadline: Instant::now().checked_add(timeout) }
    }

    /// `CancellationTokenSource.CreateLinkedTokenSource(token)` + `CancelAfter(timeout)`: shares
    /// this token's flag and adds (or tightens) a deadline.
    pub fn child_with_timeout(&self, timeout: Duration) -> Self {
        let candidate = Instant::now().checked_add(timeout);
        let deadline = match (self.deadline, candidate) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self { shared: Arc::clone(&self.shared), deadline }
    }

    /// The flag is set (the deadline is not looked at).
    fn flag_set(&self) -> bool {
        self.shared.cancelled.load(Ordering::SeqCst)
    }

    /// `CancellationTokenSource.Cancel()`: wakes every sleeper on every clone.
    pub fn cancel(&self) {
        self.shared.cancelled.store(true, Ordering::SeqCst);
        let _guard = self.shared.lock.lock().unwrap_or_else(|p| p.into_inner());
        self.shared.wake.notify_all();
    }

    /// `IsCancellationRequested`: the flag is set or the deadline has passed.
    pub fn is_cancelled(&self) -> bool {
        self.flag_set() || self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// `ThrowIfCancellationRequested()`.
    pub fn check(&self) -> Result<(), Cancelled> {
        if self.is_cancelled() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }

    /// `await Task.Delay(duration, token)`: sleeps for `duration`, waking early on cancellation
    /// or at the deadline. Returns `Err(Cancelled)` when it woke because of cancellation (the
    /// `TaskCanceledException` the 1.0.7 delay throws), `Ok(())` when the full delay elapsed.
    pub fn sleep(&self, duration: Duration) -> Result<(), Cancelled> {
        self.check()?;
        let now = Instant::now();
        let mut until = now.checked_add(duration).unwrap_or(now + Duration::from_secs(u32::MAX as u64));
        let deadline_hit = self.deadline.is_some_and(|d| d <= until);
        if let Some(d) = self.deadline {
            until = until.min(d);
        }
        let mut guard = self.shared.lock.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if self.flag_set() {
                return Err(Cancelled);
            }
            let now = Instant::now();
            if now >= until {
                break;
            }
            let (next, _) = self.shared.wake.wait_timeout(guard, until - now).unwrap_or_else(|p| p.into_inner());
            guard = next;
        }
        drop(guard);
        if deadline_hit {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }
}

impl apfs_win::CancellationSignal for CancelToken {
    fn is_cancelled(&self) -> bool {
        CancelToken::is_cancelled(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn none_is_never_cancelled_and_sleep_completes() {
        let token = CancelToken::none();
        assert!(!token.is_cancelled());
        assert_eq!(token.check(), Ok(()));
        let start = Instant::now();
        assert_eq!(token.sleep(Duration::from_millis(30)), Ok(()));
        assert!(start.elapsed() >= Duration::from_millis(30));
    }

    #[test]
    fn cancel_is_shared_by_clones_and_check_fails() {
        let token = CancelToken::new();
        let clone = token.clone();
        clone.cancel();
        assert!(token.is_cancelled());
        assert_eq!(token.check(), Err(Cancelled));
        assert_eq!(Cancelled.to_string(), "The operation was canceled.");
    }

    #[test]
    fn sleep_wakes_early_on_cancel_from_another_thread() {
        let token = CancelToken::new();
        let remote = token.clone();
        let worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            remote.cancel();
        });
        let start = Instant::now();
        assert_eq!(token.sleep(Duration::from_secs(10)), Err(Cancelled));
        assert!(start.elapsed() < Duration::from_secs(5));
        worker.join().unwrap();
    }

    #[test]
    fn deadline_cancels_and_stops_sleep_at_the_deadline() {
        let token = CancelToken::with_timeout(Duration::from_millis(50));
        assert!(!token.is_cancelled());
        let start = Instant::now();
        assert_eq!(token.sleep(Duration::from_secs(10)), Err(Cancelled));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(45) && elapsed < Duration::from_secs(5));
        assert!(token.is_cancelled());
    }

    #[test]
    fn child_deadline_tightens_and_shares_the_flag() {
        let parent = CancelToken::new();
        let child = parent.child_with_timeout(Duration::from_secs(60));
        assert!(child.deadline.is_some());
        assert!(!child.is_cancelled());
        parent.cancel();
        assert!(child.is_cancelled());
        let near = CancelToken::with_timeout(Duration::from_millis(10));
        let far = near.child_with_timeout(Duration::from_secs(60));
        assert_eq!(far.deadline, near.deadline);
    }

    #[test]
    fn sleep_on_cancelled_token_fails_immediately() {
        let token = CancelToken::new();
        token.cancel();
        let start = Instant::now();
        assert_eq!(token.sleep(Duration::from_secs(10)), Err(Cancelled));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
