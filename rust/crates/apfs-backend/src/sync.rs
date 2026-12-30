//! Blocking stand-ins for the .NET concurrency primitives `NativeApfsBackend` is built on:
//! `ConcurrentDictionary<string, V>(StringComparer.OrdinalIgnoreCase)` -> [`ConcurrentMap`],
//! `SemaphoreSlim(1, 1)` with `WaitAsync(token)` -> [`Gate`], and a one-shot
//! `TaskCompletionSource` -> [`Completion`].

use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::cancel::{CancelToken, Cancelled};
use crate::state::IgnoreCaseKey;

/// How often a blocked waiter re-checks its cancellation token.
const CANCEL_POLL_SLICE: Duration = Duration::from_millis(20);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `ConcurrentDictionary<string, V>(StringComparer.OrdinalIgnoreCase)`. Every operation is atomic;
/// enumeration ([`ConcurrentMap::snapshot`]) works on a copy, like `ToArray()`. Updating an
/// existing entry keeps the key's original spelling, as the .NET indexer does.
#[derive(Debug)]
pub struct ConcurrentMap<V> {
    inner: Mutex<HashMap<IgnoreCaseKey, V>>,
}

impl<V> Default for ConcurrentMap<V> {
    fn default() -> Self {
        Self { inner: Mutex::new(HashMap::new()) }
    }
}

impl<V: Clone> ConcurrentMap<V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// `TryGetValue(key, out value)`.
    pub fn get(&self, key: &str) -> Option<V> {
        lock(&self.inner).get(&IgnoreCaseKey::from(key)).cloned()
    }

    pub fn contains_key(&self, key: &str) -> bool {
        lock(&self.inner).contains_key(&IgnoreCaseKey::from(key))
    }

    /// `this[key] = value`: returns the replaced value, if any.
    pub fn insert(&self, key: &str, value: V) -> Option<V> {
        lock(&self.inner).insert(IgnoreCaseKey::from(key), value)
    }

    pub fn try_add(&self, key: &str, value: V) -> bool {
        let mut map = lock(&self.inner);
        let key = IgnoreCaseKey::from(key);
        if map.contains_key(&key) {
            return false;
        }
        map.insert(key, value);
        true
    }

    /// `TryRemove(key, out value)`.
    pub fn remove(&self, key: &str) -> Option<V> {
        lock(&self.inner).remove(&IgnoreCaseKey::from(key))
    }

    /// `TryRemove(KeyValuePair(key, expected))`: removes the entry only while `matches` holds for
    /// its current value (the 1.0.7 overload compares with the value's equality).
    pub fn remove_if(&self, key: &str, matches: impl FnOnce(&V) -> bool) -> Option<V> {
        let mut map = lock(&self.inner);
        let key = IgnoreCaseKey::from(key);
        if map.get(&key).is_some_and(matches) {
            map.remove(&key)
        } else {
            None
        }
    }

    /// `ToArray()`: a point-in-time copy of every entry (original key spelling).
    pub fn snapshot(&self) -> Vec<(String, V)> {
        lock(&self.inner).iter().map(|(k, v)| (k.0.clone(), v.clone())).collect()
    }

    /// `Values` (copied).
    pub fn values(&self) -> Vec<V> {
        lock(&self.inner).values().cloned().collect()
    }

    /// `Keys` (copied, original spelling).
    pub fn keys(&self) -> Vec<String> {
        lock(&self.inner).keys().map(|k| k.0.clone()).collect()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        lock(&self.inner).is_empty()
    }

    #[cfg(test)]
    pub fn clear(&self) {
        lock(&self.inner).clear();
    }
}

/// `SemaphoreSlim(1, 1)`: a non-reentrant async-style gate whose wait can be cancelled.
#[derive(Debug, Default)]
pub struct Gate {
    busy: Mutex<bool>,
    released: Condvar,
}

/// Holds a [`Gate`]; `Release()` on drop.
#[derive(Debug)]
pub struct GateGuard<'a> {
    gate: &'a Gate,
}

impl Drop for GateGuard<'_> {
    fn drop(&mut self) {
        *lock(&self.gate.busy) = false;
        self.gate.released.notify_one();
    }
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    /// `await WaitAsync(token)`: blocks until the gate is free; `Err(Cancelled)` when the token
    /// is cancelled first (the gate is then not held).
    pub fn acquire(&self, cancel: &CancelToken) -> Result<GateGuard<'_>, Cancelled> {
        match self.acquire_until(None, cancel)? {
            Some(guard) => Ok(guard),
            None => unreachable!("no deadline"),
        }
    }

    /// `await WaitAsync(timeout, token)`: `Ok(None)` when `timeout` elapsed first.
    pub fn acquire_timeout(&self, timeout: Duration, cancel: &CancelToken) -> Result<Option<GateGuard<'_>>, Cancelled> {
        self.acquire_until(Instant::now().checked_add(timeout), cancel)
    }

    fn acquire_until(&self, until: Option<Instant>, cancel: &CancelToken) -> Result<Option<GateGuard<'_>>, Cancelled> {
        cancel.check()?;
        let mut busy = lock(&self.busy);
        loop {
            if !*busy {
                *busy = true;
                return Ok(Some(GateGuard { gate: self }));
            }
            cancel.check()?;
            let now = Instant::now();
            let mut slice = CANCEL_POLL_SLICE;
            if let Some(until) = until {
                if now >= until {
                    return Ok(None);
                }
                slice = slice.min(until - now);
            }
            busy = self.released.wait_timeout(busy, slice).unwrap_or_else(|p| p.into_inner()).0;
        }
    }
}

/// A one-shot `TaskCompletionSource` (no result): [`Completion::complete`] once, any number of
/// waiters.
#[derive(Debug, Default)]
pub struct Completion {
    done: Mutex<bool>,
    signalled: Condvar,
}

impl Completion {
    pub fn new() -> Self {
        Self::default()
    }

    /// `TrySetResult()`: true for the call that completed it.
    pub fn complete(&self) -> bool {
        let mut done = lock(&self.done);
        if *done {
            return false;
        }
        *done = true;
        self.signalled.notify_all();
        true
    }

    /// `Task.IsCompleted`.
    pub fn is_complete(&self) -> bool {
        *lock(&self.done)
    }

    /// `Task.Wait(timeout)`: true when it completed within `timeout`.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        let mut done = lock(&self.done);
        while !*done {
            let now = Instant::now();
            let remaining = match deadline {
                Some(deadline) if now >= deadline => return false,
                Some(deadline) => deadline - now,
                None => Duration::from_secs(3600),
            };
            done = self.signalled.wait_timeout(done, remaining).unwrap_or_else(|p| p.into_inner()).0;
        }
        true
    }

    /// `await task` with no timeout.
    pub fn wait(&self) {
        let mut done = lock(&self.done);
        while !*done {
            done = self.signalled.wait(done).unwrap_or_else(|p| p.into_inner());
        }
    }
}

/// A re-entrant monitor (1.0.7 `lock (obj)`): the owning thread may enter again; other threads
/// block until every entry on the owner has been released.
#[derive(Debug, Default)]
pub struct ReentrantLock {
    /// (owner, depth).
    state: Mutex<(Option<std::thread::ThreadId>, usize)>,
    released: Condvar,
}

/// One entry of a [`ReentrantLock`]; leaving it releases that entry.
#[must_use]
pub struct ReentrantGuard<'a>(&'a ReentrantLock);

impl ReentrantLock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enter(&self) -> ReentrantGuard<'_> {
        let me = std::thread::current().id();
        let mut state = lock(&self.state);
        loop {
            match state.0 {
                None => {
                    *state = (Some(me), 1);
                    break;
                }
                Some(owner) if owner == me => {
                    state.1 += 1;
                    break;
                }
                Some(_) => state = self.released.wait(state).unwrap_or_else(|p| p.into_inner()),
            }
        }
        ReentrantGuard(self)
    }
}

impl Drop for ReentrantGuard<'_> {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.1 -= 1;
        if state.1 == 0 {
            state.0 = None;
            self.0.released.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<V> ConcurrentMap<V> {
        pub(crate) fn len(&self) -> usize {
            lock(&self.inner).len()
        }
    }

    impl Gate {
        /// `Wait(0)`: takes the gate only if it is free right now.
        pub(crate) fn try_acquire(&self) -> Option<GateGuard<'_>> {
            let mut busy = lock(&self.busy);
            if *busy {
                return None;
            }
            *busy = true;
            Some(GateGuard { gate: self })
        }

        /// `CurrentCount == 0`.
        pub(crate) fn is_held(&self) -> bool {
            *lock(&self.busy)
        }
    }

    impl ReentrantLock {
        /// `Monitor.IsEntered`.
        fn is_held_by_current_thread(&self) -> bool {
            lock(&self.state).0 == Some(std::thread::current().id())
        }
    }

    use std::sync::Arc;

    #[test]
    fn reentrant_lock_admits_owner_again_and_excludes_others() {
        let lock = Arc::new(ReentrantLock::new());
        let outer = lock.enter();
        let inner = lock.enter();
        assert!(lock.is_held_by_current_thread());
        let other = {
            let lock = Arc::clone(&lock);
            std::thread::spawn(move || {
                let _entry = lock.enter();
                lock.is_held_by_current_thread()
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!other.is_finished(), "a second thread must wait for every entry");
        drop(inner);
        std::thread::sleep(Duration::from_millis(50));
        assert!(!other.is_finished(), "one remaining entry still excludes others");
        drop(outer);
        assert!(other.join().unwrap());
        assert!(!lock.is_held_by_current_thread());
    }
    use std::thread;

    #[test]
    fn map_is_case_insensitive_and_keeps_the_first_spelling() {
        let map = ConcurrentMap::new();
        assert!(map.try_add("X:\\Mount", 1));
        assert!(!map.try_add("x:\\mount", 2));
        assert_eq!(map.insert("X:\\MOUNT", 3), Some(1));
        assert_eq!(map.snapshot(), vec![("X:\\Mount".to_string(), 3)]);
        assert_eq!(map.remove_if("x:\\mount", |v| *v == 1), None);
        assert_eq!(map.remove_if("x:\\mount", |v| *v == 3), Some(3));
        assert!(map.is_empty());
    }

    #[test]
    fn gate_is_exclusive_and_its_wait_cancels() {
        let gate = Arc::new(Gate::new());
        let held = gate.try_acquire().expect("free");
        assert!(gate.try_acquire().is_none());
        assert!(gate.acquire_timeout(Duration::from_millis(30), &CancelToken::none()).unwrap().is_none());
        let cancel = CancelToken::new();
        let waiter = {
            let gate = Arc::clone(&gate);
            let cancel = cancel.clone();
            thread::spawn(move || gate.acquire(&cancel).map(|_| ()))
        };
        thread::sleep(Duration::from_millis(30));
        cancel.cancel();
        assert_eq!(waiter.join().unwrap(), Err(Cancelled));
        drop(held);
        let second = {
            let gate = Arc::clone(&gate);
            thread::spawn(move || gate.acquire(&CancelToken::none()).map(|_| ()))
        };
        assert_eq!(second.join().unwrap(), Ok(()));
        assert!(!gate.is_held());
    }

    #[test]
    fn completion_wakes_waiters_once() {
        let done = Arc::new(Completion::new());
        assert!(!done.wait_timeout(Duration::from_millis(10)));
        let waiter = {
            let done = Arc::clone(&done);
            thread::spawn(move || done.wait_timeout(Duration::from_secs(10)))
        };
        thread::sleep(Duration::from_millis(20));
        assert!(done.complete());
        assert!(!done.complete());
        assert!(waiter.join().unwrap());
    }
}
