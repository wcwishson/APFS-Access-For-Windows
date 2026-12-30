//! What the tests look at from outside a guardian; compiled only for them.

use std::time::Instant;

use super::*;
use crate::process::exit_code;

/// Number of ownership keeper threads still enforcing termination in this process.
pub fn running_ownership_keepers() -> usize {
    *KEEPERS.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl OwnershipReleased {
    /// Waits for the release; `None` waits forever. Returns whether it happened.
    pub fn wait(&self, timeout: Option<Duration>) -> bool {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        let mut released = self.0.released.lock().unwrap_or_else(|poison| poison.into_inner());
        while !*released {
            match deadline {
                None => released = self.0.changed.wait(released).unwrap_or_else(|poison| poison.into_inner()),
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    released = self
                        .0
                        .changed
                        .wait_timeout(released, deadline - now)
                        .unwrap_or_else(|poison| poison.into_inner())
                        .0;
                }
            }
        }
        true
    }
}

impl HostProcessGuardian {
    pub fn try_get_active_process_count(&self) -> Option<u32> {
        let state = self.inner.lock();
        self.inner.read_active_process_count(&state)
    }

    /// `WaitForEmpty(timeout)`: true after two consecutive ownership proofs (10 ms apart);
    /// false on timeout or when the job is already gone. `None` waits forever.
    pub fn wait_for_empty(&self, timeout: Option<Duration>) -> bool {
        let started = Instant::now();
        let mut observed_empty = false;
        loop {
            {
                let mut state = self.inner.lock();
                if state.job.is_none() {
                    return false;
                }
                if self.inner.try_prove(&mut state) {
                    if observed_empty {
                        return true;
                    }
                    observed_empty = true;
                } else {
                    observed_empty = false;
                }
            }
            if timeout.is_some_and(|timeout| started.elapsed() >= timeout) {
                return false;
            }
            std::thread::sleep(PROOF_POLL_INTERVAL);
        }
    }

    /// Observation handle (what the 1.0.7 tests read through reflection).
    pub fn probe(&self) -> GuardianProbe {
        GuardianProbe(Arc::clone(&self.inner))
    }
}

impl GuardianProbe {
    pub fn process_id(&self) -> u32 {
        self.0.pid
    }

    pub fn ownership_released(&self) -> OwnershipReleased {
        OwnershipReleased(Arc::clone(&self.0.released))
    }

    /// Whether the original process handle is still held.
    pub fn holds_process_handle(&self) -> bool {
        self.0.lock().process.is_some()
    }

    /// Whether the job handle is still held.
    pub fn holds_job_handle(&self) -> bool {
        self.0.lock().job.is_some()
    }

    /// `ActiveProcesses` read directly from the held job (hooks bypassed).
    pub fn job_active_processes(&self) -> Option<u32> {
        let state = self.0.lock();
        state.job.as_ref().and_then(|job| query_job_active_processes(job.as_handle()))
    }

    /// `WaitForSingleObject(original, 0)` on the held process handle (hooks bypassed).
    pub fn process_has_exited(&self) -> Option<bool> {
        let state = self.0.lock();
        state.process.as_ref().and_then(|process| try_has_exited(process.as_handle()))
    }

    /// `GetExitCodeProcess` on the held process handle.
    pub fn process_exit_code(&self) -> Option<u32> {
        let state = self.0.lock();
        state.process.as_ref().and_then(|process| exit_code(process.as_handle()))
    }
}
