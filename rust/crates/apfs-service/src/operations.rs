//! Runs every change exactly once. An operation has an id chosen by the client; its state is kept
//! in one file per id, so a client that lost the connection, or a restart of the service, can
//! still find out what happened. Work that outlives its deadline goes on and records its result.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use apfs_backend::sync::Completion;
use apfs_backend::{CancelToken, Error, Result};
use apfs_ipc::codec;
use apfs_ipc::constants::{codes, commands, message_types, modes, schema, states};
use apfs_ipc::fingerprint;
use apfs_json::NetDateTime as DateTime;
use apfs_model::net::Guid;

use crate::commands::{join, proven, report, Report, Request};

const LONGEST_LIFETIME_MINUTES: i64 = 5;
const KEPT_DAYS: i64 = 30;
const KEPT_RECORDS: usize = 256;
const TICKS_PER_MILLISECOND: i64 = 10_000;

const RECOVERED: &str = "A persisted nonterminal operation was recovered after restart and was not reissued.";
const STOPPING: &str = "The operation service is stopping and is not accepting new work.";
const STILL_RUNNING: &str =
    "The operation reached its deadline while the executor remained active; final truth is pending reconciliation.";

struct Entry {
    fingerprint: String,
    cancel: CancelToken,
    latest: Mutex<Report>,
    done: Completion,
}

impl Entry {
    fn latest(&self) -> Report {
        self.latest.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn set(&self, report: Report) {
        *self.latest.lock().unwrap_or_else(|p| p.into_inner()) = report;
    }
}

pub(crate) struct Operations {
    directory: PathBuf,
    /// Operations of this run of the service; older ones are read from their files.
    entries: Mutex<HashMap<String, Arc<Entry>>>,
    stopping: AtomicBool,
}

/// What the client gets for a request that was not carried out.
fn refused(request: &Request, code: &str, text: impl Into<String>) -> Report {
    let mut failed = proven(report(false, code, "not-proven", text), "not-proven", "not-proven", "not-proven");
    failed.pending_durability = true;
    failed.recovery_state = Some("not-proven".into());
    let now = DateTime::utc_now();
    (failed.started_at_utc, failed.completed_at_utc) = (Some(now), Some(now));
    echo(failed, request, now)
}

/// Repeats what was asked for, so the client can tie the result to its request.
fn echo(mut result: Report, request: &Request, requested: DateTime) -> Report {
    result.operation_id = request.operation_id.clone();
    result.command = request.command.clone();
    result.target = request.target.clone();
    result.requested_at_utc = requested;
    result.requested_mode = request.requested_mode.clone();
    result.expires_at_utc = request.expires_at_utc;
    result.fingerprint = fingerprint::compute(request).ok();
    result
}

fn is_final(state: &str) -> bool {
    [states::SUCCEEDED, states::FAILED, states::CANCELLED].contains(&state)
}

/// The rules every client applies to a result; a result that breaks them is never sent.
fn check(result: &Report) -> std::result::Result<(), String> {
    let envelope = codec::create(message_types::OPERATION_RESULT, Some(result), Some(&result.operation_id), schema::SCHEMA2)
        .map_err(|e| e.to_string())?;
    let verdict = codec::validate(&envelope);
    if verdict.is_valid { Ok(()) } else { Err(verdict.diagnostic.unwrap_or(verdict.code)) }
}

/// The request in its one spelling, or why it cannot be accepted.
fn normalize(mut request: Request) -> std::result::Result<Request, Box<Report>> {
    let id = Guid::parse(request.operation_id.trim()).ok().filter(|id| *id != Guid::default());
    request.operation_id = id.unwrap_or_else(Guid::new_v4).to_d();
    request.command = request.command.trim().to_lowercase();
    request.requested_mode = request.requested_mode.map(|mode| match mode.trim().to_lowercase().as_str() {
        "rw" | "readwrite" => modes::READ_WRITE.to_string(),
        "ro" | "readonly" => modes::READ_ONLY.to_string(),
        other => other.to_string(),
    });
    let refuse = |request: &Request, code: &str, text: &str| Err(Box::new(refused(request, code, text)));
    if id.is_none() {
        return refuse(&request, codes::INVALID_OPERATION_ID, "The operationId is blank or is not a valid GUID.");
    }
    if !codec::is_canonical_command(Some(&request.command)) {
        request.command = commands::UNKNOWN.into();
        return refuse(&request, codes::UNKNOWN_COMMAND, "The operation command is missing or unknown.");
    }
    let Some(expires) = request.expires_at_utc else {
        return refuse(&request, codes::INVALID_ARGUMENTS, "ExpiresAtUtc is required for every mutating operation.");
    };
    if expires > DateTime::utc_now().add_minutes(LONGEST_LIFETIME_MINUTES) {
        let text = format!("ExpiresAtUtc cannot be more than {LONGEST_LIFETIME_MINUTES} minutes in the future.");
        return refuse(&request, codes::INVALID_ARGUMENTS, &text);
    }
    match fingerprint::compute(&request) {
        Ok(_) => Ok(request),
        Err(error) => refuse(&request, codes::INVALID_ARGUMENTS, error.message()),
    }
}

impl Operations {
    pub fn open(directory: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&directory)?;
        // Half-written files of a crashed run.
        for file in std::fs::read_dir(&directory)?.flatten() {
            let name = file.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') && name.ends_with(".tmp") {
                let _ = std::fs::remove_file(file.path());
            }
        }
        Ok(Operations { directory, entries: Mutex::default(), stopping: AtomicBool::new(false) })
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Arc<Entry>>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn path(&self, id: &str) -> PathBuf {
        self.directory.join(format!("{id}.json"))
    }

    /// Runs `work` for a new request, or returns the state of the one with the same id. Waits for
    /// the end or the deadline, whichever comes first.
    pub fn submit(self: &Arc<Self>, request: Request, work: impl FnOnce(&Request, &CancelToken) -> Report + Send + 'static) -> Report {
        let request = match normalize(request) {
            Ok(request) => request,
            Err(refusal) => return *refusal,
        };
        let id = request.operation_id.clone();
        let fingerprint = fingerprint::compute(&request).unwrap_or_default();
        let conflict = |other: &str| {
            let text = format!("The operationId is already associated with a different request fingerprint '{other}'.");
            refused(&request, codes::OPERATION_CONFLICT, text)
        };
        let is_quit = request.command == commands::QUIT;
        let entry = {
            let mut entries = self.entries();
            if let Some(entry) = entries.get(&id).cloned() {
                drop(entries);
                return if entry.fingerprint == fingerprint { self.follow(&entry, &request) } else { conflict(&entry.fingerprint) };
            }
            match self.read(&id) {
                Ok(None) => {}
                Ok(Some(old)) if old.fingerprint.as_deref() == Some(&fingerprint) => return self.settle_old(old),
                Ok(Some(old)) => return conflict(old.fingerprint.as_deref().unwrap_or_default()),
                Err(text) => return refused(&request, codes::OPERATION_FAILED, text),
            }
            if self.stopping.load(Ordering::SeqCst) {
                return refused(&request, codes::SERVICE_UNAVAILABLE, STOPPING);
            }
            let now = DateTime::utc_now();
            if request.expires_at_utc.is_some_and(|expires| expires <= now) {
                return refused(&request, codes::TIMEOUT, "The operation expired before execution was admitted.");
            }
            self.prune();
            let mut accepted = refused(&request, codes::OPERATION_IN_PROGRESS, "");
            accepted.state = states::ACCEPTED.into();
            (accepted.started_at_utc, accepted.completed_at_utc) = (None, None);
            // Nothing is changed before there is a record of the intention to change it.
            let accepted = match self.write(accepted) {
                Ok(accepted) => accepted,
                Err(error) => {
                    let text = format!("The accepted operation record could not be written. {error}");
                    return refused(&request, codes::OPERATION_FAILED, text);
                }
            };
            self.stopping.fetch_or(is_quit, Ordering::SeqCst);
            let entry = Arc::new(Entry {
                fingerprint,
                cancel: CancelToken::new(),
                latest: Mutex::new(accepted),
                done: Completion::new(),
            });
            entries.insert(id.clone(), entry.clone());
            entry
        };
        let (this, running, asked) = (self.clone(), entry.clone(), request.clone());
        let started = std::thread::Builder::new().name("apfs-operation".into()).spawn(move || this.run(&running, &asked, work));
        if let Err(error) = started {
            self.stopping.fetch_and(!is_quit, Ordering::SeqCst);
            entry.set(refused(&request, codes::OPERATION_FAILED, format!("The operation could not be started: {error}")));
            entry.done.complete();
        }
        self.follow(&entry, &request)
    }

    fn run(&self, entry: &Entry, request: &Request, work: impl FnOnce(&Request, &CancelToken) -> Report) {
        let is_quit = request.command == commands::QUIT;
        let requested = entry.latest().requested_at_utc;
        let started = DateTime::utc_now().max(requested);
        let running = Report { state: states::IN_PROGRESS.into(), started_at_utc: Some(started), ..entry.latest() };
        let result = match self.write(running) {
            Err(error) => refused(request, codes::OPERATION_FAILED, format!("The in-progress operation record could not be written. {error}")),
            Ok(_) if entry.cancel.is_cancelled() => {
                refused(request, codes::OPERATION_CANCELLED, "The operation was cancelled before execution began.")
            }
            Ok(running) => {
                entry.set(running);
                // Quitting is never cut short: the drives are being written out.
                let cancel = if is_quit { CancelToken::none() } else { entry.cancel.child_with_timeout(remaining(request)) };
                let work = std::panic::AssertUnwindSafe(|| work(request, &cancel));
                std::panic::catch_unwind(work).unwrap_or_else(|_| {
                    refused(request, codes::OPERATION_FAILED, "The operation executor failed: internal error.")
                })
            }
        };
        let late = !is_quit && remaining(request).is_zero();
        let mut result = echo(result, request, requested);
        if late {
            if result.code == codes::OPERATION_CANCELLED {
                let text = result.diagnostic.unwrap_or_default();
                result = echo(refused(request, codes::TIMEOUT, text), request, requested);
            }
            let note = "The executor completed after the service deadline and this record contains the reconciled final truth.";
            result.diagnostic = Some(join(&[result.diagnostic.as_deref().unwrap_or_default(), note]));
        }
        (result.started_at_utc, result.completed_at_utc) = (Some(started), Some(DateTime::utc_now().max(started)));
        if let Err(problem) = check(&result) {
            let text = format!(
                "The executor result was inconsistent: state='{}', code='{}', success={}. {problem} {}",
                result.state,
                result.code,
                result.success,
                result.diagnostic.as_deref().unwrap_or_default()
            );
            result = echo(refused(request, codes::OPERATION_FAILED, text), request, requested);
            (result.started_at_utc, result.completed_at_utc) = (Some(started), Some(DateTime::utc_now().max(started)));
        }
        let result = self.write(result.clone()).unwrap_or_else(|error| {
            let text = result.diagnostic.as_deref().unwrap_or_default();
            let diagnostic = Some(join(&[text, &format!("The final operation record could not be written: {error}")]));
            Report { diagnostic, evidence_path: None, ..result }
        });
        if is_quit && !result.success {
            self.stopping.store(false, Ordering::SeqCst);
        }
        entry.set(result);
        entry.done.complete();
    }

    fn follow(&self, entry: &Entry, request: &Request) -> Report {
        if request.command == commands::QUIT {
            entry.done.wait();
        } else if !entry.done.wait_timeout(remaining(request)) && !entry.done.is_complete() {
            return Report { diagnostic: Some(STILL_RUNNING.into()), ..entry.latest() };
        }
        entry.latest()
    }

    /// The state of an operation; `None` when nothing is known about it.
    pub fn query(&self, id: &str) -> Option<Report> {
        self.find(id).map_or_else(|old| old, |entry| Some(entry.latest()))
    }

    /// A running operation, or what an earlier run left on disk. Both under one lock: an operation that
    /// starts just now has its record before it is listed, and must not pass for an old one.
    #[allow(clippy::result_large_err)] // Rare, and never passed on.
    fn find(&self, id: &str) -> std::result::Result<Arc<Entry>, Option<Report>> {
        let id = Guid::parse(id.trim()).map_err(|_| None)?.to_d();
        let entries = self.entries();
        if let Some(entry) = entries.get(&id) {
            return Ok(entry.clone());
        }
        Err(match self.read(&id) {
            Ok(old) => old.map(|old| self.settle_old(old)),
            Err(text) => {
                let request = Request { operation_id: id, command: commands::UNKNOWN.into(), ..Request::default() };
                Some(refused(&request, codes::OPERATION_FAILED, text))
            }
        })
    }

    /// Asks a running operation to stop and waits a moment for it to do so.
    pub fn cancel(&self, id: &str, wait: Duration) -> Option<Report> {
        let entry = match self.find(id) {
            Ok(entry) => entry,
            Err(old) => return old,
        };
        if entry.done.is_complete() {
            return Some(entry.latest());
        }
        let latest = entry.latest();
        if latest.command == commands::QUIT {
            return Some(Report { diagnostic: Some("This operation cannot be explicitly cancelled.".into()), ..latest });
        }
        entry.cancel.cancel();
        if entry.done.wait_timeout(wait) {
            return Some(entry.latest());
        }
        let text = "Cancellation was requested; the operation is still running.";
        Some(Report { diagnostic: Some(text.into()), ..entry.latest() })
    }

    /// Refuses new work and gives running operations until `timeout` to finish.
    pub fn stop(&self, timeout: Duration) {
        self.stopping.store(true, Ordering::SeqCst);
        let running: Vec<Arc<Entry>> = self.entries().values().filter(|e| !e.done.is_complete()).cloned().collect();
        let deadline = std::time::Instant::now() + timeout;
        running.iter().for_each(|entry| entry.cancel.cancel());
        for entry in running {
            entry.done.wait_timeout(deadline.saturating_duration_since(std::time::Instant::now()));
        }
    }

    /// An operation of an earlier run that never finished: nobody knows how far it came.
    fn settle_old(&self, old: Report) -> Report {
        if is_final(&old.state) {
            return old;
        }
        let now = DateTime::utc_now().max(old.requested_at_utc);
        let settled = Report {
            state: states::FAILED.into(),
            code: codes::OPERATION_FAILED.into(),
            success: false,
            started_at_utc: old.started_at_utc.or(Some(old.requested_at_utc)),
            completed_at_utc: Some(now),
            diagnostic: Some(RECOVERED.into()),
            ..old
        };
        self.write(settled.clone()).unwrap_or(settled)
    }

    fn write(&self, mut record: Report) -> Result<Report> {
        let path = self.path(&record.operation_id);
        record.evidence_path = Some(path.to_string_lossy().into_owned());
        let temporary = self.directory.join(format!(".{}.json.{}.tmp", record.operation_id, Guid::new_v4().to_n()));
        let saved = (|| -> Result<()> {
            let mut file = std::fs::File::create_new(&temporary)?;
            std::io::Write::write_all(&mut file, &serde_json::to_vec(&record).map_err(|e| Error::json(e.to_string()))?)?;
            file.sync_all()?;
            drop(file);
            Ok(apfs_model::win::move_file_replace(&temporary.to_string_lossy(), &path.to_string_lossy())?)
        })();
        if saved.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        saved.map(|()| record)
    }

    /// The stored record; the error text is for a file that is there but cannot be trusted.
    fn read(&self, id: &str) -> std::result::Result<Option<Report>, String> {
        let path = self.path(id);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(corrupt(&error.to_string())),
        };
        let record: Report = serde_json::from_slice(&bytes).map_err(|e| corrupt(&e.to_string()))?;
        if record.operation_id != id || !same_path(record.evidence_path.as_deref(), &path) {
            return Err(corrupt("The evidence path does not identify the committed record."));
        }
        check(&record).map_err(|problem| corrupt(&problem))?;
        Ok(Some(record))
    }

    /// Forgets finished operations that are old or too many.
    fn prune(&self) {
        let Ok(files) = std::fs::read_dir(&self.directory) else { return };
        let mut records: Vec<(std::time::SystemTime, PathBuf)> = files
            .flatten()
            .filter(|f| f.path().extension().is_some_and(|e| e == "json"))
            .filter_map(|f| Some((f.metadata().ok()?.modified().ok()?, f.path())))
            .collect();
        records.sort();
        let excess = (records.len() + 1).saturating_sub(KEPT_RECORDS);
        let oldest = std::time::SystemTime::now() - Duration::from_secs((KEPT_DAYS * 24 * 3600) as u64);
        for (index, (written, path)) in records.into_iter().enumerate() {
            let id = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            if (index < excess || written < oldest) && self.read(&id).is_ok_and(|r| r.is_some_and(|r| is_final(&r.state))) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn corrupt(problem: &str) -> String {
    format!("Corrupt operation evidence was preserved and was not overwritten: {problem}")
}

fn same_path(recorded: Option<&str>, path: &Path) -> bool {
    recorded.is_some_and(|r| apfs_model::net::eq_ignore_case(r, &path.to_string_lossy()))
}

fn remaining(request: &Request) -> Duration {
    let ticks = request.expires_at_utc.map_or(0, |expires| expires.ticks - DateTime::utc_now().ticks);
    Duration::from_millis((ticks / TICKS_PER_MILLISECOND).max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_ipc::messages::ApfsControlTarget;

    fn store(name: &str) -> (Arc<Operations>, PathBuf) {
        let root = std::env::temp_dir().join(format!("apfs-operations-{name}-{}", Guid::new_v4().to_n()));
        (Arc::new(Operations::open(root.clone()).unwrap()), root)
    }

    fn eject(seconds: i64) -> Request {
        let target = Some(ApfsControlTarget::new(r"C:\a.img", r"C:\a.img|1"));
        Request::new(Guid::new_v4().to_d(), commands::EJECT, target, None, Some(DateTime::utc_now().add_seconds(seconds)))
    }

    fn absent() -> Report {
        proven(report(true, codes::ALREADY_ACHIEVED, "absent", "not mounted"), "absent", "not-proven", "not-proven")
    }

    #[test]
    fn a_request_runs_once_and_survives_a_restart() {
        let (store, root) = store("once");
        let request = eject(60);
        let first = store.submit(request.clone(), |_, _| absent());
        assert_eq!((first.state.as_str(), first.success), (states::SUCCEEDED, true), "{first:?}");
        assert_eq!(store.submit(request.clone(), |_, _| panic!("ran twice")), first);
        let other = Request { requested_mode: Some("rw".into()), ..request.clone() };
        assert_eq!(store.submit(other, |_, _| panic!("ran twice")).code, codes::OPERATION_CONFLICT);
        let again = Arc::new(Operations::open(root.clone()).unwrap());
        assert_eq!(again.query(&request.operation_id), Some(first.clone()));
        assert_eq!(again.submit(request.clone(), |_, _| panic!("ran twice")), first);
        std::fs::write(again.path(&request.operation_id), "{}").unwrap();
        let broken = Operations::open(root.clone()).unwrap().query(&request.operation_id).unwrap();
        assert!(broken.diagnostic.unwrap().starts_with("Corrupt operation evidence was preserved"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn late_work_goes_on_and_records_its_result() {
        let (store, root) = store("late");
        let request = eject(1);
        let release = CancelToken::new();
        let wait = release.clone();
        let early = store.submit(request.clone(), move |_, _| {
            while !wait.is_cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
            absent()
        });
        assert_eq!((early.state.as_str(), early.diagnostic.as_deref()), (states::IN_PROGRESS, Some(STILL_RUNNING)));
        check(&early).unwrap();
        // A crash now would leave this file behind.
        let restarted = Operations::open(root.clone()).unwrap();
        assert!(!is_final(&restarted.read(&request.operation_id).unwrap().unwrap().state));
        release.cancel();
        store.entries()[&request.operation_id].done.wait();
        let last = store.query(&request.operation_id).unwrap();
        assert!(last.success && last.diagnostic.unwrap().contains("reconciled final truth"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unfinished_work_of_an_earlier_run_is_not_repeated() {
        let (store, root) = store("crash");
        let request = normalize(eject(60)).unwrap();
        let mut record = refused(&request, codes::OPERATION_IN_PROGRESS, "");
        record.state = states::IN_PROGRESS.into();
        record.completed_at_utc = None;
        store.write(record).unwrap();
        let found = store.submit(request, |_, _| panic!("repeated"));
        assert_eq!((found.state.as_str(), found.diagnostic.as_deref()), (states::FAILED, Some(RECOVERED)));
        assert!(found.pending_durability);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn asking_while_an_operation_starts() {
        let (store, root) = store("start");
        for _ in 0..60 {
            let request = eject(60);
            let (other, id) = (store.clone(), request.operation_id.clone());
            let asker = std::thread::spawn(move || loop {
                if let Some(report) = other.cancel(&id, Duration::from_secs(5)) {
                    return report;
                }
            });
            let done = store.submit(request, |request, cancel| {
                while cancel.sleep(Duration::from_millis(1)).is_ok() {}
                refused(request, codes::OPERATION_CANCELLED, "stopped")
            });
            assert_eq!((done.state.as_str(), asker.join().unwrap().state.as_str()), (states::CANCELLED, states::CANCELLED));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancelling_and_refusals() {
        let (store, root) = store("cancel");
        let request = eject(60);
        let (other, id) = (store.clone(), request.operation_id.clone());
        let canceller = std::thread::spawn(move || loop {
            if let Some(report) = other.cancel(&id, Duration::from_secs(5)) {
                return report;
            }
            std::thread::sleep(Duration::from_millis(5));
        });
        let done = store.submit(request, |request, cancel| {
            while cancel.sleep(Duration::from_millis(5)).is_ok() {}
            refused(request, codes::OPERATION_CANCELLED, "stopped")
        });
        assert_eq!(done.state, states::CANCELLED, "{done:?}");
        assert_eq!(canceller.join().unwrap(), done);
        let inconsistent = store.submit(eject(60), |_, _| report(true, codes::OPERATION_SUCCEEDED, "absent", ""));
        assert!(!inconsistent.success && inconsistent.diagnostic.unwrap().starts_with("The executor result was inconsistent"));
        for (request, code) in [
            (Request { operation_id: "x".into(), ..eject(60) }, codes::INVALID_OPERATION_ID),
            (Request { command: "dance".into(), ..eject(60) }, codes::UNKNOWN_COMMAND),
            (Request { expires_at_utc: None, ..eject(60) }, codes::INVALID_ARGUMENTS),
            (eject(3600), codes::INVALID_ARGUMENTS),
            (eject(-5), codes::TIMEOUT),
        ] {
            assert_eq!(store.submit(request, |_, _| panic!("ran")).code, code);
        }
        store.stop(Duration::ZERO);
        assert_eq!(store.submit(eject(60), |_, _| panic!("ran")).code, codes::SERVICE_UNAVAILABLE);
        std::fs::remove_dir_all(root).unwrap();
    }
}
