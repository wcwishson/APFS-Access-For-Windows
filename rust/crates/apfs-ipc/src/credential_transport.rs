//! How the passwords of an image get from the client to the service.
//!
//! The JSON channel carries only selectors and operation identity. A separate one-instance pipe
//! (`ApfsAccess.Unlock.{operationId}`) binds APC1 credential frames to the exact authenticated
//! control client:
//!
//! 1. The service creates the single first instance with `PipeOptions.CurrentUserOnly` (owner and
//!    the only allow ACE: the token's default owner) and waits for the client; everything runs
//!    under a 10 second deadline linked to the caller's cancellation.
//! 2. It authenticates the client endpoint, then requires the pipe client process id to equal the
//!    operation owner's and that process's start time (UTC ticks) to be unchanged.
//! 3. It writes the ready byte `1` and receives exactly one frame (unlock) or two (the old and the
//!    new password), then end of stream.
//!
//! The client connects (no timeout besides the deadline), authenticates the service, requires the
//! ready byte, sends its frames and closes the pipe (the end of stream is part of the protocol).
//! The credentials are disposed whatever happens.

use crate::auth;
use crate::cancel::{CancellationSignal, Linked};
use crate::pipe::{connect_client, create_server_instance, current_user_only_sddl};
use crate::win::{self, Win32Pipe};
use apfs_model::credential::SupervisedCredentialSet;
use apfs_model::error::{Error, Result};
use apfs_model::net::Guid;
use std::time::{Duration, Instant};

/// The deadline of one credential exchange.
pub const DEADLINE: Duration = Duration::from_secs(10);

/// Requires the exact lowercase `D` form of a GUID.
pub fn pipe_name(operation_id: &str) -> Result<String> {
    match Guid::try_parse_exact_d(operation_id) {
        Some(id) if id.to_d() == operation_id => Ok(format!("ApfsAccess.Unlock.{operation_id}")),
        _ => Err(Error::Argument("Invalid credential operation identity.".into())),
    }
}

/// How a credential pipe authenticates its peer (the production rules, or a test double).
pub type Authenticate<'a> = &'a dyn Fn(std::os::windows::io::BorrowedHandle<'_>) -> Result<()>;

/// Steps 1-3 of the server side up to (and including) the ready byte.
fn accept_owner(
    name: &str,
    expected_client_pid: i32,
    expected_start_time: i64,
    deadline: &Linked<'_>,
    authenticate: Authenticate<'_>,
) -> Result<Win32Pipe> {
    let pipe = create_server_instance(name, &current_user_only_sddl()?, 1, 4096, 4096)?
        .with_deadline(Instant::now() + DEADLINE);
    pipe.wait_for_connection(deadline)?;
    authenticate(pipe.handle())?;
    if auth::source::client_process_id(pipe.handle())? != expected_client_pid {
        return Err(Error::UnauthorizedAccess("Credential client differs from selected operation owner.".into()));
    }
    if win::process_start_time_utc_ticks(expected_client_pid)? != expected_start_time {
        return Err(Error::UnauthorizedAccess("Credential owner changed.".into()));
    }
    pipe.write_all_bytes(&[1], deadline)?;
    Ok(pipe)
}

/// The client side up to (and including) the ready byte.
fn connect_service(name: &str, deadline: &Linked<'_>, authenticate: Authenticate<'_>) -> Result<Win32Pipe> {
    let pipe = connect_client(name, None, deadline)?.with_deadline(Instant::now() + DEADLINE);
    authenticate(pipe.handle())?;
    let mut ready = [0u8; 1];
    if pipe.read_some(&mut ready, deadline)? == 0 {
        return Err(Error::Io("Unable to read beyond the end of the stream.".into()));
    }
    if ready[0] != 1 {
        return Err(Error::Io("Credential transport was refused.".into()));
    }
    Ok(pipe)
}

/// Takes the `expected_count` passwords of one operation from the client that asked for it.
pub fn receive(
    operation_id: &str,
    expected_client_pid: i32,
    expected_start_time: i64,
    expected_count: i32,
    cancel: &dyn CancellationSignal,
) -> Result<SupervisedCredentialSet> {
    receive_core(operation_id, expected_client_pid, expected_start_time, expected_count, cancel, &auth::authenticate_client)
}

fn receive_core(
    operation_id: &str,
    expected_client_pid: i32,
    expected_start_time: i64,
    expected_count: i32,
    cancel: &dyn CancellationSignal,
    authenticate: Authenticate<'_>,
) -> Result<SupervisedCredentialSet> {
    if expected_client_pid <= 0 || expected_start_time <= 0 || !(expected_count == 1 || expected_count == 2) {
        return Err(Error::UnauthorizedAccess("Authenticated credential client and exact frame count required.".into()));
    }
    let deadline = Linked::with_timeout(cancel, DEADLINE);
    let pipe = accept_owner(&pipe_name(operation_id)?, expected_client_pid, expected_start_time, &deadline, authenticate)?;
    SupervisedCredentialSet::receive_with(|buffer| pipe.read_some(buffer, &deadline), expected_count as usize)
}

/// Hands the passwords of one operation to the service; they are disposed either way.
pub fn send(operation_id: &str, credentials: SupervisedCredentialSet, cancel: &dyn CancellationSignal) -> Result<()> {
    send_core(operation_id, credentials, cancel, &auth::authenticate_server)
}

fn send_core(
    operation_id: &str,
    mut credentials: SupervisedCredentialSet,
    cancel: &dyn CancellationSignal,
    authenticate: Authenticate<'_>,
) -> Result<()> {
    let result = (|| {
        let deadline = Linked::with_timeout(cancel, DEADLINE);
        let pipe = connect_service(&pipe_name(operation_id)?, &deadline, authenticate)?;
        credentials.send_with(|bytes| pipe.write_all_bytes(bytes, &deadline))
        // The pipe closes here: end of stream is required by the receiver.
    })();
    credentials.dispose();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::NeverCancelled;
    use apfs_model::credential::SupervisedCredential;

    fn no_auth(_: std::os::windows::io::BorrowedHandle<'_>) -> Result<()> {
        Ok(())
    }

    fn fresh_operation_id() -> String {
        // A random-enough lowercase D GUID from the clock and pid (tests only).
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let value = nanos ^ ((std::process::id() as u128) << 96) ^ (&nanos as *const u128 as usize as u128);
        let hex = format!("{value:032x}");
        format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
    }

    fn own_start_ticks() -> i64 {
        win::process_start_time_utc_ticks(std::process::id() as i32).unwrap()
    }

    #[test]
    fn pipe_names_require_exact_lowercase_d_guid() {
        let id = "0123abcd-0123-4567-89ab-0123456789ab";
        assert_eq!(pipe_name(id).unwrap(), format!("ApfsAccess.Unlock.{id}"));
        for bad in ["0123ABCD-0123-4567-89ab-0123456789ab", "{0123abcd-0123-4567-89ab-0123456789ab}", "", "x"] {
            let error = pipe_name(bad).unwrap_err();
            assert_eq!(error, Error::Argument("Invalid credential operation identity.".into()));
        }
    }

    #[test]
    fn receive_requires_an_authenticated_owner_and_frame_count() {
        let id = fresh_operation_id();
        for (pid, ticks, count) in [(0, 1, 1), (1, 0, 1), (1, 1, 0), (1, 1, 3)] {
            assert_eq!(
                receive(&id, pid, ticks, count, &NeverCancelled).unwrap_err(),
                Error::UnauthorizedAccess("Authenticated credential client and exact frame count required.".into())
            );
        }
    }

    fn set(first: &str, second: Option<&str>) -> SupervisedCredentialSet {
        let secret = |text: &str| SupervisedCredential::from_secret_utf16(&text.encode_utf16().collect::<Vec<_>>()).unwrap();
        SupervisedCredentialSet::own(secret(first), second.map(secret))
    }

    /// Sends `sent` over a live pipe to a receiver that wants `count` passwords.
    fn exchange(sent: SupervisedCredentialSet, count: i32) -> Result<SupervisedCredentialSet> {
        let (id, pid, ticks) = (fresh_operation_id(), std::process::id() as i32, own_start_ticks());
        std::thread::scope(|scope| {
            let server = scope.spawn(|| receive_core(&id, pid, ticks, count, &NeverCancelled, &no_auth));
            send_core(&id, sent, &NeverCancelled, &no_auth).unwrap();
            server.join().unwrap()
        })
    }

    #[test]
    fn passwords_cross_a_live_pipe_and_their_count_is_exact() {
        let mut frame = Vec::new();
        exchange(set("correct horse", None), 1).unwrap().send_with(|bytes| {
            frame.extend_from_slice(bytes);
            Ok(())
        }).unwrap();
        assert!(frame.ends_with(b"correct horse") && frame.len() == 8 + 13);
        assert_eq!(exchange(set("old", Some("new")), 2).unwrap().count(), 2);
        // One where two are expected: end of stream inside the second header.
        let error = exchange(set("only", None), 2).unwrap_err();
        assert_eq!(error, Error::Io("Unable to read beyond the end of the stream.".into()));
    }

    #[test]
    fn receive_refuses_a_different_owner_and_a_changed_start_time() {
        let pid = std::process::id() as i32;
        let ticks = own_start_ticks();
        for (expected_pid, expected_ticks, message) in [
            (pid + 1_000_000, ticks, "Credential client differs from selected operation owner."),
            (pid, ticks + 1, "Credential owner changed."),
        ] {
            let id = fresh_operation_id();
            let server_id = id.clone();
            let server = std::thread::spawn(move || {
                receive_core(&server_id, expected_pid, expected_ticks, 1, &NeverCancelled, &no_auth)
            });
            // The server refuses before the ready byte and closes the pipe.
            let sent = send_core(&id, set("secret", None), &NeverCancelled, &no_auth);
            assert_eq!(sent.unwrap_err(), Error::Io("Unable to read beyond the end of the stream.".into()));
            assert_eq!(server.join().unwrap().unwrap_err(), Error::UnauthorizedAccess(message.into()));
        }
    }

    #[test]
    fn receive_times_out_without_a_client() {
        let id = fresh_operation_id();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let started = Instant::now();
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| receive_core(&id, 1, 1, 1, &cancel, &no_auth));
            std::thread::sleep(Duration::from_millis(100));
            cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(handle.join().unwrap().unwrap_err(), Error::OperationCanceled);
        });
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
