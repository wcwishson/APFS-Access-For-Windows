//! Server and client over synchronous Win32 named pipes.
//!
//! The API is blocking: [`NamedPipeMessageServer::run`] accepts clients until cancelled and runs
//! each handler on its own thread; [`NamedPipeMessageClient::connect`] returns a connected
//! [`PipePeer`]. Cancellation is a polled [`CancellationSignal`].
//!
//! Server pipe (production name): duplex, byte mode, unlimited instances, zero-sized buffers,
//! overlapped, not inheritable, no `FILE_FLAG_FIRST_PIPE_INSTANCE` (a squatter is defeated by the
//! client authenticating the server), and a protected DACL
//! `O:{user}D:P(A;;0x1f019f;;;SY)(A;;0x1f019f;;;BA)(A;;0x1f019f;;;{user})`: the service is
//! commonly elevated while Tray and CLI run with a standard token, and the default DACL of an
//! elevated creator would deny that same user's non-elevated client.
//!
//! Hardening beyond the 1.0.7 build (no observable change for local clients): server pipes are
//! created with `PIPE_REJECT_REMOTE_CLIENTS` (remote callers could otherwise present a process id
//! that names an unrelated local process), and clients open the pipe with
//! `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` so a squatting server cannot impersonate the
//! client before the client authenticates it.

use crate::auth;
use crate::cancel::CancellationSignal;
use crate::peer::PipePeer;
use crate::win::{self, SecurityDescriptor, Win32Pipe};
use apfs_model::error::{Error, Result};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, WaitNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
};

pub const ACTIVE_CLIENT_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
/// `PipeAccessRights.FullControl`.
const PIPE_FULL_CONTROL: &str = "0x1f019f";

/// `\\.\pipe\{name}`.
fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

fn open_error(code: u32) -> Error {
    if code == ERROR_ACCESS_DENIED {
        Error::UnauthorizedAccess("Access to the path is denied.".into())
    } else {
        Error::Io(win::system_message(code))
    }
}

/// The production pipe's protected DACL (owner and full control for the current user, plus
/// LocalSystem and Administrators).
pub(crate) fn control_pipe_sddl() -> Result<String> {
    let user = win::current_user_sid()?;
    Ok(format!(
        "O:{user}D:P(A;;{PIPE_FULL_CONTROL};;;SY)(A;;{PIPE_FULL_CONTROL};;;BA)(A;;{PIPE_FULL_CONTROL};;;{user})"
    ))
}

/// Only the person who runs this program. Named as the person, not as the token's default owner:
/// for an administrator that is the group, which a terminal without those rights is not in.
pub(crate) fn current_user_only_sddl() -> Result<String> {
    let user = win::current_user_sid()?;
    Ok(format!("O:{user}D:P(A;;{PIPE_FULL_CONTROL};;;{user})"))
}

/// `CreateNamedPipeW` for one duplex, byte-mode, overlapped server instance. As .NET does,
/// a single-instance pipe adds `FILE_FLAG_FIRST_PIPE_INSTANCE`.
pub(crate) fn create_server_instance(
    name: &str,
    sddl: &str,
    max_instances: u32,
    out_buffer: u32,
    in_buffer: u32,
) -> Result<Win32Pipe> {
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    let attributes = descriptor.attributes();
    let path = win::wide_nul(&pipe_path(name));
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if max_instances == 1 {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: `path` is NUL-terminated and `attributes` points at a descriptor alive for the call.
    let handle = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            out_buffer,
            in_buffer,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(open_error(win::last_error()));
    }
    // SAFETY: CreateNamedPipeW returned a fresh handle owned by nobody else.
    Win32Pipe::new(unsafe { OwnedHandle::from_raw_handle(handle as _) })
}

/// `NamedPipeClientStream.ConnectAsync(timeout, token)`: retries while no instance exists or all
/// are busy, until the timeout (`TimeoutException`) or cancellation.
pub(crate) fn connect_client(name: &str, timeout: Option<Duration>, cancel: &dyn CancellationSignal) -> Result<Win32Pipe> {
    let path = win::wide_nul(&pipe_path(name));
    let start = Instant::now();
    loop {
        if cancel.is_cancelled() {
            return Err(Error::OperationCanceled);
        }
        let remaining = match timeout {
            Some(limit) => {
                let elapsed = start.elapsed();
                if elapsed >= limit {
                    return Err(Error::Timeout("The operation has timed out.".into()));
                }
                limit - elapsed
            }
            None => Duration::from_millis(50),
        };
        let slice = remaining.min(Duration::from_millis(50)).as_millis().max(1) as u32;
        // SAFETY: `path` is NUL-terminated.
        if unsafe { WaitNamedPipeW(path.as_ptr(), slice) } == 0 {
            let code = win::last_error();
            if code == ERROR_FILE_NOT_FOUND {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            if code == ERROR_SEM_TIMEOUT {
                continue;
            }
            return Err(open_error(code));
        }
        // SAFETY: `path` is NUL-terminated; no security attributes or template.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let code = win::last_error();
            if code == ERROR_PIPE_BUSY || code == ERROR_FILE_NOT_FOUND {
                continue;
            }
            return Err(open_error(code));
        }
        // SAFETY: CreateFileW returned a fresh handle owned by nobody else.
        return Win32Pipe::new(unsafe { OwnedHandle::from_raw_handle(handle as _) });
    }
}

/// The per-connection handler: runs on its own thread with the server's cancellation.
pub type ClientHandler = dyn Fn(Arc<PipePeer>, &dyn CancellationSignal) -> Result<()> + Send + Sync;

/// A shareable cancellation for handler threads that may outlive [`NamedPipeMessageServer::run`].
pub type SharedCancellation = Arc<dyn CancellationSignal + Send>;

#[derive(Default)]
struct ActiveClients {
    count: Mutex<usize>,
    drained: Condvar,
}

impl ActiveClients {
    fn start(&self) {
        *self.count.lock().unwrap_or_else(|p| p.into_inner()) += 1;
    }

    fn finish(&self) {
        let mut count = self.count.lock().unwrap_or_else(|p| p.into_inner());
        *count -= 1;
        self.drained.notify_all();
    }

    /// Waits until no client is active; returns the number still active at the timeout.
    fn drain(&self, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        let mut count = self.count.lock().unwrap_or_else(|p| p.into_inner());
        while *count > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            count = self.drained.wait_timeout(count, deadline - now).unwrap_or_else(|p| p.into_inner()).0;
        }
        *count
    }
}

pub struct NamedPipeMessageServer {
    pipe_name: String,
    requires_endpoint_authentication: bool,
}

impl NamedPipeMessageServer {
    /// `new NamedPipeMessageServer(pipeName)`.
    pub fn new(pipe_name: &str) -> Result<Self> {
        if apfs_model::net::is_null_or_white_space(Some(pipe_name)) {
            return Err(Error::Argument("Pipe name cannot be null or whitespace. (Parameter 'pipeName')".into()));
        }
        Ok(NamedPipeMessageServer {
            pipe_name: pipe_name.to_string(),
            requires_endpoint_authentication: auth::is_required(pipe_name),
        })
    }

    fn create_instance(&self) -> Result<Win32Pipe> {
        create_server_instance(&self.pipe_name, &control_pipe_sddl()?, PIPE_UNLIMITED_INSTANCES, 0, 0)
    }

    /// `RunAsync(clientHandler, token)`: accepts clients until `cancel` fires, then waits up to
    /// [`ACTIVE_CLIENT_DRAIN_TIMEOUT`] for active handlers. Clients that fail endpoint
    /// authentication are disconnected without any frame and never reach the handler.
    pub fn run(&self, handler: Arc<ClientHandler>, cancel: SharedCancellation) -> Result<()> {
        let active = Arc::new(ActiveClients::default());
        let mut listening = self.create_instance()?;
        while !cancel.is_cancelled() {
            match listening.wait_for_connection(&*cancel) {
                Ok(()) => {}
                Err(Error::OperationCanceled) if cancel.is_cancelled() => break,
                Err(error) => return Err(error),
            }
            // Keep a listener available while this client is authenticated and served.
            let connected = std::mem::replace(&mut listening, self.create_instance()?);
            let peer = if self.requires_endpoint_authentication {
                if auth::authenticate_client(connected.handle()).is_err() {
                    connected.close();
                    continue;
                }
                let identity = auth::source::client_process_id(connected.handle())
                    .and_then(|pid| win::process_start_time_utc_ticks(pid).map(|ticks| (pid, ticks)));
                match identity {
                    Ok((pid, ticks)) => PipePeer::new(connected).with_authenticated_client(pid, ticks),
                    Err(_) => {
                        connected.close();
                        continue;
                    }
                }
            } else {
                PipePeer::new(connected)
            };
            start_client(Arc::new(peer), handler.clone(), cancel.clone(), active.clone())?;
        }
        listening.close();
        let remaining = active.drain(ACTIVE_CLIENT_DRAIN_TIMEOUT);
        if remaining > 0 {
            return Err(Error::Timeout(format!(
                "Timed out waiting for {remaining} active pipe client(s) to finish cleanup."
            )));
        }
        Ok(())
    }
}

/// `AcceptedPipeClientOwner.Start`: the handler runs on its own thread; the peer is disposed
/// when it returns, whatever the outcome.
fn start_client(
    peer: Arc<PipePeer>,
    handler: Arc<ClientHandler>,
    cancel: SharedCancellation,
    active: Arc<ActiveClients>,
) -> Result<()> {
    active.start();
    let owner = active.clone();
    let spawned = std::thread::Builder::new().name("apfs-pipe-client".into()).spawn(move || {
        struct Finish(Arc<ActiveClients>, Arc<PipePeer>);
        impl Drop for Finish {
            fn drop(&mut self) {
                self.1.dispose();
                self.0.finish();
            }
        }
        let _finish = Finish(owner, peer.clone());
        // Handler failures end only this client (the 1.0.7 task faults unobserved).
        let _ = handler(peer, &*cancel);
    });
    match spawned {
        Ok(_) => Ok(()),
        Err(error) => {
            active.finish();
            Err(Error::Io(error.to_string()))
        }
    }
}

pub struct NamedPipeMessageClient;

impl NamedPipeMessageClient {
    /// `ConnectAsync(pipeName, timeoutMilliseconds, token)`: connects, authenticates the server
    /// when the name is the production pipe, and returns the peer.
    pub fn connect(pipe_name: &str, timeout_milliseconds: i32, cancel: &dyn CancellationSignal) -> Result<PipePeer> {
        if apfs_model::net::is_null_or_white_space(Some(pipe_name)) {
            return Err(Error::Argument(
                "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'pipeName')".into(),
            ));
        }
        if timeout_milliseconds <= 0 {
            return Err(Error::Argument(
                "Specified argument was out of the range of valid values. (Parameter 'timeoutMilliseconds')".into(),
            ));
        }
        let pipe = connect_client(pipe_name, Some(Duration::from_millis(timeout_milliseconds as u64)), cancel)?;
        if auth::is_required(pipe_name) {
            if let Err(error) = auth::authenticate_server(pipe.handle()) {
                pipe.close();
                return Err(error);
            }
        }
        Ok(PipePeer::new(pipe))
    }
}

#[cfg(test)]
mod tests {
    //! Live in-process server and client over a
    //! non-production pipe name (no endpoint authentication).

    use super::*;
    use crate::cancel::NeverCancelled;
    use crate::codec;
    use crate::constants::{commands, message_types, schema};
    use crate::messages::{AckPayload, ControlOperationRequestPayload, PongPayload};
    use apfs_json::NetDateTime as DateTime;
    use apfs_model::net::Guid;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread::JoinHandle;

    #[test]
    fn the_password_channel_is_for_the_person_and_not_for_a_group() {
        let user = win::current_user_sid().unwrap();
        assert!(user.starts_with("S-1-5-21-") || user.starts_with("S-1-12-"), "{user}");
        assert_eq!(current_user_only_sddl().unwrap(), format!("O:{user}D:P(A;;{PIPE_FULL_CONTROL};;;{user})"));
    }

    fn unique(prefix: &str) -> String {
        format!("ApfsAccess.{prefix}.{}", Guid::new_v4().to_n())
    }

    fn start(name: &str, handler: Arc<ClientHandler>) -> (Arc<AtomicBool>, JoinHandle<Result<()>>) {
        let cancel = Arc::new(AtomicBool::new(false));
        let server = NamedPipeMessageServer::new(name).unwrap();
        let shared: SharedCancellation = cancel.clone();
        (cancel, std::thread::spawn(move || server.run(handler, shared)))
    }

    fn ping(request_id: &str) -> crate::PipeEnvelope {
        let payload = PongPayload { timestamp_utc: DateTime::utc_now() };
        codec::create(message_types::PING, Some(&payload), Some(request_id), schema::SCHEMA1).unwrap()
    }

    #[test]
    fn server_with_acl_starts_and_stops_without_clients() {
        let (cancel, server) = start(&unique("Diagnostic"), Arc::new(|_, _| Ok(())));
        std::thread::sleep(Duration::from_millis(250));
        assert!(!server.is_finished(), "the server stopped before cancellation");
        cancel.store(true, Ordering::SeqCst);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn ping_pong_crosses_server_and_client() {
        let name = unique("Test");
        let (cancel, server) = start(
            &name,
            Arc::new(|peer: Arc<PipePeer>, token: &dyn CancellationSignal| {
                let incoming = peer.read_message(token)?.expect("a message");
                assert_eq!(incoming.message_type, message_types::PING);
                let pong = PongPayload { timestamp_utc: DateTime::utc_now() };
                peer.send(
                    &codec::create(message_types::PONG, Some(&pong), incoming.request_id.as_deref(), schema::SCHEMA1)?,
                    token,
                )
            }),
        );
        let client = NamedPipeMessageClient::connect(&name, 2000, &NeverCancelled).unwrap();
        client.send(&ping("ping-1"), &NeverCancelled).unwrap();
        let pong = client.read_message(&NeverCancelled).unwrap().expect("a reply");
        assert_eq!(pong.message_type, message_types::PONG);
        assert_eq!(pong.request_id.as_deref(), Some("ping-1"));
        client.dispose();
        cancel.store(true, Ordering::SeqCst);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn client_reconnects_after_server_restart() {
        let name = unique("Restart");
        for request_id in ["first", "second"] {
            let stop = Arc::new(AtomicBool::new(false));
            let server = NamedPipeMessageServer::new(&name).unwrap();
            let handler_stop = stop.clone();
            let handler: Arc<ClientHandler> = Arc::new(move |peer: Arc<PipePeer>, token: &dyn CancellationSignal| {
                let message = peer.read_message(token)?.expect("a message");
                let ack = AckPayload { success: true, message: Some("ok".into()), ..Default::default() };
                peer.send(
                    &codec::create(message_types::ACK, Some(&ack), message.request_id.as_deref(), schema::SCHEMA1)?,
                    token,
                )?;
                handler_stop.store(true, Ordering::SeqCst);
                Ok(())
            });
            let shared: SharedCancellation = stop.clone();
            let thread = std::thread::spawn(move || server.run(handler, shared));
            let client = NamedPipeMessageClient::connect(&name, 2000, &NeverCancelled).unwrap();
            client.send(&ping(request_id), &NeverCancelled).unwrap();
            let response = client.read_message(&NeverCancelled).unwrap().expect("a reply");
            assert_eq!(response.message_type, message_types::ACK);
            assert_eq!(response.request_id.as_deref(), Some(request_id));
            client.dispose();
            thread.join().unwrap().unwrap();
        }
    }

    #[test]
    fn server_completes_when_client_disconnects_first() {
        let name = unique("Disconnect");
        let (handled_tx, handled_rx) = mpsc::channel::<()>();
        let handled_tx = Mutex::new(handled_tx);
        let (cancel, server) = start(
            &name,
            Arc::new(move |peer: Arc<PipePeer>, token: &dyn CancellationSignal| {
                assert!(peer.read_message(token)?.is_some());
                let _ = handled_tx.lock().unwrap().send(());
                Ok(())
            }),
        );
        let client = NamedPipeMessageClient::connect(&name, 2000, &NeverCancelled).unwrap();
        client.send(&ping("disconnect-first"), &NeverCancelled).unwrap();
        client.dispose();
        handled_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        cancel.store(true, Ordering::SeqCst);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn shutdown_does_not_wait_forever_for_a_blocked_handler() {
        let name = unique("BlockedShutdown");
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let started_tx = Mutex::new(started_tx);
        let release = Arc::new(AtomicBool::new(false));
        let handler_release = release.clone();
        let (cancel, server) = start(
            &name,
            Arc::new(move |_: Arc<PipePeer>, _: &dyn CancellationSignal| {
                let _ = started_tx.lock().unwrap().send(());
                // Ignores cancellation on purpose, like the 1.0.7 handler awaiting releaseHandler.
                while !handler_release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(())
            }),
        );
        let client = NamedPipeMessageClient::connect(&name, 2000, &NeverCancelled).unwrap();
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let stopping = Instant::now();
        cancel.store(true, Ordering::SeqCst);
        let outcome = server.join().unwrap();
        release.store(true, Ordering::SeqCst);
        assert!(stopping.elapsed() < Duration::from_secs(4), "{:?}", stopping.elapsed());
        match outcome {
            Err(Error::Timeout(message)) => {
                assert_eq!(message, "Timed out waiting for 1 active pipe client(s) to finish cleanup.")
            }
            other => panic!("expected a drain timeout, got {other:?}"),
        }
        client.dispose();
    }

    #[test]
    fn structurally_invalid_schema2_request_reaches_the_server() {
        let name = unique("InvalidSchema2");
        let (received_tx, received_rx) = mpsc::channel::<crate::PipeEnvelope>();
        let received_tx = Mutex::new(received_tx);
        let (cancel, server) = start(
            &name,
            Arc::new(move |peer: Arc<PipePeer>, token: &dyn CancellationSignal| {
                let incoming = peer.read_message(token)?.expect("a message");
                let _ = received_tx.lock().unwrap().send(incoming);
                Ok(())
            }),
        );
        let client = NamedPipeMessageClient::connect(&name, 2000, &NeverCancelled).unwrap();
        let request = ControlOperationRequestPayload::new(Guid::new_v4().to_d(), commands::MOUNT, None, None, None);
        let invalid = codec::create(
            message_types::CONTROL_OPERATION_REQUEST,
            Some(&request),
            Some("invalid-schema2-1"),
            schema::SCHEMA2,
        )
        .unwrap();
        client.send(&invalid, &NeverCancelled).unwrap();
        let envelope = received_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(envelope.request_id.as_deref(), Some("invalid-schema2-1"));
        assert!(!codec::validate(&envelope).is_valid);
        client.dispose();
        cancel.store(true, Ordering::SeqCst);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn connect_validates_arguments_and_times_out() {
        assert!(matches!(NamedPipeMessageClient::connect(" ", 2000, &NeverCancelled), Err(Error::Argument(_))));
        assert!(matches!(NamedPipeMessageClient::connect("x", 0, &NeverCancelled), Err(Error::Argument(_))));
        assert!(matches!(NamedPipeMessageServer::new(""), Err(Error::Argument(_))));
        let started = Instant::now();
        let missing = NamedPipeMessageClient::connect(&unique("Missing"), 200, &NeverCancelled);
        assert!(matches!(missing, Err(Error::Timeout(_))), "{missing:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
