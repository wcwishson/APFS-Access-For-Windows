//! The blocking client of the control pipe.

use crate::cancel::{throw_if_cancelled, CancellationSignal};
use crate::codec::{self, PipeEnvelope};
use crate::constants::message_types;
use crate::messages::StatusChangedPayload;
use crate::peer::PipePeer;
use crate::pipe::{NamedPipeMessageClient, SharedCancellation};
use apfs_model::error::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const POLL: Duration = Duration::from_millis(10);

/// The receiver thread's cancellation: disposal or the cancellation given to `connect`.
struct ReceiveCancellation {
    own: AtomicBool,
    parent: SharedCancellation,
}

impl CancellationSignal for ReceiveCancellation {
    fn is_cancelled(&self) -> bool {
        self.own.load(Ordering::SeqCst) || self.parent.is_cancelled()
    }
}

/// `AgentControlClient`: validates the service's initial status, then routes every non-status
/// frame through a one-slot reply queue while a background thread keeps draining (and
/// validating) `StatusChanged` broadcasts, so broadcasts never back up behind a pending reply.
pub struct AgentControlClient {
    peer: Arc<PipePeer>,
    initial_status: StatusChangedPayload,
    replies: Mutex<Receiver<PipeEnvelope>>,
    fault: Arc<Mutex<Option<Error>>>,
    receive_cancellation: Arc<ReceiveCancellation>,
    receiver: Mutex<Option<JoinHandle<()>>>,
}

impl AgentControlClient {
    /// `ConnectAsync(peer, token)`: reads and validates the greeting; on any failure the peer is
    /// disposed. `cancel` also stops the background receiver later (a linked token in 1.0.7).
    pub fn connect_peer(peer: PipePeer, cancel: SharedCancellation) -> Result<AgentControlClient> {
        let greeting = peer.read_message(&*cancel).and_then(|greeting| require_status(greeting.as_ref()));
        let status = match greeting {
            Ok(status) => status,
            Err(error) => {
                peer.dispose();
                return Err(error);
            }
        };
        let peer = Arc::new(peer);
        let receive_cancellation = Arc::new(ReceiveCancellation { own: AtomicBool::new(false), parent: cancel });
        let (sender, replies) = sync_channel::<PipeEnvelope>(1);
        let fault = Arc::new(Mutex::new(None));
        let receiver = {
            let peer = peer.clone();
            let cancel = receive_cancellation.clone();
            let fault = fault.clone();
            std::thread::Builder::new()
                .name("apfs-agent-receiver".into())
                .spawn(move || receive(&peer, sender, &cancel, &fault))
                .map_err(|e| Error::Io(e.to_string()))?
        };
        Ok(AgentControlClient {
            peer,
            initial_status: status,
            replies: Mutex::new(replies),
            fault,
            receive_cancellation,
            receiver: Mutex::new(Some(receiver)),
        })
    }

    pub fn connect(pipe_name: &str, timeout_milliseconds: i32, cancel: SharedCancellation) -> Result<AgentControlClient> {
        let peer = NamedPipeMessageClient::connect(pipe_name, timeout_milliseconds, &*cancel)?;
        Self::connect_peer(peer, cancel)
    }

    /// `InitialStatus` / `ValidatedInitialStatus`.
    pub fn initial_status(&self) -> &StatusChangedPayload {
        &self.initial_status
    }

    pub fn send(&self, message: &PipeEnvelope, cancel: &dyn CancellationSignal) -> Result<()> {
        self.peer.send(message, cancel)
    }

    /// `ReadMessageAsync(token)`: the next non-status frame; `None` once the service closed the
    /// pipe (or the client was disposed); the receiver's failure once it faulted.
    pub fn read_message(&self, cancel: &dyn CancellationSignal) -> Result<Option<PipeEnvelope>> {
        throw_if_cancelled(cancel)?;
        let replies = self.replies.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            throw_if_cancelled(cancel)?;
            match replies.recv_timeout(POLL) {
                Ok(message) => return Ok(Some(message)),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    throw_if_cancelled(cancel)?;
                    return match self.fault.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                        Some(error) => Err(error),
                        None => Ok(None),
                    };
                }
            }
        }
    }

    /// `DisposeAsync()`: stops the receiver, disposes the peer and waits for the receiver; safe to
    /// call repeatedly and from several threads.
    pub fn dispose(&self) {
        self.receive_cancellation.own.store(true, Ordering::SeqCst);
        self.peer.dispose();
        let receiver = self.receiver.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(receiver) = receiver {
            let _ = receiver.join();
        }
    }
}

impl std::fmt::Debug for AgentControlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentControlClient").field("initial_status", &self.initial_status).finish_non_exhaustive()
    }
}

impl Drop for AgentControlClient {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn receive(
    peer: &PipePeer,
    sender: SyncSender<PipeEnvelope>,
    cancel: &ReceiveCancellation,
    fault: &Mutex<Option<Error>>,
) {
    let failure = loop {
        match peer.read_message(cancel) {
            Ok(Some(message)) => {
                // Broadcasts may precede the service's reply: keep draining status while a
                // reply waits, without accumulating an unbounded queue.
                if message.message_type == message_types::STATUS_CHANGED {
                    if let Err(error) = require_status(Some(&message)) {
                        break Some(error);
                    }
                    continue;
                }
                let mut pending = message;
                loop {
                    match sender.try_send(pending) {
                        Ok(()) => break,
                        Err(TrySendError::Full(message)) => {
                            if cancel.is_cancelled() {
                                return;
                            }
                            pending = message;
                            std::thread::sleep(POLL);
                        }
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                }
            }
            Ok(None) => break None,
            Err(Error::OperationCanceled) if cancel.is_cancelled() => break None,
            Err(error) => break Some(error),
        }
    };
    if let Some(error) = failure {
        *fault.lock().unwrap_or_else(|p| p.into_inner()) = Some(error);
    }
    drop(sender);
}

fn require_status(message: Option<&PipeEnvelope>) -> Result<StatusChangedPayload> {
    let invalid = || Error::Io("The service returned an invalid initial status. Refresh before retrying.".into());
    let message = message.ok_or_else(invalid)?;
    if message.message_type != message_types::STATUS_CHANGED || !codec::validate(message).is_valid {
        return Err(invalid());
    }
    codec::try_get_payload::<StatusChangedPayload>(message).ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::{Linked, NeverCancelled};
    use crate::constants::schema;
    use crate::for_tests::*;

    fn status_frame() -> PipeEnvelope {
        let status = StatusChangedPayload { inventory_generation: Some(1), ..Default::default() };
        codec::create(message_types::STATUS_CHANGED, Some(&status), None, schema::SCHEMA1).unwrap()
    }

    fn never() -> SharedCancellation {
        Arc::new(NeverCancelled)
    }

    #[test]
    fn initial_status_is_required() {
        let (client_end, service_end) = pair();
        let service = PipePeer::new(service_end);
        service.send(&create_v1(message_types::PONG, &crate::messages::PongPayload::default()).unwrap(), &NeverCancelled).unwrap();
        let error = AgentControlClient::connect_peer(PipePeer::new(client_end), never()).unwrap_err();
        assert_eq!(error, Error::Io("The service returned an invalid initial status. Refresh before retrying.".into()));

        let (client_end, service_end) = pair();
        drop(service_end);
        let error = AgentControlClient::connect_peer(PipePeer::new(client_end), never()).unwrap_err();
        assert_eq!(error, Error::Io("The service returned an invalid initial status. Refresh before retrying.".into()));
    }

    #[test]
    fn status_broadcasts_are_drained_and_replies_are_queued_in_order() {
        let (client_end, service_end) = pair();
        let service = PipePeer::new(service_end);
        service.send(&status_frame(), &NeverCancelled).unwrap();
        let client = AgentControlClient::connect_peer(PipePeer::new(client_end), never()).unwrap();
        assert_eq!(client.initial_status().inventory_generation, Some(1));

        let pong = create_v1(message_types::PONG, &crate::messages::PongPayload::default()).unwrap();
        for _ in 0..50 {
            service.send(&status_frame(), &NeverCancelled).unwrap();
        }
        service.send(&pong, &NeverCancelled).unwrap();
        service.send(&status_frame(), &NeverCancelled).unwrap();
        let ack = create_v1(message_types::ACK, &crate::messages::PongPayload::default()).unwrap();
        service.send(&ack, &NeverCancelled).unwrap();
        assert_eq!(client.read_message(&NeverCancelled).unwrap(), Some(pong));
        assert_eq!(client.read_message(&NeverCancelled).unwrap(), Some(ack));
        service.dispose();
        assert_eq!(client.read_message(&NeverCancelled).unwrap(), None);
        client.dispose();
        client.dispose();
    }

    #[test]
    fn an_invalid_status_broadcast_faults_the_reader() {
        let (client_end, service_end) = pair();
        let service = PipePeer::new(service_end);
        service.send(&status_frame(), &NeverCancelled).unwrap();
        let client = AgentControlClient::connect_peer(PipePeer::new(client_end), never()).unwrap();
        let bad = PipeEnvelope::new(message_types::STATUS_CHANGED, None, None, schema::SCHEMA1);
        service.send(&bad, &NeverCancelled).unwrap();
        let expected = Error::Io("The service returned an invalid initial status. Refresh before retrying.".into());
        assert_eq!(client.read_message(&NeverCancelled).unwrap_err(), expected);
        assert_eq!(client.read_message(&NeverCancelled).unwrap_err(), expected);
    }

    #[test]
    fn read_honours_cancellation() {
        let (client_end, service_end) = pair();
        let service = PipePeer::new(service_end);
        service.send(&status_frame(), &NeverCancelled).unwrap();
        let client = AgentControlClient::connect_peer(PipePeer::new(client_end), never()).unwrap();
        let cancelled = AtomicBool::new(true);
        assert_eq!(client.read_message(&cancelled).unwrap_err(), Error::OperationCanceled);
        let cancel_soon = Linked::with_timeout(&NeverCancelled, Duration::from_millis(50));
        assert_eq!(client.read_message(&cancel_soon).unwrap_err(), Error::OperationCanceled);
        drop(service);
    }
}
