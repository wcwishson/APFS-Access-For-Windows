//! The control pipe: tells every client the current status and carries its requests to the service.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use apfs_backend::CancelToken;
use apfs_ipc::cancel::{CancellationSignal, Linked, NeverCancelled};
use apfs_ipc::codec::{self, PipeEnvelope};
use apfs_ipc::constants::{codes, message_types, schema};
use apfs_ipc::drives::DrivesAnswer;
use apfs_ipc::messages::{
    AckPayload, InventoryPayload, OperationCancellationRequestPayload, OperationResultQueryPayload, PongPayload,
};
use apfs_ipc::pipe::NamedPipeMessageServer;
use apfs_ipc::peer::PipePeer;
use apfs_json::NetDateTime as DateTime;
use apfs_model::error::Result;
use apfs_model::net::Guid;
use serde::Serialize;

use crate::commands::{proven, report, Report, Request};
use crate::status::Update;
use crate::Service;

const STATUS_SEND: Duration = Duration::from_secs(5);
const ANSWER_SEND: Duration = Duration::from_secs(2);
const CANCEL_WAIT: Duration = Duration::from_secs(2);
/// How often a waiting status sender checks that its client is still there.
const HEARTBEAT: Duration = Duration::from_millis(250);

struct Ended(CancelToken);

impl CancellationSignal for Ended {
    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

/// Serves clients until the service has ended.
pub(crate) fn serve(service: Arc<Service>, server: &NamedPipeMessageServer) -> Result<()> {
    let ended = Arc::new(Ended(service.ended.clone()));
    server.run(Arc::new(move |peer, cancel| Client { service: service.clone(), peer }.serve(cancel)), ended)
}

#[derive(Clone)]
struct Client {
    service: Arc<Service>,
    peer: Arc<PipePeer>,
}

impl Client {
    fn serve(&self, cancel: &dyn CancellationSignal) -> Result<()> {
        let (version, status) = self.service.engine.status.latest();
        self.send(message_types::STATUS_CHANGED, &status, None, schema::SCHEMA1, STATUS_SEND)?;
        let gone = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| self.push_status(version, &gone));
            let result = self.read_requests(cancel);
            gone.store(true, Ordering::SeqCst);
            result
        })
    }

    fn send<T: Serialize>(&self, kind: &str, payload: &T, id: Option<&str>, version: i32, limit: Duration) -> Result<()> {
        let envelope = codec::create(kind, Some(payload), id, version)?;
        self.peer.send(&envelope, &Linked::with_timeout(&NeverCancelled, limit))
    }

    fn push_status(&self, mut seen: u64, gone: &AtomicBool) {
        loop {
            let sent = match self.service.engine.status.wait_after(seen, HEARTBEAT) {
                Update::None if gone.load(Ordering::SeqCst) || self.peer.is_disposed() => return,
                Update::None => continue,
                Update::Status(version, status) => {
                    seen = version;
                    self.send(message_types::STATUS_CHANGED, &*status, None, schema::SCHEMA1, STATUS_SEND)
                }
                Update::Stopping(stopping) => {
                    let _ = self.send(message_types::SERVICE_STOPPING, &stopping, None, schema::SCHEMA1, ANSWER_SEND);
                    return;
                }
            };
            if sent.is_err() {
                return self.peer.dispose();
            }
        }
    }

    fn read_requests(&self, cancel: &dyn CancellationSignal) -> Result<()> {
        loop {
            match self.peer.read_message(cancel) {
                Ok(Some(envelope)) => self.answer(envelope)?,
                Ok(None) => return Ok(()),
                Err(_) if cancel.is_cancelled() || self.peer.is_disposed() => return Ok(()),
                Err(error) => {
                    // The stream has no more message boundaries, so this is the last answer.
                    let _ = self.acknowledge(None, false, error.message(), codes::MALFORMED_MESSAGE);
                    return Err(error);
                }
            }
        }
    }

    fn acknowledge(&self, id: Option<&str>, success: bool, message: &str, code: &str) -> Result<()> {
        let status = Some(self.service.engine.status.latest().1);
        let ack = AckPayload { success, message: Some(message.into()), code: code.into(), status };
        self.send(message_types::ACK, &ack, id, schema::SCHEMA1, ANSWER_SEND)
    }

    fn respond(&self, result: &Report) -> Result<()> {
        self.send(message_types::OPERATION_RESULT, result, Some(&result.operation_id), schema::SCHEMA2, ANSWER_SEND)
    }

    fn answer(&self, envelope: PipeEnvelope) -> Result<()> {
        let id = envelope.request_id.as_deref();
        let kind = envelope.message_type.as_str();
        let is_operation = [
            message_types::CONTROL_OPERATION_REQUEST,
            message_types::OPERATION_RESULT_QUERY,
            message_types::CANCELLATION_REQUEST,
        ]
        .contains(&kind);
        let verdict = codec::validate(&envelope);
        if !verdict.is_valid {
            let text = verdict.diagnostic.unwrap_or_default();
            return match is_operation {
                true => self.respond(&contextless(id, &verdict.code, &text)),
                false => self.acknowledge(id, false, &text, &verdict.code),
            };
        }
        let malformed = |text: &str| match is_operation {
            true => self.respond(&contextless(id, codes::MALFORMED_MESSAGE, text)),
            false => self.acknowledge(id, false, text, codes::MALFORMED_MESSAGE),
        };
        match kind {
            message_types::CONTROL_OPERATION_REQUEST => {
                let Some(mut request) = codec::try_get_payload::<Request>(&envelope) else {
                    return malformed("The schema-2 operation payload is malformed.");
                };
                request.credential_client_process_id = self.peer.authenticated_client_process_id();
                request.credential_client_start_time_utc_ticks = self.peer.authenticated_client_start_time_utc_ticks();
                // On its own thread, so this client can still ask about it and cancel it.
                let client = self.clone();
                std::thread::Builder::new().name("apfs-pipe-operation".into()).spawn(move || {
                    let result = client.service.submit(request);
                    let _ = client.respond(&result);
                    // The answer goes out before the connection is closed for good.
                    client.service.finish_quit(&result);
                })?;
                Ok(())
            }
            message_types::OPERATION_RESULT_QUERY => {
                let Some(query) = codec::try_get_payload::<OperationResultQueryPayload>(&envelope) else {
                    return malformed("The schema-2 operation payload is malformed.");
                };
                self.respond(&self.service.query(&query.operation_id).unwrap_or_else(|| unknown(&query.operation_id)))
            }
            message_types::CANCELLATION_REQUEST => {
                let Some(request) = codec::try_get_payload::<OperationCancellationRequestPayload>(&envelope) else {
                    return malformed("The schema-2 operation payload is malformed.");
                };
                let result = self.service.cancel(&request.operation_id, CANCEL_WAIT);
                self.respond(&result.unwrap_or_else(|| unknown(&request.operation_id)))
            }
            message_types::INVENTORY_REQUESTED => match self.service.inventory(&CancelToken::none()) {
                Ok(devices) => {
                    let inventory = InventoryPayload { devices, timestamp_utc: DateTime::utc_now() };
                    self.send(message_types::INVENTORY, &inventory, id, schema::SCHEMA1, STATUS_SEND)
                }
                Err(error) => self.acknowledge(id, false, error.message(), codes::OPERATION_FAILED),
            },
            message_types::DRIVE_LETTER_PREFERENCE_REQUESTED => {
                let Some(request) = codec::try_get_payload(&envelope) else {
                    let text = "The drive-letter preference request is malformed.";
                    return self.acknowledge(id, false, text, codes::INVALID_ARGUMENTS);
                };
                match self.service.prefer_letter(&request, &CancelToken::with_timeout(Duration::from_secs(10))) {
                    Ok(message) => self.acknowledge(id, true, &message, codes::OPERATION_SUCCEEDED),
                    Err(refusal) => self.acknowledge(id, false, &refusal.message, refusal.code),
                }
            }
            message_types::DRIVES_REQUESTED => {
                let answer = match codec::try_get_payload(&envelope) {
                    Some(request) => self.service.manage_drives(request),
                    None => DrivesAnswer { message: "The request for the drives is malformed.".into(), ..Default::default() },
                };
                self.send(message_types::DRIVES, &answer, id, schema::SCHEMA1, ANSWER_SEND)
            }
            message_types::APP_REQUESTED => {
                let Some(request) = codec::try_get_payload(&envelope) else {
                    return malformed("The request to the app is malformed.");
                };
                // It can take as long as an operation, so this client can still ask other things.
                let (client, id) = (self.clone(), id.map(str::to_string));
                std::thread::Builder::new().name("apfs-pipe-app".into()).spawn(move || {
                    let answer = client.service.answer_app(request);
                    let _ = client.send(message_types::APP, &answer, id.as_deref(), schema::SCHEMA1, STATUS_SEND);
                })?;
                Ok(())
            }
            message_types::PING => {
                self.send(message_types::PONG, &PongPayload { timestamp_utc: DateTime::utc_now() }, id, schema::SCHEMA1, ANSWER_SEND)
            }
            other => {
                let text = format!("Unsupported message type '{other}'.");
                self.acknowledge(id, false, &text, codes::INVALID_ARGUMENTS)
            }
        }
    }
}

/// A failure that belongs to no accepted operation.
fn contextless(id: Option<&str>, code: &str, text: &str) -> Report {
    let mut failed = proven(report(false, code, "not-proven", text), "not-proven", "not-proven", "not-proven");
    let id = id.filter(|id| codec::is_canonical_operation_id(Some(id))).map(str::to_string);
    failed.operation_id = id.unwrap_or_else(|| Guid::new_v4().to_d());
    failed.command = apfs_ipc::constants::commands::UNKNOWN.into();
    failed.pending_durability = true;
    failed.recovery_state = Some("not-proven".into());
    failed.requested_at_utc = DateTime::utc_now();
    (failed.started_at_utc, failed.completed_at_utc) = (Some(failed.requested_at_utc), Some(failed.requested_at_utc));
    failed
}

fn unknown(id: &str) -> Report {
    contextless(Some(id), codes::OPERATION_FAILED, "The requested operation is unknown or has no persisted evidence.")
}
