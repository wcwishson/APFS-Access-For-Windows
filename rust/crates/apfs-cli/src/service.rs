//! Talks to the running app: connect, read the inventory, run one operation to its end.

use crate::output::exit;
use apfs_ipc::cancel::CancellationSignal;
use apfs_ipc::clients::AgentControlClient;
use apfs_ipc::codec::{self, PipeEnvelope};
use apfs_ipc::constants::{codes, message_types, schema, states};
use apfs_ipc::fingerprint;
use apfs_ipc::messages::{
    ControlOperationRequestPayload, InventoryPayload, OperationCancellationRequestPayload, OperationResultPayload,
    OperationResultQueryPayload, StatusChangedPayload,
};
use apfs_ipc::pipe::SharedCancellation;
use apfs_model::error::{Error, Result};
use serde::Serialize;
use apfs_backend::cancel::CancelToken;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

static INTERRUPT: LazyLock<CancelToken> = LazyLock::new(CancelToken::new);

/// Ctrl+C ends the current wait instead of the process, so an owned operation can be cancelled.
pub fn catch_interrupt() {
    unsafe extern "system" fn handler(event: u32) -> i32 {
        let interrupt = event <= 1;
        if interrupt {
            INTERRUPT.cancel();
        }
        interrupt.into()
    }
    // SAFETY: Windows runs the handler on its own thread, so it may take the token's lock.
    unsafe { windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1) };
}

pub fn interrupted() -> bool {
    INTERRUPT.is_cancelled()
}

/// Cancelled by Ctrl+C.
pub fn stop_token() -> CancelToken {
    INTERRUPT.clone()
}

/// The end of a bounded wait; Ctrl+C ends it early.
#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    at: Instant,
    ignores_interrupt: bool,
}

impl Deadline {
    pub fn after(time: Duration) -> Self {
        Deadline { at: Instant::now() + time, ignores_interrupt: false }
    }

    /// For cleaning up after an interruption.
    pub fn cleanup(time: Duration) -> Self {
        Deadline { at: Instant::now() + time, ignores_interrupt: true }
    }

    pub fn remaining(self) -> Duration {
        self.at.saturating_duration_since(Instant::now())
    }

    pub fn shared(self) -> SharedCancellation {
        Arc::new(self)
    }

    /// Sleeps, unless the deadline comes first.
    pub fn pause(self, time: Duration) -> Result<()> {
        std::thread::sleep(time.min(self.remaining()));
        if self.is_cancelled() { Err(Error::OperationCanceled) } else { Ok(()) }
    }
}

impl CancellationSignal for Deadline {
    fn is_cancelled(&self) -> bool {
        self.remaining().is_zero() || (!self.ignores_interrupt && interrupted())
    }
}

pub struct Service {
    client: AgentControlClient,
    pub deadline: Deadline,
}

impl Service {
    pub fn connect(pipe: &str, timeout: Duration, deadline: Deadline) -> Result<Service> {
        let wait = timeout.min(deadline.remaining()).as_millis().clamp(1, i32::MAX as u128) as i32;
        Ok(Service { client: AgentControlClient::connect(pipe, wait, deadline.shared())?, deadline })
    }

    /// The status the app sent when the connection opened.
    pub fn status(&self) -> &StatusChangedPayload {
        self.client.initial_status()
    }

    pub fn send<T: Serialize>(&self, message_type: &str, payload: &T, id: &str, schema: i32) -> Result<()> {
        self.client.send(&codec::create(message_type, Some(payload), Some(id), schema)?, &self.deadline)
    }

    /// The next reply; `None` when the app closed the connection.
    pub fn read(&self) -> Result<Option<PipeEnvelope>> {
        self.client.read_message(&self.deadline)
    }

    pub fn inventory(&self, id: &str) -> Result<InventoryPayload> {
        self.send(message_types::INVENTORY_REQUESTED, &serde_json::json!({}), id, schema::SCHEMA1)?;
        loop {
            let reply = self.read()?.ok_or_else(|| Error::io("The APFS service closed the pipe before returning inventory."))?;
            if reply.message_type == message_types::INVENTORY {
                return codec::try_get_payload(&reply)
                    .ok_or_else(|| Error::invalid_data("The APFS service returned malformed inventory data."));
            }
        }
    }

    pub fn query(&self, id: &str) -> Result<()> {
        let payload = OperationResultQueryPayload { operation_id: id.to_string() };
        self.send(message_types::OPERATION_RESULT_QUERY, &payload, id, schema::SCHEMA2)
    }

    pub fn cancel(&self, id: &str) -> Result<()> {
        let payload = OperationCancellationRequestPayload { operation_id: id.to_string() };
        self.send(message_types::CANCELLATION_REQUEST, &payload, id, schema::SCHEMA2)
    }

    /// Sends one operation and follows it to its final result. `Argument` means it was never sent.
    pub fn operate(&self, request: &ControlOperationRequestPayload) -> Result<OperationResultPayload> {
        let id = request.operation_id.as_str();
        let envelope = codec::create(message_types::CONTROL_OPERATION_REQUEST, Some(request), Some(id), schema::SCHEMA2)?;
        if !codec::validate(&envelope).is_valid {
            return Err(Error::argument("Invalid control operation."));
        }
        self.client.send(&envelope, &self.deadline)?;
        self.follow(request)
    }

    pub fn follow(&self, request: &ControlOperationRequestPayload) -> Result<OperationResultPayload> {
        let id = request.operation_id.as_str();
        let expected = fingerprint::compute(request)?;
        loop {
            let reply = self.read()?.ok_or_else(|| Error::io("The service disconnected; the outcome is unconfirmed."))?;
            if reply.message_type == message_types::SERVICE_STOPPING {
                return Err(Error::io("The service is stopping; the outcome is unconfirmed."));
            }
            if reply.message_type != message_types::OPERATION_RESULT || reply.request_id.as_deref() != Some(id) {
                continue;
            }
            let result = Some(&reply)
                .filter(|r| codec::validate(r).is_valid)
                .and_then(codec::try_get_payload::<OperationResultPayload>)
                .filter(|r| r.operation_id == id && r.command == request.command)
                .filter(|r| r.fingerprint.as_deref() == Some(expected.as_str()))
                .ok_or_else(|| Error::io("Malformed operation result; the outcome is unconfirmed."))?;
            if is_final(&result) {
                return Ok(result);
            }
            self.deadline.pause(Duration::from_millis(200))?;
            self.query(id)?;
        }
    }
}

pub fn is_final(result: &OperationResultPayload) -> bool {
    [states::SUCCEEDED, states::FAILED, states::CANCELLED].contains(&result.state.as_str())
}

/// The exit code of a validated result.
pub fn exit_code(result: &OperationResultPayload) -> i32 {
    if !is_final(result) {
        return exit::TIMEOUT;
    }
    match result.code.as_str() {
        codes::OPERATION_SUCCEEDED if result.success && !result.pending_durability => exit::OK,
        codes::MISSING_VOLUME => exit::MISSING_VOLUME,
        codes::ALREADY_ACHIEVED => exit::ALREADY_ACHIEVED,
        codes::BLOCKED_RECOVERY => exit::BLOCKED_RECOVERY,
        codes::UNSAFE_OWNERSHIP => exit::UNSAFE_OWNERSHIP,
        codes::TIMEOUT => exit::TIMEOUT,
        codes::ELEVATION_FAILED => exit::ELEVATION,
        codes::OPERATION_CONFLICT => exit::CONFLICT,
        codes::OPERATION_CANCELLED => exit::CANCELLED,
        codes::SERVICE_UNAVAILABLE => exit::SERVICE_UNAVAILABLE,
        codes::INVALID_ARGUMENTS
        | codes::INVALID_OPERATION_ID
        | codes::UNKNOWN_COMMAND
        | codes::AMBIGUOUS_TARGET
        | codes::MALFORMED_MESSAGE
        | codes::UNSUPPORTED_SCHEMA
        | codes::UNSUPPORTED_MESSAGE_TYPE => exit::INVALID_ARGUMENTS,
        _ => exit::FAILED,
    }
}
