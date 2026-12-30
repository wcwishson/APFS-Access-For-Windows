//! An in-memory pipe and small doors into the framing and the codec; compiled only for tests.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde::{de::DeserializeOwned, Serialize};

use crate::cancel::CancellationSignal;
use crate::codec::{create, read_envelope, validate, ReadFailure};
use crate::constants::{codes, schema};
use crate::de::{from_node, DeError};
use crate::node::JsonNode;
use crate::peer::{encode_frame, FrameBuffer, PipeIo};
use crate::text::is_blank;
use crate::{Error, PipeEnvelope, Result};

#[derive(Default)]
struct Queue {
    bytes: VecDeque<u8>,
    closed: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
}

/// One end of an in-memory duplex pipe.
pub struct MemoryPipe {
    incoming: Arc<Shared>,
    outgoing: Arc<Shared>,
}

/// Two connected ends.
pub fn pair() -> (MemoryPipe, MemoryPipe) {
    let a = Arc::new(Shared::default());
    let b = Arc::new(Shared::default());
    (MemoryPipe { incoming: a.clone(), outgoing: b.clone() }, MemoryPipe { incoming: b, outgoing: a })
}

impl PipeIo for MemoryPipe {
    fn read(&self, buffer: &mut [u8], cancel: &dyn CancellationSignal) -> Result<usize> {
        let mut queue = self.incoming.queue.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if !queue.bytes.is_empty() {
                let n = buffer.len().min(queue.bytes.len());
                for (slot, byte) in buffer.iter_mut().zip(queue.bytes.drain(..n)) {
                    *slot = byte;
                }
                return Ok(n);
            }
            if queue.closed {
                return Ok(0);
            }
            if cancel.is_cancelled() {
                return Err(Error::OperationCanceled);
            }
            queue = self.incoming.ready.wait_timeout(queue, Duration::from_millis(10)).unwrap_or_else(|p| p.into_inner()).0;
        }
    }

    fn write_all(&self, bytes: &[u8], cancel: &dyn CancellationSignal) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(Error::OperationCanceled);
        }
        let mut queue = self.outgoing.queue.lock().unwrap_or_else(|p| p.into_inner());
        if queue.closed {
            return Err(Error::Io("Pipe is broken.".into()));
        }
        queue.bytes.extend(bytes.iter().copied());
        self.outgoing.ready.notify_all();
        Ok(())
    }

    fn close(&self) {
        for shared in [&self.incoming, &self.outgoing] {
            shared.queue.lock().unwrap_or_else(|p| p.into_inner()).closed = true;
            shared.ready.notify_all();
        }
    }
}

impl Drop for MemoryPipe {
    fn drop(&mut self) {
        self.close();
    }
}

/// The 1.0.7 framing over any blocking reader (a `MemoryStream` in the 1.0.7 tests).
pub struct FrameReader<R: std::io::Read> {
    inner: R,
    buffer: FrameBuffer,
}

impl<R: std::io::Read> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        FrameReader { inner, buffer: FrameBuffer::default() }
    }

    pub fn read_message(&mut self) -> Result<Option<PipeEnvelope>> {
        let inner = &mut self.inner;
        self.buffer.read_message(|buffer| inner.read(buffer).map_err(Error::from))
    }
}

/// Writes one frame to any writer exactly as [`PipePeer::send`] does (the bound is checked
/// before any byte is written).
pub fn write_frame<W: std::io::Write>(output: &mut W, message: &PipeEnvelope) -> Result<()> {
    let mut line = encode_frame(message)?;
    line.push('\n');
    output.write_all(line.as_bytes())?;
    output.flush()?;
    Ok(())
}

/// `Create(type, payload)` with schema 1 and no request id.
pub fn create_v1<T: Serialize + ?Sized>(message_type: &str, payload: &T) -> Result<PipeEnvelope> {
    create(message_type, Some(payload), None, schema::SCHEMA1)
}

/// The outcome of [`try_deserialize`]: `TryDeserialize(json, out envelope, out code, out diagnostic)`.
#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    pub envelope: Option<PipeEnvelope>,
    pub code: String,
    pub diagnostic: Option<String>,
}

impl Decoded {
    pub fn ok(&self) -> bool {
        self.envelope.is_some()
    }
}

pub fn try_deserialize(json: &str) -> Decoded {
    let refuse = |code: &str, diagnostic: &str| Decoded { envelope: None, code: code.into(), diagnostic: Some(diagnostic.into()) };
    if is_blank(Some(json)) {
        return refuse(codes::MALFORMED_MESSAGE, "The JSON message is blank.");
    }
    match read_envelope(json) {
        Err(ReadFailure::Json) => refuse(codes::MALFORMED_MESSAGE, "The JSON message is malformed."),
        Ok(None) => refuse(codes::MALFORMED_MESSAGE, "The JSON message must contain a nonblank type."),
        Ok(Some((message_type, _))) if is_blank(message_type.as_deref()) => {
            refuse(codes::MALFORMED_MESSAGE, "The JSON message must contain a nonblank type.")
        }
        Ok(Some((_, envelope))) => {
            let validation = validate(&envelope);
            Decoded {
                envelope: validation.is_valid.then_some(envelope),
                code: validation.code,
                diagnostic: validation.diagnostic,
            }
        }
    }
}

/// `JsonSerializer.Deserialize<T>(text, pipe options)`.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, DeError> {
    let node = JsonNode::parse(text).map_err(DeError)?;
    from_node(&node)
}
