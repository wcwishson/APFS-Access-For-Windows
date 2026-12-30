//! Newline-delimited UTF-8 JSON frames over a byte stream.
//!
//! - A frame is one compact envelope followed by `\n`; one trailing `\r` before the `\n` is
//!   dropped; at most [`MAXIMUM_FRAME_BYTES`] bytes before the `\n` (checked while reading, before
//!   the frame is complete, and before anything is written on send).
//! - Strict UTF-8 (no BOM skipping: a BOM makes the JSON malformed), then the codec's syntax-only
//!   read. End of stream with nothing buffered is a clean disconnect (`None`); end of stream with a
//!   partial frame parses that frame.
//! - Reads pull up to 4096 bytes at a time; sends are serialized so frames never interleave.
//!
//! [`PipePeer`] is the blocking peer over a [`PipeIo`] (a Win32 pipe in production, any byte
//! source in tests); [`FrameReader`] runs the same framing over any `std::io::Read`.

use crate::cancel::CancellationSignal;
use crate::codec::{self, PipeEnvelope};
use apfs_model::error::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

pub const MAXIMUM_FRAME_BYTES: usize = 1024 * 1024;

const READ_CHUNK: usize = 4096;

fn frame_too_large() -> Error {
    Error::InvalidData(format!("The pipe frame exceeds the {MAXIMUM_FRAME_BYTES}-byte maximum."))
}

/// The duplex byte transport a [`PipePeer`] frames messages over. Reads and writes may run on
/// different threads at the same time.
pub trait PipeIo: Send + Sync {
    /// Reads at least one byte, or returns 0 at end of stream (the other end closed).
    fn read(&self, buffer: &mut [u8], cancel: &dyn CancellationSignal) -> Result<usize>;
    /// Writes every byte.
    fn write_all(&self, bytes: &[u8], cancel: &dyn CancellationSignal) -> Result<()>;
    /// Ends the transport: pending and later reads and writes fail or report end of stream.
    /// Must be idempotent.
    fn close(&self);
}

/// The reading half of the framing state (`_readBuffer`, `_readOffset`, `_readCount`).
pub struct FrameBuffer {
    buffer: Box<[u8; READ_CHUNK]>,
    offset: usize,
    count: usize,
}

impl Default for FrameBuffer {
    fn default() -> Self {
        FrameBuffer { buffer: Box::new([0u8; READ_CHUNK]), offset: 0, count: 0 }
    }
}

impl FrameBuffer {
    /// `ReadMessageAsync`: `fill` is one stream read into the whole buffer.
    pub fn read_message(&mut self, mut fill: impl FnMut(&mut [u8]) -> Result<usize>) -> Result<Option<PipeEnvelope>> {
        let mut frame: Vec<u8> = Vec::with_capacity(READ_CHUNK);
        loop {
            if self.offset < self.count {
                let pending = &self.buffer[self.offset..self.count];
                let newline = pending.iter().position(|b| *b == b'\n');
                let segment = newline.unwrap_or(pending.len());
                if frame.len() + segment > MAXIMUM_FRAME_BYTES {
                    return Err(frame_too_large());
                }
                frame.extend_from_slice(&pending[..segment]);
                match newline {
                    Some(at) => {
                        self.offset += at + 1;
                        return parse_frame(frame).map(Some);
                    }
                    None => self.offset = self.count,
                }
            }
            self.count = fill(&mut self.buffer[..])?;
            self.offset = 0;
            if self.count == 0 {
                return if frame.is_empty() { Ok(None) } else { parse_frame(frame).map(Some) };
            }
        }
    }
}

fn parse_frame(mut frame: Vec<u8>) -> Result<PipeEnvelope> {
    if frame.last() == Some(&b'\r') {
        frame.pop();
    }
    let line = String::from_utf8(frame).map_err(|_| Error::InvalidData("The pipe frame contains invalid UTF-8.".into()))?;
    codec::try_deserialize_syntax_only(&line).ok_or_else(|| Error::InvalidData("The pipe frame contains malformed JSON.".into()))
}

/// `Serialize` plus the send-side bound: the line that would be written (without `\n`).
pub fn encode_frame(message: &PipeEnvelope) -> Result<String> {
    let line = codec::serialize(message);
    if line.len() > MAXIMUM_FRAME_BYTES {
        return Err(frame_too_large());
    }
    Ok(line)
}

/// One connected pipe end: framed reads, serialized sends, idempotent disposal.
pub struct PipePeer {
    io: Box<dyn PipeIo>,
    reader: Mutex<FrameBuffer>,
    writer: Mutex<()>,
    disposed: AtomicBool,
    authenticated_client_process_id: i32,
    authenticated_client_start_time_utc_ticks: i64,
}

impl std::fmt::Debug for PipePeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipePeer")
            .field("authenticated_client_process_id", &self.authenticated_client_process_id)
            .field("authenticated_client_start_time_utc_ticks", &self.authenticated_client_start_time_utc_ticks)
            .field("disposed", &self.disposed.load(Ordering::SeqCst))
            .finish()
    }
}

impl PipePeer {
    /// `new PipePeer(stream)`.
    pub fn new(io: impl PipeIo + 'static) -> Self {
        PipePeer {
            io: Box::new(io),
            reader: Mutex::new(FrameBuffer::default()),
            writer: Mutex::new(()),
            disposed: AtomicBool::new(false),
            authenticated_client_process_id: 0,
            authenticated_client_start_time_utc_ticks: 0,
        }
    }

    /// A server-side peer stamped with the authenticated client process (set by the server
    /// before any handler sees the peer).
    pub(crate) fn with_authenticated_client(mut self, process_id: i32, start_time_utc_ticks: i64) -> Self {
        self.authenticated_client_process_id = process_id;
        self.authenticated_client_start_time_utc_ticks = start_time_utc_ticks;
        self
    }

    /// `AuthenticatedClientProcessId` (0 unless the server authenticated the client).
    pub fn authenticated_client_process_id(&self) -> i32 {
        self.authenticated_client_process_id
    }

    /// `AuthenticatedClientStartTimeUtcTicks` (the client's process start, UTC 100 ns ticks).
    pub fn authenticated_client_start_time_utc_ticks(&self) -> i64 {
        self.authenticated_client_start_time_utc_ticks
    }

    /// `SendAsync(message, token)`: refused before any byte is written when the frame is above the
    /// bound; concurrent senders are serialized.
    pub fn send(&self, message: &PipeEnvelope, cancel: &dyn CancellationSignal) -> Result<()> {
        let mut line = encode_frame(message)?;
        line.push('\n');
        let _guard = self.writer.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.disposed.load(Ordering::SeqCst) {
            return Err(Error::ObjectDisposed("Cannot access a closed pipe.".into()));
        }
        self.io.write_all(line.as_bytes(), cancel)
    }

    /// `ReadMessageAsync(token)`: the next envelope, or `None` at a clean end of stream.
    pub fn read_message(&self, cancel: &dyn CancellationSignal) -> Result<Option<PipeEnvelope>> {
        let mut state = self.reader.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let io = &self.io;
        state.read_message(|buffer| io.read(buffer, cancel))
    }

    /// `DisposeAsync()`: closes the transport once; later calls are no-ops. Pending reads and
    /// sends on other threads end promptly.
    pub fn dispose(&self) {
        if !self.disposed.swap(true, Ordering::SeqCst) {
            self.io.close();
        }
    }

    pub fn is_disposed(&self) -> bool {
        self.disposed.load(Ordering::SeqCst)
    }
}

impl Drop for PipePeer {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancel::NeverCancelled;
    use crate::for_tests::*;

    fn frame(value: &str) -> Vec<u8> {
        format!("{value}\n").into_bytes()
    }

    #[test]
    fn clean_end_of_stream_is_none() {
        let mut reader = FrameReader::new(&[][..]);
        assert!(reader.read_message().unwrap().is_none());
    }

    #[test]
    fn malformed_json_is_refused_not_reported_as_disconnect() {
        let bytes = frame("{not-json}");
        let error = FrameReader::new(&bytes[..]).read_message().unwrap_err();
        assert!(matches!(&error, Error::InvalidData(m) if m.to_lowercase().contains("malformed")), "{error:?}");
    }

    #[test]
    fn frame_above_bound_is_refused() {
        let bytes = frame(&"x".repeat(MAXIMUM_FRAME_BYTES + 1));
        let error = FrameReader::new(&bytes[..]).read_message().unwrap_err();
        assert!(matches!(&error, Error::InvalidData(m) if m.contains("maximum")), "{error:?}");
    }

    #[test]
    fn oversized_send_is_refused_before_writing() {
        #[derive(serde::Serialize)]
        struct Big {
            #[serde(rename = "Data")]
            data: String,
        }
        let message =
            codec::create("Ping", Some(&Big { data: "x".repeat(MAXIMUM_FRAME_BYTES) }), Some("oversized-send"), 1).unwrap();
        let mut written = Vec::new();
        let error = write_frame(&mut written, &message).unwrap_err();
        assert!(matches!(&error, Error::InvalidData(m) if m.contains("maximum")), "{error:?}");
        assert!(written.is_empty());

        let (a, _b) = pair();
        let peer = PipePeer::new(a);
        assert!(matches!(peer.send(&message, &NeverCancelled), Err(Error::InvalidData(_))));
    }

    #[test]
    fn repeated_and_concurrent_dispose_close_once() {
        struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl PipeIo for Counting {
            fn read(&self, _: &mut [u8], _: &dyn CancellationSignal) -> Result<usize> {
                Ok(0)
            }
            fn write_all(&self, _: &[u8], _: &dyn CancellationSignal) -> Result<()> {
                Ok(())
            }
            fn close(&self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let closes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peer = std::sync::Arc::new(PipePeer::new(Counting(closes.clone())));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let peer = peer.clone();
                std::thread::spawn(move || peer.dispose())
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        peer.dispose();
        drop(peer);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn memory_pair_round_trips_frames_and_reports_disconnect() {
        let (a, b) = pair();
        let (a, b) = (PipePeer::new(a), PipePeer::new(b));
        let ping = create_v1("Ping", &crate::messages::PongPayload::default()).unwrap();
        a.send(&ping, &NeverCancelled).unwrap();
        a.send(&ping, &NeverCancelled).unwrap();
        assert_eq!(b.read_message(&NeverCancelled).unwrap(), Some(ping.clone()));
        assert_eq!(b.read_message(&NeverCancelled).unwrap(), Some(ping));
        a.dispose();
        assert_eq!(b.read_message(&NeverCancelled).unwrap(), None);
    }
}
