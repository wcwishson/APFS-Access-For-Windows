//! `HostStartupStderr`: drains a host's stderr pipe on a thread and keeps the last 8192
//! UTF-16 units, decoded like `new StreamReader(stream, Encoding.UTF8,
//! detectEncodingFromByteOrderMarks: true)` (BOM sniffing for UTF-8/UTF-16/UTF-32, invalid
//! UTF-8 replaced with U+FFFD per maximal subpart).

use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::IO::CancelSynchronousIo;

use crate::ordinal::{is_white_space_only, trim};

pub const MAX_TAIL_CHARACTERS: usize = 8192;
/// How long [`HostStartupStderr::last_line`] waits for the drain to finish.
pub const LAST_LINE_WAIT: Duration = Duration::from_millis(250);

#[derive(Default)]
struct TailState {
    tail: Vec<u16>,
    finished: bool,
}

struct Shared {
    state: Mutex<TailState>,
    changed: Condvar,
    stop: AtomicBool,
}

/// The startup stderr capture of a guarded host launch.
pub struct HostStartupStderr {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for HostStartupStderr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostStartupStderr").finish_non_exhaustive()
    }
}

impl HostStartupStderr {
    /// `HostStartupStderr.Start(stream)`: takes ownership of the pipe's read end.
    pub fn start(read_end: OwnedHandle) -> std::io::Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(TailState::default()),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
        });
        let worker = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("APFS host stderr".into())
            .spawn(move || drain(read_end, &worker))?;
        Ok(Self { shared, thread: Some(thread) })
    }

    /// `GetLastLineAsync()`: waits up to 250 ms for the drain to end, then returns the last
    /// non-blank line of the tail (split on CR/LF), trimmed.
    pub fn last_line(&self) -> Option<String> {
        let deadline = Instant::now() + LAST_LINE_WAIT;
        let mut state = self.shared.state.lock().unwrap_or_else(|poison| poison.into_inner());
        while !state.finished {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            state = self
                .shared
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
        let text = String::from_utf16_lossy(&state.tail);
        text.split(['\r', '\n'])
            .rfind(|line| !line.is_empty() && !is_white_space_only(line))
            .map(|line| trim(line).to_string())
    }
}

impl Drop for HostStartupStderr {
    /// `Dispose()` closes the stream: the pending read is cancelled and the drain thread
    /// closes the pipe handle as it exits.
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        let Some(thread) = self.thread.take() else { return };
        let deadline = Instant::now() + Duration::from_millis(100);
        while !thread.is_finished() && Instant::now() < deadline {
            // SAFETY: the JoinHandle keeps the thread handle open; cancelling synchronous
            // I/O on a thread that is not blocked is a harmless no-op.
            unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn append(shared: &Shared, units: &[u16]) {
    if units.is_empty() {
        return;
    }
    let mut state = shared.state.lock().unwrap_or_else(|poison| poison.into_inner());
    state.tail.extend_from_slice(units);
    if state.tail.len() > MAX_TAIL_CHARACTERS {
        let excess = state.tail.len() - MAX_TAIL_CHARACTERS;
        state.tail.drain(..excess);
    }
}

fn drain(read_end: OwnedHandle, shared: &Shared) {
    let mut decoder = StreamDecoder::default();
    let mut buffer = [0u8; 1024];
    while !shared.stop.load(Ordering::SeqCst) {
        let mut read = 0u32;
        // SAFETY: the handle is owned by this thread; `buffer` is writable for its length and
        // `read` is a valid out pointer; no OVERLAPPED is used for this synchronous pipe.
        let ok = unsafe {
            ReadFile(read_end.as_raw_handle(), buffer.as_mut_ptr(), buffer.len() as u32, &mut read, std::ptr::null_mut())
        };
        if ok == 0 || read == 0 {
            break;
        }
        let units = decoder.push(&buffer[..read as usize]);
        append(shared, &units);
    }
    let units = decoder.finish();
    append(shared, &units);
    drop(read_end);
    let mut state = shared.state.lock().unwrap_or_else(|poison| poison.into_inner());
    state.finished = true;
    shared.changed.notify_all();
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Encoding {
    #[default]
    Undetected,
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
}

/// Incremental decoder with `StreamReader` BOM detection.
#[derive(Default)]
pub(crate) struct StreamDecoder {
    encoding: Encoding,
    pending: Vec<u8>,
}

impl StreamDecoder {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<u16> {
        self.pending.extend_from_slice(bytes);
        if self.encoding == Encoding::Undetected && !self.detect(false) {
            return Vec::new();
        }
        self.decode(false)
    }

    pub(crate) fn finish(&mut self) -> Vec<u16> {
        if self.encoding == Encoding::Undetected {
            self.detect(true);
        }
        self.decode(true)
    }

    /// Returns false while more bytes are needed to decide.
    fn detect(&mut self, at_end: bool) -> bool {
        let p = &self.pending;
        let (encoding, bom) = if p.starts_with(&[0xFF, 0xFE, 0, 0]) {
            (Encoding::Utf32Le, 4)
        } else if p.starts_with(&[0xFF, 0xFE]) {
            if p.len() < 4 && !at_end {
                return false;
            }
            (Encoding::Utf16Le, 2)
        } else if p.starts_with(&[0xFE, 0xFF]) {
            (Encoding::Utf16Be, 2)
        } else if p.starts_with(&[0xEF, 0xBB, 0xBF]) {
            (Encoding::Utf8, 3)
        } else if p.starts_with(&[0, 0, 0xFE, 0xFF]) {
            (Encoding::Utf32Be, 4)
        } else {
            let could_be_bom = [&[0xFFu8, 0xFE][..], &[0xFE, 0xFF], &[0xEF, 0xBB, 0xBF], &[0, 0, 0xFE, 0xFF]]
                .iter()
                .any(|bom| p.len() < bom.len() && bom.starts_with(p));
            if could_be_bom && !at_end {
                return false;
            }
            (Encoding::Utf8, 0)
        };
        self.pending.drain(..bom);
        self.encoding = encoding;
        true
    }

    fn decode(&mut self, at_end: bool) -> Vec<u16> {
        let mut out = Vec::new();
        match self.encoding {
            Encoding::Undetected => {}
            Encoding::Utf8 => {
                let mut rest: &[u8] = &self.pending;
                loop {
                    match std::str::from_utf8(rest) {
                        Ok(valid) => {
                            out.extend(valid.encode_utf16());
                            rest = &[];
                            break;
                        }
                        Err(error) => {
                            let valid_len = error.valid_up_to();
                            // The prefix was just validated.
                            out.extend(std::str::from_utf8(&rest[..valid_len]).unwrap_or_default().encode_utf16());
                            match error.error_len() {
                                Some(bad) => {
                                    out.push(0xFFFD);
                                    rest = &rest[valid_len + bad..];
                                }
                                None => {
                                    rest = &rest[valid_len..];
                                    if at_end {
                                        out.push(0xFFFD);
                                        rest = &[];
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                self.pending = rest.to_vec();
            }
            Encoding::Utf16Le | Encoding::Utf16Be => {
                let whole = self.pending.len() / 2 * 2;
                let units: Vec<u16> = self.pending[..whole]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| {
                        if self.encoding == Encoding::Utf16Le {
                            u16::from_le_bytes(*pair)
                        } else {
                            u16::from_be_bytes(*pair)
                        }
                    })
                    .collect();
                self.pending.drain(..whole);
                out.extend(units);
                if at_end && !self.pending.is_empty() {
                    out.push(0xFFFD);
                    self.pending.clear();
                }
            }
            Encoding::Utf32Le | Encoding::Utf32Be => {
                let whole = self.pending.len() / 4 * 4;
                for bytes in self.pending[..whole].as_chunks::<4>().0.iter().copied() {
                    let value = if self.encoding == Encoding::Utf32Le {
                        u32::from_le_bytes(bytes)
                    } else {
                        u32::from_be_bytes(bytes)
                    };
                    let ch = char::from_u32(value).unwrap_or('\u{FFFD}');
                    let mut units = [0u16; 2];
                    out.extend_from_slice(ch.encode_utf16(&mut units));
                }
                self.pending.drain(..whole);
                if at_end && !self.pending.is_empty() {
                    out.push(0xFFFD);
                    self.pending.clear();
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(chunks: &[&[u8]]) -> String {
        let mut decoder = StreamDecoder::default();
        let mut units = Vec::new();
        for chunk in chunks {
            units.extend(decoder.push(chunk));
        }
        units.extend(decoder.finish());
        String::from_utf16_lossy(&units)
    }

    #[test]
    fn decodes_split_utf8_and_boms() {
        assert_eq!(decode_all(&[b"a\xE2", b"\x82\xAC b"]), "a\u{20AC} b");
        assert_eq!(decode_all(&[b"\xEF\xBB", b"\xBFx"]), "x");
        assert_eq!(decode_all(&[b"\xFF\xFEa\0b\0"]), "ab");
        assert_eq!(decode_all(&[b"\xFE\xFF\0a"]), "a");
        assert_eq!(decode_all(&[b"ok\xED\xA0\x80!"]), "ok\u{FFFD}\u{FFFD}\u{FFFD}!");
        assert_eq!(decode_all(&[b"end\xE2\x82"]), "end\u{FFFD}");
    }
}
