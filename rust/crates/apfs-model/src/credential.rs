//! The credential frame transport.
//!
//! A frame is `APC1` (int32 LE 0x31435041), a u32 LE payload length 1..=1024 and that many UTF-8
//! bytes without NUL. Frame bytes only ever live in one `VirtualAlloc` + `VirtualLock` block of
//! 8 + 1024 + 1 bytes that is wiped with volatile writes before it is released; no heap copy of a
//! frame is made. The child pipe is a single first-instance outbound byte pipe with an owner-only
//! DACL that refuses remote clients.
//!
//! Ported 1:1 except:
//! - `FromSecureString` takes the secret's UTF-16 code units (`from_secret_utf16`), since Rust
//!   has no SecureString; the units are encoded straight into the locked block.
//! - `SupervisedCredentialSet.Own` takes both owners by value, so the 1.0.7 "Distinct credential
//!   owners are required." / `InvalidFrameOwners` refusals cannot arise (ownership proves it).
//! - Callbacks that throw in 1.0.7 (`checkOwner`) return `Result<()>` here.

use crate::error::{throw_if_cancelled, Error, Result};
use std::time::{Duration, Instant};
pub use tokio_util::sync::CancellationToken;
use zeroize::Zeroize;

use std::os::windows::io::OwnedHandle;

/// Frame header magic (`APC1` little endian).
pub const MAGIC: i32 = 0x3143_5041;
/// Largest payload in bytes.
pub const MAXIMUM_PAYLOAD: usize = 1024;
/// Header + payload + one byte to detect trailing data.
pub const CAPACITY: usize = 8 + MAXIMUM_PAYLOAD + 1;

/// `IOException("Credential transport refused: " + reason)`.
pub fn failure(reason: &str) -> Error {
    Error::Io(format!("Credential transport refused: {reason}"))
}

fn end_of_stream() -> Error {
    Error::Io("Unable to read beyond the end of the stream.".into())
}

// ---- locked memory ----

/// One committed, locked, read-write block of [`CAPACITY`] bytes, wiped and released on drop.
struct SecureBuffer {
    address: std::ptr::NonNull<u8>,
}

// SAFETY: the block is exclusively owned by this value (no aliases are handed out beyond borrows
// of `self`), so moving it to another thread is sound.
unsafe impl Send for SecureBuffer {}
// SAFETY: shared access only yields `&[u8]`; mutation requires `&mut self`.
unsafe impl Sync for SecureBuffer {}

impl SecureBuffer {
    fn allocate() -> Option<SecureBuffer> {
        use windows_sys::Win32::System::Memory::{
            VirtualAlloc, VirtualFree, VirtualLock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
        };
        // SAFETY: a fresh private allocation; no existing memory is touched.
        let address = unsafe { VirtualAlloc(std::ptr::null(), CAPACITY, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as *mut u8;
        let address = std::ptr::NonNull::new(address)?;
        // SAFETY: `address` is the base of a committed region of at least CAPACITY bytes.
        if unsafe { VirtualLock(address.as_ptr() as *const _, CAPACITY) } == 0 {
            // SAFETY: releases the region just allocated above, exactly once.
            let _ = unsafe { VirtualFree(address.as_ptr() as *mut _, 0, MEM_RELEASE) };
            return None;
        }
        Some(SecureBuffer { address })
    }

    fn bytes(&self) -> &[u8] {
        {
            // SAFETY: the block is CAPACITY committed bytes owned by `self` for its lifetime;
            // the returned borrow is tied to `&self`.
            unsafe { std::slice::from_raw_parts(self.address.as_ptr(), CAPACITY) }
        }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        {
            // SAFETY: as in `bytes`, and `&mut self` guarantees exclusive access.
            unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), CAPACITY) }
        }
    }

    fn read_i32(&self, offset: usize) -> i32 {
        let b = self.bytes();
        i32::from_le_bytes([b[offset], b[offset + 1], b[offset + 2], b[offset + 3]])
    }
}

impl Drop for SecureBuffer {
    fn drop(&mut self) {
        // Volatile writes: the wipe cannot be optimized away as a dead store.
        self.bytes_mut().zeroize();
        {
            use windows_sys::Win32::System::Memory::{VirtualFree, VirtualUnlock, MEM_RELEASE};
            // SAFETY: the region was locked and allocated in `allocate` and is released once.
            unsafe {
                let _ = VirtualUnlock(self.address.as_ptr() as *const _, CAPACITY);
                let _ = VirtualFree(self.address.as_ptr() as *mut _, 0, MEM_RELEASE);
            }
        }
    }
}

// ---- SupervisedCredential ----

/// Owns the only supervisor copy of one credential frame.
#[derive(Default)]
pub struct SupervisedCredential {
    memory: Option<SecureBuffer>,
    length: usize,
    reader: Option<OwnedHandle>,
    writer: Option<OwnedHandle>,
}

impl std::fmt::Debug for SupervisedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupervisedCredential").field("live", &self.is_live()).finish_non_exhaustive()
    }
}

impl Drop for SupervisedCredential {
    fn drop(&mut self) {
        self.dispose();
    }
}

impl SupervisedCredential {
    /// `Allocate()`: a locked block or `SecureAllocation`.
    fn allocate() -> Result<SupervisedCredential> {
        let memory = SecureBuffer::allocate().ok_or_else(|| failure("SecureAllocation"))?;
        let mut value = SupervisedCredential::default();
        value.memory = Some(memory);
        Ok(value)
    }

    fn buffer(&self) -> &SecureBuffer {
        self.memory.as_ref().expect("allocated credential")
    }

    fn buffer_mut(&mut self) -> &mut SecureBuffer {
        self.memory.as_mut().expect("allocated credential")
    }

    fn is_live(&self) -> bool {
        self.memory.is_some() && self.length > 8
    }

    /// `FrameLength`: header magic and payload size 1..=1024, else `InvalidFrame`.
    fn frame_length(&self) -> Result<usize> {
        let buffer = self.buffer();
        let size = buffer.read_i32(4);
        if buffer.read_i32(0) != MAGIC || !(1..=MAXIMUM_PAYLOAD as i32).contains(&size) {
            return Err(failure("InvalidFrame"));
        }
        Ok(size as usize + 8)
    }

    /// `ValidateFrame`: no NUL payload byte; records the frame length.
    fn validate_frame(&mut self, size: usize) -> Result<()> {
        if self.buffer().bytes()[8..size].contains(&0) {
            return Err(failure("InvalidFrame"));
        }
        self.length = size;
        Ok(())
    }

    /// `FromSecureString`: encodes the secret's UTF-16 units (strict UTF-8) into a new frame.
    /// Every refusal after allocation is reported as `InvalidFrame`.
    pub fn from_secret_utf16(secret: &[u16]) -> Result<SupervisedCredential> {
        let mut value = Self::allocate()?;
        let encoded = (|| -> Option<usize> {
            if !(1..=MAXIMUM_PAYLOAD).contains(&secret.len()) || secret.contains(&0) {
                return None;
            }
            let bytes = value.buffer_mut().bytes_mut();
            let mut size = 0usize;
            for c in char::decode_utf16(secret.iter().copied()) {
                let c = c.ok()?; // an unpaired surrogate throws in UTF8Encoding(false, true)
                let width = c.len_utf8();
                if size + width > MAXIMUM_PAYLOAD {
                    return None;
                }
                c.encode_utf8(&mut bytes[8 + size..8 + size + width]);
                size += width;
            }
            if size == 0 {
                return None;
            }
            bytes[0..4].copy_from_slice(&MAGIC.to_le_bytes());
            bytes[4..8].copy_from_slice(&(size as i32).to_le_bytes());
            Some(size)
        })();
        match encoded {
            Some(size) => {
                value.length = 8 + size;
                Ok(value)
            }
            None => {
                value.dispose();
                Err(failure("InvalidFrame"))
            }
        }
    }

    /// `ReceiveAsync` over a blocking byte source: `read` fills part of a buffer and
    /// returns 0 at end of stream. Deadline and cancellation are the source's (the pipe layer
    /// links the 10 second deadline to its token); the frame rules are the same.
    pub fn receive_with(mut read: impl FnMut(&mut [u8]) -> Result<usize>) -> Result<Self> {
        let mut value = Self::allocate()?;
        let result: Result<()> = (|| {
            read_exactly_with(&mut read, &mut value.buffer_mut().bytes_mut()[..8])?;
            let size = value.frame_length()? - 8;
            read_exactly_with(&mut read, &mut value.buffer_mut().bytes_mut()[8..8 + size])?;
            if value.buffer().bytes()[8..8 + size].contains(&0) {
                return Err(failure("InvalidFrame"));
            }
            if read(&mut value.buffer_mut().bytes_mut()[8 + size..9 + size])? != 0 {
                return Err(failure("InvalidFrame"));
            }
            value.length = size + 8;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(value),
            Err(error) => {
                value.dispose();
                Err(error)
            }
        }
    }

    /// `SendAsync` over a blocking sink: writes the whole frame in one call; the
    /// credential is disposed either way.
    pub fn send_with(&mut self, mut write: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let result = if self.is_live() { write(&self.buffer().bytes()[..self.length]) } else { Err(failure("Expired")) };
        self.dispose();
        result
    }

    /// `Dispose`: closes both pipe ends and wipes and frees the block. Idempotent.
    pub fn dispose(&mut self) {
        self.release_local_reader();
        {
            self.writer = None;
        }
        // SecureBuffer's Drop wipes, unlocks and frees.
        self.memory = None;
        self.length = 0;
    }

    /// The child's inheritable read end, once [`Self::create_child_pipe`] succeeded.
    pub fn reader(&self) -> Option<&OwnedHandle> {
        self.reader.as_ref()
    }

    /// `ReleaseLocalReader`: closes the supervisor's copy of the child's read end.
    pub fn release_local_reader(&mut self) {
        {
            self.reader = None;
        }
    }
}

/// `ReadExactlyAsync` over a blocking source.
fn read_exactly_with(read: &mut impl FnMut(&mut [u8]) -> Result<usize>, buffer: &mut [u8]) -> Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let count = read(&mut buffer[filled..])?;
        if count == 0 {
            return Err(end_of_stream());
        }
        filled += count;
    }
    Ok(())
}

// ---- frame sets ----

fn require_frame_count(count: usize) -> Result<()> {
    if count == 1 || count == 2 {
        Ok(())
    } else {
        Err(failure("InvalidFrameCount"))
    }
}

fn require_live_frames(values: &[SupervisedCredential]) -> Result<()> {
    require_frame_count(values.len())?;
    for value in values {
        if !value.is_live() || value.frame_length()? != value.length {
            return Err(failure("Expired"));
        }
    }
    Ok(())
}

/// Owns an ordered credential exchange of one or two frames.
#[derive(Debug, Default)]
pub struct SupervisedCredentialSet {
    values: Vec<SupervisedCredential>,
    disposed: bool,
}

impl Drop for SupervisedCredentialSet {
    fn drop(&mut self) {
        self.dispose();
    }
}

impl SupervisedCredentialSet {
    pub fn own(first: SupervisedCredential, second: Option<SupervisedCredential>) -> Self {
        let mut values = vec![first];
        values.extend(second);
        SupervisedCredentialSet { values, disposed: false }
    }

    /// `Count`: 0 once disposed.
    pub fn count(&self) -> usize {
        if self.disposed {
            0
        } else {
            self.values.len()
        }
    }

    fn values(&self) -> Result<&[SupervisedCredential]> {
        if self.disposed {
            Err(Error::ObjectDisposed(
                "Cannot access a disposed object.\nObject name: 'SupervisedCredentialSet'.".into(),
            ))
        } else {
            Ok(&self.values)
        }
    }

    /// `Reader`: the first frame's child read end, `None` once disposed.
    pub fn reader(&self) -> Option<&OwnedHandle> {
        if self.disposed {
            None
        } else {
            self.values[0].reader()
        }
    }

    /// `CreateChildPipe` on the first frame.
    pub fn create_child_pipe(&mut self) -> Result<()> {
        self.values()?;
        self.values[0].create_child_pipe()
    }

    pub fn release_local_reader(&mut self) {
        if !self.disposed {
            self.values[0].release_local_reader();
        }
    }

    /// `ReceiveAsync` over a blocking byte source (see
    /// [`SupervisedCredential::receive_with`]).
    pub fn receive_with(
        mut read: impl FnMut(&mut [u8]) -> Result<usize>,
        expected_count: usize,
    ) -> Result<SupervisedCredentialSet> {
        require_frame_count(expected_count)?;
        let mut values: Vec<SupervisedCredential> = Vec::with_capacity(expected_count);
        for i in 0..expected_count {
            values.push(SupervisedCredential::allocate()?);
            let value = values.last_mut().expect("pushed");
            read_exactly_with(&mut read, &mut value.buffer_mut().bytes_mut()[..8])?;
            let size = value.frame_length()?;
            read_exactly_with(&mut read, &mut value.buffer_mut().bytes_mut()[8..size])?;
            value.validate_frame(size)?;
            if i == expected_count - 1 && read(&mut value.buffer_mut().bytes_mut()[size..size + 1])? != 0 {
                return Err(failure("InvalidFrameCount"));
            }
        }
        // Any early return drops `values`, which wipes every frame read so far.
        Ok(SupervisedCredentialSet { values, disposed: false })
    }

    /// `SendAsync` over a blocking sink: one `write` per frame, in order; the set is
    /// disposed either way.
    pub fn send_with(&mut self, mut write: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let result = (|| {
            let values = self.values()?;
            require_live_frames(values)?;
            for value in values {
                write(&value.buffer().bytes()[..value.length])?;
            }
            Ok(())
        })();
        self.dispose();
        result
    }

    /// `Dispose`: wipes every frame and closes the pipe. Idempotent.
    pub fn dispose(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        for value in &mut self.values {
            value.dispose();
        }
    }
}

// ---- Windows pipe transport ----

mod pipe {
    use super::*;
    use crate::win::{last_error, raw, wide};
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use windows_sys::Win32::Foundation::{
        LocalFree, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileType, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_OUTBOUND,
    };
    use windows_sys::Win32::System::Console::{GetStdHandle, SetStdHandle, STD_INPUT_HANDLE};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeInfo, PeekNamedPipe, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS,
    };

    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const FILE_TYPE_PIPE: u32 = 3;
    const PIPE_TYPE_MESSAGE: u32 = 4;

    /// The shared prologue of `Receive` and `ReceiveFrames`: a byte-mode pipe whose handle is
    /// made non-inheritable before anything is read.
    fn take_pipe(input: &Option<OwnedHandle>) -> Result<HANDLE> {
        let Some(input) = input else { return Err(failure("PipeRequired")) };
        let handle = raw(input);
        let mut flags = 0u32;
        // SAFETY: `handle` is a live handle owned by `input`; `flags` is a valid out-pointer and
        // the other outputs are not requested.
        let is_pipe = unsafe { GetFileType(handle) } == FILE_TYPE_PIPE
            && unsafe {
                GetNamedPipeInfo(handle, &mut flags, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
            } != 0;
        if !is_pipe || flags & PIPE_TYPE_MESSAGE != 0 {
            return Err(failure("PipeRequired"));
        }
        // Take ownership of the caller's stdin; it can never enter the child's handle list.
        // SAFETY: live handle; clears only the inherit flag.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(failure("InputHandle"));
        }
        Ok(handle)
    }

    /// `PeekNamedPipe` total bytes available, or the Win32 error code.
    fn peek(handle: HANDLE) -> std::result::Result<u32, u32> {
        let mut available = 0u32;
        // SAFETY: live pipe handle; only the availability count is requested.
        let ok = unsafe {
            PeekNamedPipe(handle, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut available, std::ptr::null_mut())
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(available)
    }

    fn read(handle: HANDLE, buffer: &mut [u8]) -> Option<usize> {
        let mut got = 0u32;
        // SAFETY: live pipe handle; `buffer` is a valid writable slice inside the locked block
        // whose length is passed; synchronous (no overlapped structure).
        let ok = unsafe { ReadFile(handle, buffer.as_mut_ptr(), buffer.len() as u32, &mut got, std::ptr::null_mut()) };
        (ok != 0 && got != 0).then_some(got as usize)
    }

    pub(super) fn write(handle: &OwnedHandle, bytes: &[u8]) -> bool {
        let mut written = 0u32;
        // SAFETY: live pipe handle; `bytes` is a readable slice of the locked block whose length
        // is passed; synchronous (no overlapped structure).
        let ok = unsafe { WriteFile(raw(handle), bytes.as_ptr(), bytes.len() as u32, &mut written, std::ptr::null_mut()) };
        ok != 0 && written as usize == bytes.len()
    }

    impl SupervisedCredential {
        /// `Receive(input, cancellation, checkOwner, timeoutMs = 5000)`: one frame from an
        /// anonymous or named byte pipe, ending at the writer's close (`ERROR_BROKEN_PIPE`).
        /// The input handle is owned and closed here.
        pub fn receive(
            input: Option<OwnedHandle>,
            cancellation: &CancellationToken,
            check_owner: &mut dyn FnMut() -> Result<()>,
            timeout_ms: i32,
        ) -> Result<SupervisedCredential> {
            let handle = take_pipe(&input)?;
            let mut frame = SupervisedCredential::allocate()?;
            let watch = Instant::now();
            let mut received = 0usize;
            let mut expected = 8usize;
            let mut header = false;
            loop {
                throw_if_cancelled(cancellation)?;
                check_owner()?;
                if watch.elapsed().as_millis() as i64 >= timeout_ms as i64 {
                    return Err(failure("Timeout"));
                }
                let available = match peek(handle) {
                    Ok(available) => available,
                    Err(code) => {
                        if code != ERROR_BROKEN_PIPE {
                            return Err(failure("ReadFailure"));
                        }
                        if !header || received != expected {
                            return Err(failure("TruncatedFrame"));
                        }
                        frame.length = expected;
                        return Ok(frame);
                    }
                };
                if available == 0 {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let count = (available as usize).min(expected + usize::from(header) - received);
                let got = read(handle, &mut frame.buffer_mut().bytes_mut()[received..received + count])
                    .ok_or_else(|| failure("TruncatedFrame"))?;
                received += got;
                if !header && received == 8 {
                    if frame.buffer().read_i32(0) != MAGIC {
                        return Err(failure("InvalidFrame"));
                    }
                    let size = frame.buffer().read_i32(4) as u32;
                    if size > MAXIMUM_PAYLOAD as u32 {
                        return Err(failure("OversizedFrame"));
                    }
                    if size == 0 {
                        return Err(failure("InvalidFrame"));
                    }
                    expected = 8 + size as usize;
                    header = true;
                } else if header {
                    if received > expected {
                        return Err(failure("InvalidFrame"));
                    }
                    if frame.buffer().bytes()[8..received].contains(&0) {
                        return Err(failure("InvalidFrame"));
                    }
                }
            }
        }

        /// `TakeStandardInput`: detaches stdin from the process so only this owner holds it.
        pub fn take_standard_input() -> Result<Option<OwnedHandle>> {
            // SAFETY: reads the process standard-input slot.
            let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let input = (input != INVALID_HANDLE_VALUE && !input.is_null()).then_some(input);
            // SAFETY: clears the slot; the previous handle is now owned by the caller.
            if unsafe { SetStdHandle(STD_INPUT_HANDLE, std::ptr::null_mut()) } == 0 {
                return Err(failure("InputHandle"));
            }
            // SAFETY: the handle was valid and is no longer referenced by the std slot.
            Ok(input.map(|h| unsafe { OwnedHandle::from_raw_handle(h as RawHandle) }))
        }

        /// `CreateChildPipe`: one local first-instance outbound byte pipe with an owner-only
        /// DACL (`O:{user}D:P(A;;GA;;;{user})(A;;GA;;;SY)`), nonblocking writes, and an
        /// inheritable read end in [`Self::reader`].
        pub fn create_child_pipe(&mut self) -> Result<()> {
            let user = crate::win::current_user_sid().map_err(|_| failure("PipeIdentity"))?;
            // Explicit owner is required even for elevated tokens whose default owner is
            // Administrators.
            let sddl = wide(&format!("O:{user}D:P(A;;GA;;;{user})(A;;GA;;;SY)"));
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: NUL-terminated SDDL (revision 1); `descriptor` receives a LocalAlloc'd
            // descriptor; its size is not requested.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, std::ptr::null_mut())
            };
            if ok == 0 {
                return Err(failure("PipeSecurity"));
            }
            let result = self.create_pipe_with(descriptor);
            // SAFETY: frees the descriptor allocated above exactly once.
            unsafe { LocalFree(descriptor) };
            result
        }

        fn create_pipe_with(&mut self, descriptor: PSECURITY_DESCRIPTOR) -> Result<()> {
            let mut security = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let name = format!(r"\\.\pipe\ApfsAccess.Credential.{}", crate::net::Guid::new_v4().to_n());
            let wide_name = wide(&name);
            // One local byte-pipe instance, bounded nonblocking server writes, no inheritable writer.
            // SAFETY: NUL-terminated name; `security` and its descriptor outlive the call.
            let writer = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    4096,
                    4096,
                    0,
                    &security,
                )
            };
            if writer == INVALID_HANDLE_VALUE || writer.is_null() {
                return Err(failure("PipeCreation"));
            }
            // SAFETY: CreateNamedPipeW succeeded; the handle is owned only here.
            self.writer = Some(unsafe { OwnedHandle::from_raw_handle(writer as RawHandle) });
            security.bInheritHandle = 1;
            // SAFETY: NUL-terminated name; `security` outlives the call; no template handle.
            let reader = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    crate::win::GENERIC_READ,
                    0,
                    &security,
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if reader == INVALID_HANDLE_VALUE {
                return Err(failure("PipeConnection"));
            }
            // SAFETY: CreateFileW succeeded; the handle is owned only here.
            self.reader = Some(unsafe { OwnedHandle::from_raw_handle(reader as RawHandle) });
            // SAFETY: live server handle; no overlapped structure.
            if unsafe { ConnectNamedPipe(raw(self.writer.as_ref().expect("writer")), std::ptr::null_mut()) } == 0
                && last_error() != ERROR_PIPE_CONNECTED
            {
                return Err(failure("PipeConnection"));
            }
            Ok(())
        }

        /// `Send`: the whole frame in one nonblocking write within 1000 ms; the credential is
        /// disposed (closing the writer for EOF and wiping) whatever happens.
        pub fn send(&mut self, cancellation: &CancellationToken, check_owner_and_child: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            let result = (|| {
                throw_if_cancelled(cancellation)?;
                check_owner_and_child()?;
                // The entire maximum frame fits in the empty 4096-byte kernel buffer. PIPE_NOWAIT
                // makes an unexpected shortage refuse immediately, never block the owner.
                let watch = Instant::now();
                let bytes = self.memory.as_ref().map(|m| &m.bytes()[..self.length]).unwrap_or(&[]);
                match &self.writer {
                    Some(writer) if write(writer, bytes) => {}
                    _ => return Err(failure("WriteFailure")),
                }
                if watch.elapsed().as_millis() >= 1000 {
                    return Err(failure("WriteDeadline"));
                }
                throw_if_cancelled(cancellation)?;
                check_owner_and_child()
            })();
            self.dispose();
            result
        }
    }

    impl SupervisedCredentialSet {
        /// `Receive(input, expectedCount, cancellation, checkOwner, timeoutMs = 5000)`: exactly
        /// `expected_count` frames and then the writer's close. The input handle is owned here.
        pub fn receive(
            input: Option<OwnedHandle>,
            expected_count: usize,
            cancellation: &CancellationToken,
            check_owner: &mut dyn FnMut() -> Result<()>,
            timeout_ms: i32,
        ) -> Result<SupervisedCredentialSet> {
            require_frame_count(expected_count)?;
            if !(1..=60_000).contains(&timeout_ms) {
                return Err(failure("InvalidDeadline"));
            }
            let handle = take_pipe(&input)?;
            let watch = Instant::now();
            let (mut index, mut received, mut expected, mut header, mut complete) = (0usize, 0usize, 8usize, false, false);
            let mut values = vec![SupervisedCredential::allocate()?];
            loop {
                throw_if_cancelled(cancellation)?;
                check_owner()?;
                if watch.elapsed().as_millis() as i64 >= timeout_ms as i64 {
                    return Err(failure("Timeout"));
                }
                let available = match peek(handle) {
                    Ok(available) => available,
                    Err(code) => {
                        if code != ERROR_BROKEN_PIPE {
                            return Err(failure("ReadFailure"));
                        }
                        if !complete {
                            return Err(failure("TruncatedFrame"));
                        }
                        return Ok(SupervisedCredentialSet { values, disposed: false });
                    }
                };
                if available == 0 {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let value = &mut values[index];
                let count = if complete { 1 } else { (available as usize).min(expected - received) };
                let got = read(handle, &mut value.buffer_mut().bytes_mut()[received..received + count])
                    .ok_or_else(|| failure("TruncatedFrame"))?;
                if complete {
                    return Err(failure("InvalidFrameCount"));
                }
                received += got;
                if !header && received == 8 {
                    expected = value.frame_length()?;
                    header = true;
                } else if header && received == expected {
                    value.validate_frame(expected)?;
                    if index == expected_count - 1 {
                        complete = true;
                    } else {
                        values.push(SupervisedCredential::allocate()?);
                        index += 1;
                        received = 0;
                        expected = 8;
                        header = false;
                    }
                }
            }
        }

        /// `Send`: every frame through the first frame's pipe within 1000 ms; the set is
        /// disposed (EOF and wipe) whatever happens.
        pub fn send(&mut self, cancellation: &CancellationToken, check_owner_and_child: &mut dyn FnMut() -> Result<()>) -> Result<()> {
            let result = (|| {
                let values = self.values()?;
                require_live_frames(values)?;
                let Some(writer) = values[0].writer.as_ref() else { return Err(failure("PipeRequired")) };
                let watch = Instant::now();
                for value in values {
                    throw_if_cancelled(cancellation)?;
                    check_owner_and_child()?;
                    // Both maximum frames fit in the existing empty 4096-byte pipe.
                    if !write(writer, &value.buffer().bytes()[..value.length]) {
                        return Err(failure("WriteFailure"));
                    }
                    if watch.elapsed().as_millis() >= 1000 {
                        return Err(failure("WriteDeadline"));
                    }
                }
                throw_if_cancelled(cancellation)?;
                check_owner_and_child()
            })();
            self.dispose();
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_le_bytes().to_vec();
        bytes.extend((payload.len() as u32).to_le_bytes());
        bytes.extend(payload);
        bytes
    }

    fn secret(text: &str) -> SupervisedCredential {
        SupervisedCredential::from_secret_utf16(&text.encode_utf16().collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn invalid_secrets_are_invalid_frames() {
        for secret in [&[][..], &[0x41, 0][..], &[0xD800][..]] {
            let error = SupervisedCredential::from_secret_utf16(secret).unwrap_err();
            assert_eq!(error.message(), "Credential transport refused: InvalidFrame");
        }
        let long = vec![0x41u16; 1025];
        assert!(SupervisedCredential::from_secret_utf16(&long).is_err());
        let wide = vec![0x00E9u16; 513]; // 1026 UTF-8 bytes
        assert!(SupervisedCredential::from_secret_utf16(&wide).is_err());
        assert!(SupervisedCredential::from_secret_utf16(&vec![0x00E9u16; 512]).is_ok());
    }

    #[test]
    fn disposed_credentials_are_expired() {
        let mut a = secret("x");
        a.dispose();
        assert_eq!(a.send_with(|_| Ok(())).unwrap_err().message(), "Credential transport refused: Expired");
    }

    #[test]
    fn sets_require_exact_counts() {
        let mut set = SupervisedCredentialSet::own(secret("old"), Some(secret("pässword")));
        assert_eq!(set.count(), 2);
        let mut sent = Vec::new();
        set.send_with(|bytes| {
                sent.extend_from_slice(bytes);
                Ok(())
            }).unwrap();
        assert_eq!(set.count(), 0);
        assert_eq!(sent, [frame(b"old"), frame("pässword".as_bytes())].concat());
        let receive = |mut bytes: &[u8], count| SupervisedCredentialSet::receive_with(|buffer| Ok(bytes.read(buffer)?), count);
        assert_eq!(receive(&sent, 2).unwrap().count(), 2);
        let refused = |bytes: &[u8], count| receive(bytes, count).unwrap_err().message().to_string();
        assert_eq!(refused(&sent, 1), "Credential transport refused: InvalidFrameCount");
        assert_eq!(refused(&sent, 3), "Credential transport refused: InvalidFrameCount");
        assert_eq!(refused(&frame(b"a\0b"), 1), "Credential transport refused: InvalidFrame");
        assert_eq!(refused(&frame(&[b'a'; 1025]), 1), "Credential transport refused: InvalidFrame");
        assert_eq!(refused(&sent[..sent.len() - 1], 2), "Unable to read beyond the end of the stream.");
        let mut disposed = SupervisedCredentialSet::own(secret("x"), None);
        disposed.dispose();
        assert!(matches!(disposed.send_with(|_| Ok(())), Err(Error::ObjectDisposed(_))));
    }

    #[test]
    fn child_pipe_round_trip() {
        let token = CancellationToken::new();
        let mut sent = secret("secret");
        sent.create_child_pipe().unwrap();
        let reader = sent.reader.take();
        sent.send(&token, &mut || Ok(())).unwrap();
        let received = SupervisedCredential::receive(reader, &token, &mut || Ok(()), 5000).unwrap();
        assert_eq!(received.buffer().bytes()[..received.length], frame(b"secret"));

        let mut set = SupervisedCredentialSet::own(secret("one"), Some(secret("two")));
        set.create_child_pipe().unwrap();
        let reader = set.values[0].reader.take();
        set.send(&token, &mut || Ok(())).unwrap();
        let received = SupervisedCredentialSet::receive(reader, 2, &token, &mut || Ok(()), 5000).unwrap();
        assert_eq!(received.values[1].buffer().bytes()[..received.values[1].length], frame(b"two"));
    }

    #[test]
    fn pipe_receive_refuses_non_pipes_and_bad_deadlines() {
        let token = CancellationToken::new();
        assert_eq!(
            SupervisedCredential::receive(None, &token, &mut || Ok(()), 5000).unwrap_err().message(),
            "Credential transport refused: PipeRequired"
        );
        assert_eq!(
            SupervisedCredentialSet::receive(None, 2, &token, &mut || Ok(()), 0).unwrap_err().message(),
            "Credential transport refused: InvalidDeadline"
        );
        assert_eq!(
            SupervisedCredentialSet::receive(None, 3, &token, &mut || Ok(()), 5000).unwrap_err().message(),
            "Credential transport refused: InvalidFrameCount"
        );
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let handle: OwnedHandle = file.into();
        assert_eq!(
            SupervisedCredential::receive(Some(handle), &token, &mut || Ok(()), 5000).unwrap_err().message(),
            "Credential transport refused: PipeRequired"
        );
    }
}
