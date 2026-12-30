//! The APFS-CONTROL/1 request/response file protocol
//! between the backend and a container owner FsHost (spec 4.3).

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use apfs_win::dotnet::{
    directory_info_parent, file_exists, file_system_info_attributes, get_attributes, get_directory_name,
    get_file_name, get_full_path, get_path_root, PathApiError, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT,
};
use apfs_win::error::DotNetIoKind;
use apfs_win::ordinal::{equals_ignore_case, is_white_space_only, starts_with_ignore_case};
use apfs_win::sentinels::new_guid_n;

use crate::cancel::CancelToken;
use crate::error::{Error, Result};
use crate::win;

pub const PROTOCOL: &str = "APFS-CONTROL/1";

/// `ArgumentException.ThrowIfNullOrWhiteSpace(requestPath)`.
pub const REQUEST_PATH_BLANK: &str =
    "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'requestPath')";
pub const ARGUMENTS_INVALID: &str = "Container control endpoint arguments are invalid.";
pub const ENVELOPE_EXCEEDED: &str = "Container control request exceeds the 512-byte envelope.";
pub const ACTIVATION_INVALID: &str = "Activation requires a current drive root and access mode.";
pub const LIMIT_INVALID: &str = "A size limit needs the limit seen and the new one.";
pub const NO_EXTRA_LINES: &str = "Container control action carries no extra lines.";
pub const ENDPOINT_NOT_ABSOLUTE: &str = "Container control endpoint must be absolute.";
pub const ENDPOINT_REPARSE: &str = "Container control endpoint cannot traverse a reparse point.";
pub const ENDPOINT_LEAF_UNSAFE: &str = "Container control endpoint leaf is unsafe.";

pub const CODE_ENDPOINT_BUSY: &str = "ControlEndpointBusy";
pub const CODE_RESPONSE_TIMEOUT: &str = "ControlResponseTimeout";
pub const CODE_CANCELED_AFTER_PUBLISH: &str = "ControlCanceledAfterPublish";
pub const CODE_RESPONSE_INVALID: &str = "ControlResponseInvalid";
/// Produced by the backend callers (not by this module).
pub const CODE_ENDPOINT_UNAVAILABLE: &str = "ControlEndpointUnavailable";
/// Produced by the backend callers (not by this module).
pub const CODE_CHANNEL_FAILED: &str = "ControlChannelFailed";

/// Poll interval while waiting for the response (`Task.Delay(25)`).
pub const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Request and plain-response envelope bound.
pub const MAXIMUM_ENVELOPE_BYTES: usize = 512;
/// More than ten thousand snapshots.
const MAXIMUM_ANSWER_BYTES: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContainerControlAction {
    Attach,
    Activate,
    Detach,
    SnapshotList,
    OpenPrograms,
    VolumeQuota,
}

impl ContainerControlAction {
    /// Whether it only asks something, so that more than a yes or no comes back.
    fn is_question(self) -> bool {
        matches!(self, Self::SnapshotList | Self::OpenPrograms)
    }

    /// The action line of the envelope.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Attach => "attach",
            Self::Activate => "activate",
            Self::Detach => "detach",
            Self::SnapshotList => "snapshot-list",
            Self::OpenPrograms => "open-programs",
            Self::VolumeQuota => "volume-quota",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ContainerControlResult {
    pub success: bool,
    pub code: String,
    /// What was asked for, as JSON.
    pub answer: String,
}

impl ContainerControlResult {
    pub fn new(success: bool, code: impl Into<String>) -> Self {
        Self { success, code: code.into(), answer: String::new() }
    }

    fn invalid() -> Self {
        Self::new(false, CODE_RESPONSE_INVALID)
    }
}

/// `CreateToken()`: 32 random bytes as lowercase hex.
pub fn create_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("RandomNumberGenerator.GetBytes");
    apfs_model::net::hex_lower(&bytes)
}

/// `SendAsync(requestPath, token, action, volumeObjectId, timeout, cancellationToken, extraLines)`.
///
/// Errors are the exceptions the 1.0.7 method throws (argument validation, unsafe endpoints,
/// cancellation before publication, I/O failures other than a sharing violation on the
/// response). Every protocol outcome is an `Ok` result with its code.
pub fn send(
    request_path: &str,
    token: &str,
    action: ContainerControlAction,
    volume_object_id: u64,
    timeout: Duration,
    cancel: &CancelToken,
    extra_lines: Option<&[String]>,
) -> Result<ContainerControlResult> {
    if is_white_space_only(request_path) {
        return Err(Error::argument(REQUEST_PATH_BLANK));
    }
    if !is_lower_hex(token, 64) || volume_object_id == 0 || timeout.is_zero() {
        return Err(Error::argument(ARGUMENTS_INVALID));
    }
    let extras = validate_snapshot_extras(action, extra_lines)?;

    let full_request_path = get_full_path(request_path)?;
    let response_path = format!("{full_request_path}.response");
    ensure_safe_endpoint(&full_request_path, false)?;
    ensure_safe_endpoint(&response_path, false)?;
    if file_exists(&full_request_path) || file_exists(&response_path) {
        return Ok(ContainerControlResult::new(false, CODE_ENDPOINT_BUSY));
    }

    let request_id = new_guid_n();
    let bytes = build_request(&request_id, token, action, volume_object_id, &extras)?;
    let temporary_path = format!("{full_request_path}.tmp-{}", new_guid_n());
    let mut published = false;
    let outcome = (|| -> Result<ContainerControlResult> {
        {
            let mut output = win::create_new(&temporary_path, 0, win::FILE_FLAG_WRITE_THROUGH)?;
            cancel.check()?;
            output.write_all(&bytes)?;
            output.sync_all()?;
        }
        win::file_move(&temporary_path, &full_request_path, false)?;
        published = true;

        let started_at = Instant::now();
        while started_at.elapsed() < timeout {
            cancel.check()?;
            if file_exists(&response_path) {
                match read_response(&response_path, &request_id, action) {
                    Ok(result) => return Ok(result),
                    // A transient sharing lock can outlive atomic response publication.
                    Err(error) if error.is_sharing_violation() => {}
                    Err(error) => return Err(error),
                }
            }
            cancel.sleep(POLL_INTERVAL)?;
        }
        Ok(ContainerControlResult::new(false, CODE_RESPONSE_TIMEOUT))
    })();
    let outcome = match outcome {
        // The owner may already have consumed the request: an ambiguous failure so the caller
        // contains the shared owner.
        Err(error) if error.is_cancelled() && published => {
            Ok(ContainerControlResult::new(false, CODE_CANCELED_AFTER_PUBLISH))
        }
        other => other,
    };
    win::delete_best_effort(&temporary_path);
    win::delete_best_effort(&full_request_path);
    win::delete_best_effort(&response_path);
    outcome
}

/// The published envelope: lines joined with `\n` plus a trailing `\n`, UTF-8, 1..=512 bytes.
pub fn build_request(
    request_id: &str,
    token: &str,
    action: ContainerControlAction,
    volume_object_id: u64,
    extras: &[String],
) -> Result<Vec<u8>> {
    let mut text = String::new();
    for line in [PROTOCOL, request_id, token, action.wire_name(), &volume_object_id.to_string()] {
        text.push_str(line);
        text.push('\n');
    }
    for line in extras {
        text.push_str(line);
        text.push('\n');
    }
    // `Encoding.UTF8.GetBytes`: Rust strings hold no lone surrogates, so this is plain UTF-8.
    let bytes = text.into_bytes();
    if bytes.is_empty() || bytes.len() > MAXIMUM_ENVELOPE_BYTES {
        return Err(Error::argument(ENVELOPE_EXCEEDED));
    }
    Ok(bytes)
}

/// `CleanupEndpoint(requestPath)`: best-effort removal of the request, the response and every
/// `<name>.tmp-*` beside them.
pub fn cleanup_endpoint(request_path: Option<&str>) {
    let Some(request_path) = request_path.filter(|p| !is_white_space_only(p)) else { return };
    win::delete_best_effort(request_path);
    win::delete_best_effort(&format!("{request_path}.response"));
    let directory = get_directory_name(request_path);
    let prefix = format!("{}.tmp-", get_file_name(request_path));
    let Some(directory) = directory.filter(|d| !is_white_space_only(d)) else { return };
    if !apfs_win::dotnet::directory_exists(&directory) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&directory) else { return };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else { continue };
        if file_type.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if starts_with_ignore_case(&name, &prefix) {
            win::delete_best_effort(&apfs_win::dotnet::combine(&directory, &name));
        }
    }
}

/// `ValidateSnapshotExtras(action, extraLines)`: mirrors the native envelope parser.
pub fn validate_snapshot_extras(action: ContainerControlAction, extra_lines: Option<&[String]>) -> Result<Vec<String>> {
    use ContainerControlAction as A;
    let count = extra_lines.map(<[String]>::len);
    if action == A::Activate {
        let valid = match extra_lines {
            Some([root, mode]) => {
                let units: Vec<u16> = root.encode_utf16().collect();
                units.len() == 3
                    && (u16::from(b'A')..=u16::from(b'Z')).contains(&units[0])
                    && units[1] == u16::from(b':')
                    && units[2] == u16::from(b'\\')
                    && (mode == "W" || mode == "R")
            }
            _ => false,
        };
        if !valid {
            return Err(Error::argument(ACTIVATION_INVALID));
        }
        return Ok(extra_lines.unwrap_or_default().to_vec());
    }
    if action == A::VolumeQuota {
        let is_size = |line: &String| line == "0" || is_canonical_nonzero_decimal(line);
        return match extra_lines {
            Some(lines) if lines.len() == 2 && lines.iter().all(is_size) => Ok(lines.to_vec()),
            _ => Err(Error::argument(LIMIT_INVALID)),
        };
    }
    if count.is_some_and(|c| c > 0) {
        return Err(Error::argument(NO_EXTRA_LINES));
    }
    Ok(Vec::new())
}

/// `IsCanonicalNonzeroDecimal`: `ulong.TryParse(NumberStyles.None)` that round-trips and is
/// nonzero (the round trip excludes leading zeros and the trailing-NUL quirk).
pub fn is_canonical_nonzero_decimal(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && matches!(value.parse::<u64>(), Ok(v) if v != 0 && v.to_string() == value)
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_code(value: &str) -> bool {
    let units = value.encode_utf16().count();
    (1..=64).contains(&units) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn read_response(
    response_path: &str,
    request_id: &str,
    action: ContainerControlAction,
) -> Result<ContainerControlResult> {
    ensure_safe_endpoint(response_path, true)?;
    let mut stream = win::open_read(response_path, win::FILE_SHARE_READ)?;
    let length = stream.metadata()?.len();
    let maximum = maximum_response_bytes(action) as u64;
    if length == 0 || length > maximum {
        return Ok(ContainerControlResult::invalid());
    }
    let mut bytes = Vec::with_capacity(length as usize);
    stream.read_to_end(&mut bytes)?;
    Ok(decide_response(&bytes, request_id, action))
}

/// The response bound for an action.
pub fn maximum_response_bytes(action: ContainerControlAction) -> usize {
    if action.is_question() {
        MAXIMUM_ANSWER_BYTES
    } else {
        MAXIMUM_ENVELOPE_BYTES
    }
}

/// Four lines, and after them the answer to a question.
pub fn decide_response(bytes: &[u8], request_id: &str, action: ContainerControlAction) -> ContainerControlResult {
    const FORMAT: &str = "answer-json/1";
    if bytes.is_empty() || bytes.len() > maximum_response_bytes(action) {
        return ContainerControlResult::invalid();
    }
    let Ok(text) = std::str::from_utf8(bytes) else { return ContainerControlResult::invalid() };
    let text = text.strip_suffix('\n').unwrap_or(text);
    let fields: Vec<&str> = text.split('\n').map(|v| v.trim_end_matches('\r')).collect();
    let [PROTOCOL, id, outcome @ ("ok" | "error"), code, ref answer @ ..] = fields[..] else { return ContainerControlResult::invalid() };
    if id != request_id || !is_code(code) {
        return ContainerControlResult::invalid();
    }
    let is_question = action.is_question() && outcome == "ok";
    match answer {
        [] if !is_question => ContainerControlResult::new(outcome == "ok", code),
        [FORMAT, json] if is_question => ContainerControlResult { answer: json.to_string(), ..ContainerControlResult::new(true, code) },
        _ => ContainerControlResult::invalid(),
    }
}

/// `EnsureSafeEndpoint(path, requireLeaf)`: absolute path, no reparse point on any ancestor up
/// to the root (a missing ancestor reads as all attribute bits, so it refuses too), and a leaf
/// that is neither a reparse point nor a directory (absent is allowed unless `require_leaf`).
pub fn ensure_safe_endpoint(path: &str, require_leaf: bool) -> Result<()> {
    let full_path = get_full_path(path)?;
    let root = get_path_root(&full_path).filter(|r| !is_white_space_only(r));
    let directory = get_directory_name(&full_path).filter(|d| !is_white_space_only(d));
    let (Some(root), Some(directory)) = (root, directory) else {
        return Err(Error::io(ENDPOINT_NOT_ABSOLUTE));
    };
    let mut current = Some(get_full_path(&directory)?);
    while let Some(dir) = current {
        let attributes = file_system_info_attributes(&dir)?;
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::io(ENDPOINT_REPARSE));
        }
        if equals_ignore_case(&dir, &root) {
            break;
        }
        current = directory_info_parent(&dir);
    }
    match get_attributes(&full_path) {
        Ok(attributes) if attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 => {
            Err(Error::io(ENDPOINT_LEAF_UNSAFE))
        }
        Ok(_) => Ok(()),
        Err(PathApiError::Io(io)) if io.kind() == DotNetIoKind::FileNotFound && !require_leaf => Ok(()),
        Err(error) => Err(Error::from(error)),
    }
}

#[cfg(test)]
mod tests;
