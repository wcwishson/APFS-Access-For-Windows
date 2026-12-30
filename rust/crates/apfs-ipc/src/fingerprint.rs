//! `ApfsOperationFingerprint`: the idempotency fingerprint of a control operation.
//!
//! `"sha256:" + lowerhex(SHA-256(UTF-8(text)))` where `text` is the compact camelCase JSON of
//! `{command, deviceId, volumeId, recoveryIdentity, requestedMode, expiresAtUtc}` (normalized),
//! followed by one `"\n" + JSON` segment per present parameter group, in the 1.0.7 order. The
//! expiry keeps its 100 ns ticks and must be a UTC `DateTime`.
//!
//! Fusion cut: the `registeredFusion` segment never exists (no Fusion target can be built).

use crate::constants::modes;
use crate::messages::{ApfsControlTarget, ControlOperationRequestPayload, OperationResultPayload};
use crate::selected_target;
use crate::text::is_blank;
use apfs_json::NetDateTime as DateTime;
use apfs_model::error::{Error, Result};
use apfs_model::naming::CamelCase;
use apfs_model::net::{sha256_hex_lower, to_lower_invariant};
use serde::Serialize;

/// Every input of `Compute(command, target, requestedMode, expiresAtUtc, ...)`.
#[derive(Clone, Copy, Debug)]
pub struct FingerprintParts<'a> {
    pub command: &'a str,
    pub target: Option<&'a ApfsControlTarget>,
    pub requested_mode: Option<&'a str>,
    pub expires_at_utc: DateTime,
}

pub fn compute(request: &ControlOperationRequestPayload) -> Result<String> {
    let Some(expiry) = request.expires_at_utc else {
        return Err(Error::argument("An absolute UTC operation expiry is required. (Parameter 'request')"));
    };
    compute_parts(&FingerprintParts {
        command: &request.command,
        target: request.target.as_ref(),
        requested_mode: request.requested_mode.as_deref(),
        expires_at_utc: expiry,
    })
}

/// `ComputeForResult(result)`: the request fingerprint recomputed from a result's echoes. The
/// confirmation token is request material only on management-apply.
pub fn compute_for_result(result: &OperationResultPayload) -> Result<String> {
    let Some(expiry) = result.expires_at_utc else {
        return Err(Error::argument("An absolute UTC operation expiry is required. (Parameter 'result')"));
    };
    compute_parts(&FingerprintParts {
        command: &result.command,
        target: result.target.as_ref(),
        requested_mode: result.requested_mode.as_deref(),
        expires_at_utc: expiry,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FingerprintInput<'a> {
    command: &'a str,
    device_id: Option<&'a str>,
    volume_id: Option<&'a str>,
    recovery_identity: Option<&'a str>,
    requested_mode: Option<&'a str>,
    expires_at_utc: DateTime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AdvertisedSegment<'a> {
    volume_uuid: Option<&'a str>,
    container_uuid: Option<&'a str>,
    volume_object_id: Option<u64>,
    observation_contract: Option<&'a str>,
}

fn json<T: Serialize + ?Sized>(value: &T) -> String {
    apfs_json::to_compact(value).expect("fingerprint segment serialization")
}

fn normalize_token(value: Option<&str>) -> Option<String> {
    if is_blank(value) {
        None
    } else {
        value.map(|v| to_lower_invariant(dotnet_trim(v)))
    }
}

fn normalize_opaque(value: Option<&str>) -> Option<String> {
    if is_blank(value) {
        None
    } else {
        value.map(|v| dotnet_trim(v).to_string())
    }
}

/// `string.Trim()`: removes `char.IsWhiteSpace` from both ends.
fn dotnet_trim(value: &str) -> &str {
    value.trim_matches(char::is_whitespace)
}

fn normalize_mode(value: Option<&str>) -> Result<Option<&'static str>> {
    let Some(value) = value else { return Ok(None) };
    match to_lower_invariant(dotnet_trim(value)).as_str() {
        "ro" | "readonly" | "read_only" | "read only" | "read-only" => Ok(Some(modes::READ_ONLY)),
        "rw" | "readwrite" | "read_write" | "read write" | "read-write" => Ok(Some(modes::READ_WRITE)),
        _ => Err(Error::argument("The requested mode is unknown. (Parameter 'value')")),
    }
}

/// `Compute(command, target, requestedMode, expiresAtUtc, ...)`.
pub fn compute_parts(p: &FingerprintParts<'_>) -> Result<String> {
    if !p.expires_at_utc.is_utc() {
        return Err(Error::argument("The operation expiry must be an absolute UTC timestamp. (Parameter 'expiresAtUtc')"));
    }
    let command = normalize_token(Some(p.command))
        .ok_or_else(|| Error::argument("The operation command is required. (Parameter 'command')"))?;
    let normalized_target = p.target.map(|t| {
        (
            normalize_token(Some(&t.device_id)).unwrap_or_default(),
            normalize_token(Some(&t.volume_id)).unwrap_or_default(),
            normalize_opaque(t.recovery_identity.as_deref()),
        )
    });
    let mode = normalize_mode(p.requested_mode)?;
    let mut serialized = json(&FingerprintInput {
        command: &command,
        device_id: normalized_target.as_ref().map(|t| t.0.as_str()),
        volume_id: normalized_target.as_ref().map(|t| t.1.as_str()),
        recovery_identity: normalized_target.as_ref().and_then(|t| t.2.as_deref()),
        requested_mode: mode,
        expires_at_utc: p.expires_at_utc,
    });
    let mut segment = |text: String| {
        serialized.push('\n');
        serialized.push_str(&text);
    };
    if let Some(target) = p.target {
        if selected_target::is_advertised(target) {
            segment(json(&AdvertisedSegment {
                volume_uuid: target.volume_uuid.as_deref(),
                container_uuid: target.container_uuid.as_deref(),
                volume_object_id: target.volume_object_id,
                observation_contract: target.observation_contract.as_deref(),
            }));
        }
        if let Some(profile) = &target.registered_image {
            segment(json(&CamelCase(profile)));
        }
    }
    Ok(format!("sha256:{}", sha256_hex_lower(&serialized)))
}
