//! `PipeEnvelope` and `PipeMessageCodec`.
//!
//! Reading follows the 1.0.7 codec step by step: a `JsonDocument` pass that refuses duplicate member
//! names (OrdinalIgnoreCase, any depth), then the envelope read with the pipe serializer options
//! (camelCase, case-insensitive), then [`validate`]. Every diagnostic string and code is the 1.0.7
//! one; rule order is the 1.0.7 order, so the first failing rule reports.
//!
//! Fusion cut: a `register-fusion` request is still a known command, but no Fusion profile exists
//! in this build, so its success proof never validates (1.0.7: "Invalid Fusion registration result.")
//! and a non-null `registeredFusion` target member is refused as a malformed selected identity.

use crate::constants::{codes, commands, message_types, modes, schema, states};
use crate::de::{from_node, DeError};
use crate::fingerprint;
use crate::messages::{OperationResultPayload, PipeMessageValidationResult};
use crate::node::{JsonNode, JsonObject};
use crate::selected_target;
use crate::text::{eq_ic, is_blank, ordinal_key};
use apfs_json::datetime::{NetDateTime, NetDateTimeOffset};
use apfs_model::element::{JsonElement, JsonValueKind};
use apfs_model::encrypted::EncryptedVolumeState;
use apfs_model::error::{Error, Result};
use apfs_model::naming::CamelCase;
use apfs_model::net::{Guid};
use apfs_model::topology::try_parse_volume_id;
use serde::de::DeserializeOwned;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::collections::HashSet;

#[derive(Clone, Debug, PartialEq)]
pub struct PipeEnvelope {
    pub message_type: String,
    pub request_id: Option<String>,
    pub payload: Option<JsonObject>,
    pub schema_version: i32,
}

impl PipeEnvelope {
    pub fn new(message_type: impl Into<String>, request_id: Option<String>, payload: Option<JsonObject>, schema_version: i32) -> Self {
        PipeEnvelope { message_type: message_type.into(), request_id, payload, schema_version }
    }
}

impl Serialize for PipeEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("PipeEnvelope", 4)?;
        s.serialize_field("type", &self.message_type)?;
        s.serialize_field("requestId", &self.request_id)?;
        s.serialize_field("payload", &self.payload)?;
        s.serialize_field("schemaVersion", &self.schema_version)?;
        s.end()
    }
}

/// `Create<TPayload>(type, payload, requestId, schemaVersion)`. The payload is written with the
/// pipe options (camelCase); a payload that is not a JSON object becomes a null payload.
pub fn create<T: Serialize + ?Sized>(
    message_type: &str,
    payload: Option<&T>,
    request_id: Option<&str>,
    schema_version: i32,
) -> Result<PipeEnvelope> {
    if is_blank(Some(message_type)) {
        return Err(Error::argument(
            "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'type')",
        ));
    }
    let node = match payload {
        Some(value) => match JsonNode::from_serialize(&CamelCase(value)).map_err(Error::Json)? {
            JsonNode::Object(object) => Some(object),
            _ => None,
        },
        None => None,
    };
    Ok(PipeEnvelope::new(message_type, request_id.map(str::to_string), node, schema_version))
}

/// `Serialize(envelope)`: one compact line.
pub fn serialize(envelope: &PipeEnvelope) -> String {
    apfs_json::to_compact(envelope).expect("envelope serialization")
}

/// Why the envelope read failed (the exception the 1.0.7 reader threw).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadFailure {
    /// `JsonException` (syntax, depth, duplicate names, member type).
    Json,
}

fn reject_duplicate_fields(element: &JsonElement) -> std::result::Result<(), ReadFailure> {
    match element.kind() {
        JsonValueKind::Object => {
            let mut names = HashSet::new();
            for (name, value) in element.properties().unwrap_or_default() {
                if !names.insert(ordinal_key(name)) {
                    return Err(ReadFailure::Json);
                }
                reject_duplicate_fields(value)?;
            }
            Ok(())
        }
        JsonValueKind::Array => {
            for item in element.array().unwrap_or_default() {
                reject_duplicate_fields(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn optional_string(element: &JsonElement) -> std::result::Result<Option<String>, ReadFailure> {
    match element.kind() {
        JsonValueKind::Null => Ok(None),
        JsonValueKind::String => Ok(element.get_string().ok().flatten().map(str::to_string)),
        _ => Err(ReadFailure::Json),
    }
}

/// `JsonSerializer.Deserialize<PipeEnvelope>(json, pipe options)` after the duplicate pass.
/// `Ok(None)` is the JSON literal `null`.
pub(crate) fn read_envelope(json: &str) -> std::result::Result<Option<(Option<String>, PipeEnvelope)>, ReadFailure> {
    let root = JsonElement::parse(json).map_err(|_| ReadFailure::Json)?;
    reject_duplicate_fields(&root)?;
    match root.kind() {
        JsonValueKind::Null => return Ok(None),
        JsonValueKind::Object => {}
        _ => return Err(ReadFailure::Json),
    }
    let mut message_type = None;
    let mut request_id = None;
    let mut payload = None;
    let mut schema_version = schema::SCHEMA1;
    for (name, value) in root.properties().unwrap_or_default() {
        if eq_ic(name, "type") {
            message_type = optional_string(value)?;
        } else if eq_ic(name, "requestId") {
            request_id = optional_string(value)?;
        } else if eq_ic(name, "payload") {
            payload = match JsonNode::from_element(value) {
                JsonNode::Null => None,
                JsonNode::Object(object) => Some(object),
                _ => return Err(ReadFailure::Json),
            };
        } else if eq_ic(name, "schemaVersion") {
            schema_version = value.get_i32().map_err(|_| ReadFailure::Json)?;
        }
    }
    let envelope = PipeEnvelope::new(message_type.clone().unwrap_or_default(), request_id, payload, schema_version);
    Ok(Some((message_type, envelope)))
}

/// `TryDeserializeSyntaxOnly(json, out envelope)`: a well-formed envelope with a nonblank type,
/// without semantic validation.
pub fn try_deserialize_syntax_only(json: &str) -> Option<PipeEnvelope> {
    if is_blank(Some(json)) {
        return None;
    }
    match read_envelope(json) {
        Ok(Some((message_type, envelope))) if !is_blank(message_type.as_deref()) => Some(envelope),
        _ => None,
    }
}

/// `TryGetPayload<T>(envelope, out payload)`: a valid envelope's payload read with the pipe options.
pub fn try_get_payload<T: DeserializeOwned>(envelope: &PipeEnvelope) -> Option<T> {
    if !validate(envelope).is_valid {
        return None;
    }
    let payload = envelope.payload.as_ref()?;
    read_payload(payload).ok()
}

/// `payload.Deserialize<T>(pipe options)`.
pub fn read_payload<T: DeserializeOwned>(payload: &JsonObject) -> std::result::Result<T, DeError> {
    from_node(&JsonNode::Object(payload.clone()))
}

/// `Deserialize<T>(node)` for an optional member node (`node?.Deserialize<T>()`).
// ------------------------------------------------------------------ validation

#[derive(Clone, Debug, PartialEq, Eq)]
struct Invalid {
    code: &'static str,
    diagnostic: String,
}

type V = std::result::Result<(), Invalid>;

fn invalid(code: &'static str, diagnostic: impl Into<String>) -> V {
    Err(Invalid { code, diagnostic: diagnostic.into() })
}

fn check(condition: bool, code: &'static str, diagnostic: &str) -> V {
    if condition {
        Ok(())
    } else {
        invalid(code, diagnostic)
    }
}

pub fn validate(envelope: &PipeEnvelope) -> PipeMessageValidationResult {
    match validate_inner(envelope) {
        Ok(()) => PipeMessageValidationResult { is_valid: true, code: codes::OPERATION_SUCCEEDED.into(), diagnostic: None },
        Err(e) => PipeMessageValidationResult { is_valid: false, code: e.code.into(), diagnostic: Some(e.diagnostic) },
    }
}

fn validate_inner(envelope: &PipeEnvelope) -> V {
    if is_blank(Some(&envelope.message_type)) {
        return invalid(codes::MALFORMED_MESSAGE, "The message type is blank.");
    }
    if envelope.schema_version != schema::SCHEMA1 && envelope.schema_version != schema::SCHEMA2 {
        return invalid(
            codes::UNSUPPORTED_SCHEMA,
            format!("Schema version '{}' is not supported.", envelope.schema_version),
        );
    }
    if envelope.message_type == message_types::STATUS_CHANGED {
        validate_runtime_owner_incarnation(envelope)?;
    }
    if envelope.schema_version == schema::SCHEMA1 {
        return Ok(());
    }
    let t = envelope.message_type.as_str();
    if !is_schema2_type(t) {
        return invalid(codes::UNSUPPORTED_MESSAGE_TYPE, format!("Schema 2 does not define message type '{t}'."));
    }
    if is_legacy_message_type(t) {
        return Ok(());
    }
    match t {
        message_types::CONTROL_OPERATION_REQUEST => validate_control_operation_request(envelope),
        message_types::OPERATION_RESULT_QUERY => validate_operation_id_request(envelope, "result query"),
        message_types::CANCELLATION_REQUEST => validate_operation_id_request(envelope, "cancellation request"),
        message_types::OPERATION_RESULT => validate_operation_result(envelope),
        _ => Ok(()),
    }
}

/// Largest `DateTime.FromFileTimeUtc` input.
const MAXIMUM_FILE_TIME: i64 = 2_650_467_743_999_999_999;

fn validate_runtime_owner_incarnation(envelope: &PipeEnvelope) -> V {
    let Some(payload) = &envelope.payload else { return Ok(()) };
    let Some(Some(JsonNode::Array(volumes))) = try_get_property(payload, "mountedVolumes") else { return Ok(()) };
    for node in volumes {
        let JsonNode::Object(volume) = node else { continue };
        let Some(creation) = try_get_property(volume, "hostProcessCreationTimeFileTimeUtc") else { continue };
        let refuse = || invalid(codes::MALFORMED_MESSAGE, "Mounted runtime owner incarnation is invalid.");
        let Some(value) = creation.and_then(JsonNode::as_i64) else { return refuse() };
        if value == 0 {
            continue; // Legacy or unknown incarnation never enables raw actions.
        }
        let pid = try_get_property(volume, "hostProcessId").flatten().and_then(JsonNode::as_i32);
        if value < 0 || !pid.is_some_and(|p| p > 0) || value > MAXIMUM_FILE_TIME {
            return refuse();
        }
    }
    Ok(())
}

fn validate_control_operation_request(envelope: &PipeEnvelope) -> V {
    let Some(payload) = &envelope.payload else {
        return invalid(codes::INVALID_ARGUMENTS, "Control operation request payload must be a JSON object.");
    };
    let Some(operation_id) = try_get_string(payload, "operationId") else {
        return invalid(codes::INVALID_OPERATION_ID, "Control operation request operationId is missing.");
    };
    validate_operation_identity(envelope, Some(operation_id), "control operation request")?;
    const ALLOWED: [&str; 5] = ["operationId", "command", "target", "requestedMode", "expiresAtUtc"];
    if payload.iter().any(|(k, _)| !ALLOWED.iter().any(|a| eq_ic(a, k))) {
        return invalid(codes::INVALID_ARGUMENTS, "Unknown control request field.");
    }
    let command = match try_get_string(payload, "command") {
        Some(c) if is_canonical_command(Some(c)) => c,
        _ => {
            return invalid(codes::UNKNOWN_COMMAND, "Control operation request command is missing, unknown, or not canonical.")
        }
    };
    let target_member = try_get_property(payload, "target");
    let has_target = target_member.is_some();
    let target_node = target_member.flatten();
    validate_command_target(command, target_node, has_target)?;
    let Ok(requested_mode) = try_get_optional_string(payload, "requestedMode") else {
        return invalid(codes::INVALID_ARGUMENTS, "Control operation request requestedMode must be null or a string.");
    };
    validate_requested_mode(command, requested_mode)?;
    let expiry_ok = try_get_string(payload, "expiresAtUtc")
        .filter(|text| NetDateTimeOffset::parse(text).is_some_and(|t| t.offset_minutes == 0))
        .and_then(NetDateTime::parse)
        .is_some_and(NetDateTime::is_utc);
    check(
        expiry_ok,
        codes::INVALID_ARGUMENTS,
        "Control operation request expiresAtUtc is required and must be an absolute UTC timestamp.",
    )
}

fn validate_operation_id_request(envelope: &PipeEnvelope, request_kind: &str) -> V {
    let operation_id = envelope.payload.as_ref().and_then(|p| try_get_string(p, "operationId"));
    let Some(operation_id) = operation_id else {
        return invalid(codes::INVALID_OPERATION_ID, format!("Schema 2 {request_kind} operationId is missing."));
    };
    validate_operation_identity(envelope, Some(operation_id), request_kind)
}

fn validate_operation_result(envelope: &PipeEnvelope) -> V {
    let Some(payload) = &envelope.payload else {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result payload must be a JSON object.");
    };
    let result: OperationResultPayload = match read_payload(payload) {
        Ok(r) => r,
        Err(_) => return invalid(codes::MALFORMED_MESSAGE, "Operation result payload has invalid field types."),
    };
    validate_operation_identity(envelope, Some(&result.operation_id), "operation result")?;
    let r = &result;
    let is_pre_admission_failure = r.state == states::FAILED && is_pre_admission_failure_code(&r.code);
    let is_contextless = r.command == commands::UNKNOWN;
    if !is_canonical_command(Some(&r.command)) && !is_contextless {
        return invalid(codes::UNKNOWN_COMMAND, "Operation result command is unknown or not canonical.");
    }
    if is_contextless {
        if r.success || r.target.is_some() || r.requested_mode.is_some() {
            return invalid(
                codes::MALFORMED_MESSAGE,
                "Contextless operation results must be unsuccessful and must not include a target or requestedMode.",
            );
        }
    } else if !is_pre_admission_failure {
        let target_member = try_get_property(payload, "target");
        validate_command_target(&r.command, target_member.flatten(), target_member.is_some())?;
        validate_requested_mode(&r.command, r.requested_mode.as_deref())?;
    }
    if r.effective_mode.as_deref().is_some_and(|m| !is_canonical_mode(Some(m))) {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result effectiveMode is unknown or not canonical.");
    }
    if r.dirty_transaction_count < 0 {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result dirtyTransactionCount cannot be negative.");
    }
    if !is_canonical_state(&r.state) || !is_known_code(&r.code) {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result state or code is unknown or not canonical.");
    }
    if r.requested_at_utc.ticks == 0 {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result requestedAtUtc is required.");
    }
    match r.expires_at_utc {
        None if !is_contextless => {
            return invalid(codes::MALFORMED_MESSAGE, "Contextual operation result expiresAtUtc is required.");
        }
        Some(expiry) if !expiry.is_utc() => {
            return invalid(codes::MALFORMED_MESSAGE, "Operation result expiresAtUtc must be an absolute UTC timestamp.");
        }
        _ => {}
    }
    validate_operation_fingerprint(r, is_contextless, is_pre_admission_failure)?;
    if r.started_at_utc.is_some_and(|s| s < r.requested_at_utc) {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result startedAtUtc precedes requestedAtUtc.");
    }
    if r.completed_at_utc.is_some_and(|c| c < r.requested_at_utc) {
        return invalid(codes::MALFORMED_MESSAGE, "Operation result completedAtUtc precedes requestedAtUtc.");
    }
    if let (Some(started), Some(completed)) = (r.started_at_utc, r.completed_at_utc) {
        if completed < started {
            return invalid(codes::MALFORMED_MESSAGE, "Operation result completedAtUtc precedes startedAtUtc.");
        }
    }
    match r.state.as_str() {
        states::ACCEPTED => check(
            r.code == codes::OPERATION_IN_PROGRESS
                && !r.success
                && r.started_at_utc.is_none()
                && r.completed_at_utc.is_none()
                && has_conservative_pending_proof(r),
            codes::MALFORMED_MESSAGE,
            "Accepted operation result fields are inconsistent.",
        ),
        states::IN_PROGRESS => check(
            r.code == codes::OPERATION_IN_PROGRESS
                && !r.success
                && r.started_at_utc.is_some()
                && r.completed_at_utc.is_none()
                && has_conservative_pending_proof(r),
            codes::MALFORMED_MESSAGE,
            "In-progress operation result fields are inconsistent.",
        ),
        states::SUCCEEDED => validate_succeeded_result(r),
        states::FAILED => validate_failed_result(r),
        states::CANCELLED => check(
            !r.success && r.started_at_utc.is_some() && r.completed_at_utc.is_some() && r.code == codes::OPERATION_CANCELLED,
            codes::MALFORMED_MESSAGE,
            "Cancelled operation result fields are inconsistent.",
        ),
        _ => invalid(codes::MALFORMED_MESSAGE, "Operation result state is unknown."),
    }
}

fn proofs(r: &OperationResultPayload, mount: &str, ownership: &str, durability: &str) -> bool {
    r.mount_proof.as_deref() == Some(mount)
        && r.ownership_proof.as_deref() == Some(ownership)
        && r.durability_proof.as_deref() == Some(durability)
}

fn final_status_is(r: &OperationResultPayload, status: &str) -> bool {
    r.final_status.as_deref() == Some(status)
}

fn encryption_is(r: &OperationResultPayload, state: EncryptedVolumeState) -> bool {
    r.encryption_state.is_some_and(|s| s.is(state))
}

fn validate_succeeded_result(r: &OperationResultPayload) -> V {
    if !r.success || r.started_at_utc.is_none() || r.completed_at_utc.is_none() {
        return invalid(codes::MALFORMED_MESSAGE, "Succeeded operation result flags or timestamps are inconsistent.");
    }
    if r.code == codes::ALREADY_ACHIEVED {
        if r.command == commands::LOCK {
            let ok = r.target.as_ref().and_then(|t| t.registered_image.as_ref()).is_some_and(|i| i.writable && i.is_valid())
                && final_status_is(r, "already-locked")
                && encryption_is(r, EncryptedVolumeState::Locked)
                && proofs(r, "absent", "proven", "not-applicable")
                && !r.pending_durability
                && !r.recovery_active
                && r.requested_mode.is_none()
                && r.effective_mode.is_none();
            return check(ok, codes::MALFORMED_MESSAGE, "Already-locked image result lacks exact retirement observation.");
        }
        // Container unmount mirrors per-volume eject: nothing mounted is a stable success, with
        // absence proven and ownership/durability honestly not-proven. Device eject shares it.
        let ok = ((r.command == commands::EJECT && final_status_is(r, "absent"))
            || (r.command == commands::CONTAINER_UNMOUNT && final_status_is(r, "container-unmounted"))
            || (r.command == commands::DEVICE_EJECT && final_status_is(r, "device-ejected")))
            && proofs(r, "absent", "not-proven", "not-proven")
            && !r.pending_durability;
        return check(ok, codes::MALFORMED_MESSAGE, "Already-achieved eject result lacks consistent absence proof.");
    }
    if r.code != codes::OPERATION_SUCCEEDED {
        return invalid(codes::MALFORMED_MESSAGE, "Succeeded operation result uses a non-success code.");
    }
    validate_command_success_proof(r)
}

fn validate_failed_result(r: &OperationResultPayload) -> V {
    if r.success || r.started_at_utc.is_none() || r.completed_at_utc.is_none() || !is_failure_code(&r.code) {
        return invalid(codes::MALFORMED_MESSAGE, "Failed operation result fields are inconsistent.");
    }
    check(
        !(r.code == codes::TIMEOUT && !has_conservative_pending_proof(r)),
        codes::MALFORMED_MESSAGE,
        "Timeout operation result lacks conservative pending proof.",
    )
}

fn validate_operation_fingerprint(r: &OperationResultPayload, is_contextless: bool, is_pre_admission_failure: bool) -> V {
    if is_contextless {
        return check(
            r.fingerprint.is_none(),
            codes::MALFORMED_MESSAGE,
            "Contextless operation results must not include a fingerprint.",
        );
    }
    if is_pre_admission_failure && r.fingerprint.is_none() {
        return Ok(());
    }
    if is_blank(r.fingerprint.as_deref()) || r.expires_at_utc.is_none() {
        return invalid(codes::MALFORMED_MESSAGE, "Contextual operation result fingerprint is required.");
    }
    // Results echo the operation, plan token and mutation values; ComputeForResult reproduces
    // the request fingerprint from those echoes.
    let expected = match fingerprint::compute_for_result(r) {
        Ok(e) => e,
        Err(e) => return invalid(codes::MALFORMED_MESSAGE, e.message()),
    };
    check(
        r.fingerprint.as_deref() == Some(expected.as_str()),
        codes::MALFORMED_MESSAGE,
        "Operation result fingerprint does not match its command, target, requestedMode, and expiry.",
    )
}

fn has_conservative_pending_proof(r: &OperationResultPayload) -> bool {
    r.pending_durability && final_status_is(r, "not-proven") && proofs(r, "not-proven", "not-proven", "not-proven")
}

fn validate_command_success_proof(r: &OperationResultPayload) -> V {
    if is_blank(r.final_status.as_deref()) || r.pending_durability {
        return invalid(codes::MALFORMED_MESSAGE, "Successful operation result lacks final status or durability clearance.");
    }
    let malformed = |ok: bool, diagnostic: &str| check(ok, codes::MALFORMED_MESSAGE, diagnostic);
    match r.command.as_str() {
        commands::REGISTER_IMAGE => malformed(
            final_status_is(r, "locked") && encryption_is(r, EncryptedVolumeState::Locked),
            "Invalid registered image result.",
        ),
        commands::UNLOCK => {
            let ok = r.target.as_ref().and_then(|t| t.registered_image.as_ref()).is_some_and(|image| {
                image.is_valid()
                    && final_status_is(r, if image.writable { "unlocked-read-write" } else { "unlocked-read-only" })
                    && encryption_is(r, EncryptedVolumeState::Unlocked)
                    && r.effective_mode.as_deref() == Some(if image.writable { modes::READ_WRITE } else { modes::READ_ONLY })
                    && r.mount_proof.as_deref() == Some("present")
            });
            malformed(ok, "Unlock lacks the exact selected access-mode mount proof.")
        }
        commands::CHANGE_PASSWORD => malformed(
            final_status_is(r, "password-changed") && encryption_is(r, EncryptedVolumeState::Locked) && proofs(r, "absent", "proven", "proven"),
            "The changed password lacks proof that the image is closed.",
        ),
        commands::LOCK => malformed(
            final_status_is(r, "locked") && encryption_is(r, EncryptedVolumeState::Locked) && proofs(r, "absent", "proven", "proven"),
            "Lock lacks original host and mount absence proof.",
        ),
        commands::MOUNT => malformed(
            r.requested_mode == r.effective_mode && proofs(r, "present", "not-applicable", "not-applicable"),
            "Successful mount result lacks matching mode or mount proof.",
        ),
        commands::FIX => malformed(
            r.effective_mode.as_deref() == Some(modes::READ_WRITE)
                && final_status_is(r, "healthy-rw")
                && !r.recovery_active
                && r.dirty_transaction_count == 0
                && proofs(r, "present", "not-applicable", "not-applicable"),
            "Successful fix result lacks healthy read-write proof.",
        ),
        commands::EJECT => malformed(
            final_status_is(r, "absent") && proofs(r, "absent", "proven", "proven"),
            "Successful eject result lacks absence, ownership, or durability proof.",
        ),
        commands::QUIT => malformed(
            final_status_is(r, "shutdown-complete")
                && proofs(r, "no-mounts", "proven", "proven")
                && r.quit_marker_written
                && !r.recovery_active
                && r.dirty_transaction_count == 0,
            "Successful quit result lacks shutdown, ownership, durability, or marker proof.",
        ),
        // Container-wide results aggregate per-volume terminal evidence in the diagnostic.
        commands::CONTAINER_MOUNT => malformed(
            final_status_is(r, "container-mounted")
                && r.requested_mode == r.effective_mode
                && proofs(r, "present", "not-applicable", "not-applicable"),
            "Successful container-mount result lacks uniform mode or all-members-present proof.",
        ),
        commands::CONTAINER_UNMOUNT => malformed(
            final_status_is(r, "container-unmounted") && proofs(r, "absent", "proven", "proven"),
            "Successful container-unmount result lacks absence, ownership, or durability proof.",
        ),
        commands::DEVICE_EJECT => malformed(
            final_status_is(r, "device-ejected") && proofs(r, "absent", "proven", "proven"),
            "Successful device-eject result lacks absence, ownership, or durability proof.",
        ),
        _ => invalid(codes::UNKNOWN_COMMAND, "Operation result command is unknown."),
    }
}

fn is_pre_admission_failure_code(code: &str) -> bool {
    matches!(
        code,
        codes::INVALID_ARGUMENTS
            | codes::MALFORMED_MESSAGE
            | codes::UNSUPPORTED_SCHEMA
            | codes::UNSUPPORTED_MESSAGE_TYPE
            | codes::INVALID_OPERATION_ID
            | codes::UNKNOWN_COMMAND
            | codes::AMBIGUOUS_TARGET
    )
}

fn validate_operation_identity(envelope: &PipeEnvelope, operation_id: Option<&str>, kind: &str) -> V {
    let request_id = envelope.request_id.as_deref();
    if is_blank(request_id) {
        return invalid(codes::INVALID_ARGUMENTS, format!("Schema 2 {kind} requestId is missing."));
    }
    if !is_canonical_operation_id(operation_id) || !is_canonical_operation_id(request_id) {
        return invalid(
            codes::INVALID_OPERATION_ID,
            format!("Schema 2 {kind} operationId and requestId must be lowercase canonical GUIDs in D format."),
        );
    }
    if request_id == operation_id {
        Ok(())
    } else {
        invalid(codes::INVALID_OPERATION_ID, format!("Schema 2 {kind} requestId must equal payload operationId."))
    }
}

fn validate_command_target(
    command: &str,
    target_node: Option<&JsonNode>,
    has_target: bool,
) -> V {
    if command == commands::QUIT {
        return check(
            !(has_target && target_node.is_some()),
            codes::INVALID_ARGUMENTS,
            "The quit command must not include a target.",
        );
    }
    if command == commands::CONTAINER_MOUNT || command == commands::CONTAINER_UNMOUNT {
        return validate_container_target(target_node, has_target);
    }
    if command == commands::DEVICE_EJECT {
        return validate_device_target(target_node, has_target);
    }
    validate_target(target_node, has_target)
}

fn validate_requested_mode(command: &str, requested_mode: Option<&str>) -> V {
    if command == commands::MOUNT || command == commands::CONTAINER_MOUNT {
        return check(
            is_canonical_mode(requested_mode),
            codes::INVALID_ARGUMENTS,
            "Mount requires requestedMode read-only or read-write.",
        );
    }
    if requested_mode.is_none() {
        Ok(())
    } else {
        invalid(codes::INVALID_ARGUMENTS, format!("The {command} command must not include requestedMode."))
    }
}

fn distinct_names(target: &JsonObject) -> bool {
    let mut names = HashSet::new();
    target.iter().all(|(k, _)| names.insert(ordinal_key(k)))
}

fn check_target_properties(target: &JsonObject) -> V {
    if !distinct_names(target) {
        return invalid(codes::AMBIGUOUS_TARGET, "Duplicate target identity fields are ambiguous.");
    }
    for (key, _) in target.iter() {
        if !is_target_property(key) {
            return invalid(codes::AMBIGUOUS_TARGET, format!("Target property '{key}' is not part of the stable target identity."));
        }
    }
    Ok(())
}

fn validate_target(target_node: Option<&JsonNode>, has_target: bool) -> V {
    let Some(JsonNode::Object(target)) = target_node.filter(|_| has_target) else {
        return invalid(codes::AMBIGUOUS_TARGET, "Mount, fix, and eject require an exact deviceId and volumeId target.");
    };
    check_target_properties(target)?;
    let device_id = try_get_string(target, "deviceId").filter(|d| !is_blank(Some(d)));
    let volume_id = try_get_string(target, "volumeId").filter(|v| !is_blank(Some(v)));
    let (Some(device_id), Some(volume_id)) = (device_id, volume_id) else {
        return invalid(codes::AMBIGUOUS_TARGET, "Target must contain nonblank deviceId and volumeId values.");
    };
    let canonical = try_parse_volume_id(Some(volume_id)).is_some();
    let units: Vec<u16> = volume_id.encode_utf16().collect();
    let separator = units.iter().position(|&u| u == u16::from(b'|'));
    let legacy_matches_device = separator.is_some_and(|i| {
        i > 0 && i < units.len() - 1 && eq_ic(&String::from_utf16_lossy(&units[..i]), device_id)
    });
    if !canonical && !legacy_matches_device {
        return invalid(
            codes::AMBIGUOUS_TARGET,
            "Target volumeId must be a canonical APFS volume ID or begin with the exact deviceId followed by '|'.",
        );
    }
    if let Some(Some(_)) = try_get_property(target, "recoveryIdentity") {
        if is_blank(try_get_string(target, "recoveryIdentity")) {
            return invalid(codes::AMBIGUOUS_TARGET, "Target recoveryIdentity must be null or a nonblank string.");
        }
    }
    match from_node::<crate::messages::ApfsControlTarget>(&JsonNode::Object(target.clone())) {
        Ok(typed) if selected_target::is_well_formed(&typed) => Ok(()),
        Ok(_) => invalid(
            codes::AMBIGUOUS_TARGET,
            "Selected identity requires UUID, container, object, recovery and observation contract together.",
        ),
        Err(_) => invalid(codes::AMBIGUOUS_TARGET, "Malformed selected identity."),
    }
}

// Container-wide commands address a whole APFS container, never one volume: deviceId plus
// containerUuid are required and a volumeId is refused.
fn validate_container_target(target_node: Option<&JsonNode>, has_target: bool) -> V {
    let Some(JsonNode::Object(target)) = target_node.filter(|_| has_target) else {
        return invalid(codes::AMBIGUOUS_TARGET, "Container mount and unmount require an exact deviceId and containerUuid target.");
    };
    check_target_properties(target)?;
    let device_id = try_get_string(target, "deviceId").filter(|d| !is_blank(Some(d)));
    let container_uuid = try_get_string(target, "containerUuid").filter(|c| !is_blank(Some(c)));
    if device_id.is_none() || container_uuid.is_none() {
        return invalid(codes::AMBIGUOUS_TARGET, "Container target must contain nonblank deviceId and containerUuid values.");
    }
    check(
        is_blank(try_get_string(target, "volumeId")),
        codes::AMBIGUOUS_TARGET,
        "Container target must not contain a volumeId; address one volume with mount/unmount/eject instead.",
    )
}

// Device-wide eject addresses a whole physical device: deviceId only.
fn validate_device_target(target_node: Option<&JsonNode>, has_target: bool) -> V {
    let Some(JsonNode::Object(target)) = target_node.filter(|_| has_target) else {
        return invalid(codes::AMBIGUOUS_TARGET, "Device eject requires an exact deviceId target.");
    };
    check_target_properties(target)?;
    if is_blank(try_get_string(target, "deviceId")) {
        return invalid(codes::AMBIGUOUS_TARGET, "Device target must contain a nonblank deviceId value.");
    }
    check(
        is_blank(try_get_string(target, "volumeId")) && is_blank(try_get_string(target, "containerUuid")),
        codes::AMBIGUOUS_TARGET,
        "Device target must not contain a volumeId or containerUuid; address narrower scopes with their own commands.",
    )
}

/// `TryGetProperty`: the first member whose name matches OrdinalIgnoreCase; `Some(None)` is a
/// member whose value is JSON null.
fn try_get_property<'a>(json: &'a JsonObject, name: &str) -> Option<Option<&'a JsonNode>> {
    json.iter().find(|(k, _)| eq_ic(k, name)).map(|(_, v)| if v.is_null() { None } else { Some(v) })
}

/// `TryGetString`: a present, non-null string member.
fn try_get_string<'a>(json: &'a JsonObject, name: &str) -> Option<&'a str> {
    try_get_property(json, name).flatten().and_then(JsonNode::as_str)
}

/// `TryGetOptionalString`: `Ok(None)` when missing or null, `Err` when present but not a string.
fn try_get_optional_string<'a>(json: &'a JsonObject, name: &str) -> std::result::Result<Option<&'a str>, ()> {
    match try_get_property(json, name).flatten() {
        None => Ok(None),
        Some(JsonNode::String(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// A lowercase canonical D-format GUID.
pub fn is_canonical_operation_id(operation_id: Option<&str>) -> bool {
    operation_id.is_some_and(|id| Guid::try_parse_exact_d(id).is_some_and(|g| g.to_d() == id))
}

pub fn is_canonical_command(command: Option<&str>) -> bool {
    matches!(
        command,
        Some(
            commands::REGISTER_IMAGE
                | commands::UNLOCK
                | commands::CHANGE_PASSWORD
                | commands::LOCK
                | commands::MOUNT
                | commands::CONTAINER_MOUNT
                | commands::CONTAINER_UNMOUNT
                | commands::DEVICE_EJECT
                | commands::FIX
                | commands::EJECT
                | commands::QUIT
        )
    )
}

fn is_canonical_mode(mode: Option<&str>) -> bool {
    matches!(mode, Some(modes::READ_ONLY | modes::READ_WRITE))
}

fn is_canonical_state(state: &str) -> bool {
    matches!(state, states::ACCEPTED | states::IN_PROGRESS | states::SUCCEEDED | states::FAILED | states::CANCELLED)
}

fn is_known_code(code: &str) -> bool {
    matches!(
        code,
        codes::OPERATION_SUCCEEDED
            | codes::ALREADY_ACHIEVED
            | codes::INVALID_ARGUMENTS
            | codes::MISSING_VOLUME
            | codes::TIMEOUT
            | codes::BLOCKED_RECOVERY
            | codes::UNSAFE_OWNERSHIP
            | codes::OPERATION_FAILED
            | codes::MALFORMED_MESSAGE
            | codes::UNSUPPORTED_SCHEMA
            | codes::UNSUPPORTED_MESSAGE_TYPE
            | codes::INVALID_OPERATION_ID
            | codes::UNKNOWN_COMMAND
            | codes::AMBIGUOUS_TARGET
            | codes::ELEVATION_FAILED
            | codes::OPERATION_CONFLICT
            | codes::OPERATION_IN_PROGRESS
            | codes::OPERATION_CANCELLED
            | codes::NOT_CANCELLABLE
            | codes::SERVICE_UNAVAILABLE
    )
}

fn is_failure_code(code: &str) -> bool {
    is_known_code(code)
        && !matches!(
            code,
            codes::OPERATION_SUCCEEDED | codes::ALREADY_ACHIEVED | codes::OPERATION_IN_PROGRESS | codes::OPERATION_CANCELLED
        )
}

fn is_target_property(name: &str) -> bool {
    [
        "deviceId",
        "volumeId",
        "recoveryIdentity",
        "volumeUuid",
        "containerUuid",
        "volumeObjectId",
        "observationContract",
        "registeredImage",
        "registeredFusion",
    ]
    .iter()
    .any(|p| eq_ic(p, name))
}

fn is_schema2_type(t: &str) -> bool {
    is_legacy_message_type(t)
        || matches!(
            t,
            message_types::CONTROL_OPERATION_REQUEST
                | message_types::OPERATION_RESULT_QUERY
                | message_types::CANCELLATION_REQUEST
                | message_types::OPERATION_RESULT
        )
}

fn is_legacy_message_type(t: &str) -> bool {
    matches!(
        t,
        message_types::STATUS_CHANGED
            | message_types::QUIT_REQUESTED
            | message_types::SERVICE_STOPPING
            | message_types::EJECT_REQUESTED
            | message_types::REFRESH_REQUESTED
            | message_types::DRIVE_LETTER_PREFERENCE_REQUESTED
            | message_types::INVENTORY_REQUESTED
            | message_types::MOUNT_REQUESTED
            | message_types::FIX_REQUESTED
            | message_types::INVENTORY
            | message_types::ACK
            | message_types::PING
            | message_types::PONG
    )
}
