//! The strict reader of the FsHost-written container status
//! file (frozen contract v1.3 section 7, additive status records).
//!
//! The file is the source of truth; a missing, stale or unparseable file is Unknown and is never
//! reported healthy. [`try_read`] is total: every failure is an Unknown status, never an error.

use std::collections::HashSet;
use std::time::Duration;

use apfs_json::NetDateTime;
use apfs_model::element::{JsonElement, JsonValueKind};

use crate::apfs_container_manifest::normalize_container_uuid;
use crate::dotnet::{parse_u64_none, try_get_i32, try_get_i64, try_get_u64};
use crate::error::{Error, ErrorKind, Result};
use crate::platform::Clock;

/// `ContainerStatusUnknownReasons`.
pub mod unknown_reasons {
    pub const MISSING: &str = "Missing";
    pub const UNREADABLE: &str = "Unreadable";
    pub const STALE: &str = "Stale";
    pub const SCHEMA_VIOLATION: &str = "SchemaViolation";
    pub const CONTAINER_MISMATCH: &str = "ContainerMismatch";
    pub const OWNER_NOT_ALIVE: &str = "OwnerNotAlive";
    pub const OWNER_IDENTITY_MISMATCH: &str = "OwnerIdentityMismatch";
}

/// `ContainerStatusReader.DefaultMaxAge` (30 seconds).
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ContainerVolumeDrainStatus {
    pub dirty_transactions: i32,
    pub in_flight_callbacks: i32,
    pub shutdown_drain: bool,
    pub accepted: u64,
    pub durable: u64,
    pub cleanup: u64,
    pub pending: bool,
}

/// `ContainerVolumeStatus` (the optional members default as in 1.0.7).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct ContainerVolumeStatus {
    pub object_id: u64,
    pub canonical_id: String,
    /// The name it has now, also after a renaming in Explorer.
    pub name: Option<String>,
    pub mounted: bool,
    pub ready: bool,
    pub writable: bool,
    pub recovery_identity: String,
    pub recovery_active: bool,
    pub write_degraded: bool,
    pub recovery_reason: String,
    pub drain: Option<ContainerVolumeDrainStatus>,
    /// The space the volume uses and its limit (0 for none) in bytes, as of now.
    pub space: Option<(u64, u64)>,
}

/// `ContainerMountStatus`. `observed_utc` is the `DateTimeOffset.UtcNow` stamp (offset zero).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainerMountStatus {
    pub container_uuid: String,
    pub owner_pid: i32,
    pub lease_held: bool,
    pub checkpoint_xid: u64,
    pub volumes: Vec<ContainerVolumeStatus>,
    pub is_known: bool,
    pub unknown_reason: Option<String>,
    pub observed_utc: Option<NetDateTime>,
    pub owner_start_file_time_utc: i64,
    pub recovery_required: bool,
    pub recovery_volume_object_id: Option<u64>,
    pub recovery_reason: String,
}

/// Owner liveness and incarnation probes (`Process.GetProcessById` + `HasExited` +
/// `StartTime`), injectable for tests.
pub trait OwnerProbe: Send + Sync {
    /// `IsOwnerAlive(pid)`.
    fn is_alive(&self, pid: i32) -> bool;
    /// `IsOwnerIdentityCurrent(pid, startFileTimeUtc)`.
    fn is_identity_current(&self, pid: i32, expected_start_file_time_utc: i64) -> bool;
}

/// The Win32 probe: `OpenProcess(QUERY_LIMITED | SYNCHRONIZE)`, `WaitForSingleObject(0)` and
/// the `GetProcessTimes` creation FILETIME. Any failure reads as not alive / not current.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemOwnerProbe;

impl SystemOwnerProbe {
    fn open(pid: i32) -> Option<std::os::windows::io::OwnedHandle> {
        if pid <= 0 {
            return None;
        }
        apfs_win::process::open_process(
            apfs_win::process::PROCESS_QUERY_LIMITED_INFORMATION | apfs_win::process::SYNCHRONIZE,
            pid as u32,
        )
    }
}

impl OwnerProbe for SystemOwnerProbe {
    fn is_alive(&self, pid: i32) -> bool {
        use std::os::windows::io::AsHandle;
        let Some(process) = Self::open(pid) else { return false };
        apfs_win::process::try_has_exited(process.as_handle()) == Some(false)
    }

    fn is_identity_current(&self, pid: i32, expected_start_file_time_utc: i64) -> bool {
        use std::os::windows::io::AsHandle;
        if pid <= 0 || expected_start_file_time_utc <= 0 {
            return false;
        }
        let Some(process) = Self::open(pid) else { return false };
        apfs_win::process::try_has_exited(process.as_handle()) == Some(false)
            && apfs_win::process::process_creation_time(process.as_handle()) == Some(expected_start_file_time_utc)
    }
}

/// `ContainerStatusReader.TryRead(path, expectedContainerUuid, maxAge)` with the system clock and
/// process probe.
pub fn try_read(status_file_path: Option<&str>, expected_container_uuid: Option<&str>, max_age: Option<Duration>) -> ContainerMountStatus {
    try_read_with(status_file_path, expected_container_uuid, max_age, &crate::platform::SystemClock, &SystemOwnerProbe)
}

/// [`try_read`] with an injected clock and owner probe.
pub fn try_read_with(
    status_file_path: Option<&str>,
    expected_container_uuid: Option<&str>,
    max_age: Option<Duration>,
    clock: &dyn Clock,
    probe: &dyn OwnerProbe,
) -> ContainerMountStatus {
    let limit = max_age.unwrap_or(DEFAULT_MAX_AGE);
    let now = || NetDateTime::from_filetime_utc(clock.utc_now_file_time());
    let path = match status_file_path {
        Some(path) if !apfs_model::net::is_null_or_white_space(Some(path)) && apfs_win::dotnet::file_exists(path) => path,
        _ => return unknown(expected_container_uuid, unknown_reasons::MISSING, now()),
    };
    let Ok(last_write) = crate::win::last_write_time_utc(path) else {
        return unknown(expected_container_uuid, unknown_reasons::UNREADABLE, now());
    };
    // DateTime.UtcNow - lastWriteUtc > limit, in 100 ns ticks.
    let limit_ticks = i64::try_from(limit.as_nanos() / 100).unwrap_or(i64::MAX);
    if clock.utc_now_file_time().saturating_sub(last_write) > limit_ticks {
        return unknown(expected_container_uuid, unknown_reasons::STALE, now());
    }
    let Ok(text) = crate::win::read_all_text(path) else {
        return unknown(expected_container_uuid, unknown_reasons::UNREADABLE, now());
    };
    let Ok(parsed) = parse(&text) else {
        return unknown(expected_container_uuid, unknown_reasons::SCHEMA_VIOLATION, now());
    };
    if let Some(expected) = expected_container_uuid.filter(|e| !apfs_model::net::is_null_or_white_space(Some(e))) {
        if !apfs_model::net::eq_ignore_case(&parsed.container_uuid, apfs_model::net::trim(expected)) {
            return unknown(expected_container_uuid, unknown_reasons::CONTAINER_MISMATCH, now());
        }
    }
    decide_owner(parsed, probe, now())
}

/// The owner checks of `TryRead` after a successful parse.
pub fn decide_owner(parsed: ContainerMountStatus, probe: &dyn OwnerProbe, observed: NetDateTime) -> ContainerMountStatus {
    if !probe.is_alive(parsed.owner_pid) {
        return ContainerMountStatus {
            is_known: false,
            unknown_reason: Some(unknown_reasons::OWNER_NOT_ALIVE.to_string()),
            observed_utc: Some(observed),
            ..parsed
        };
    }
    if !probe.is_identity_current(parsed.owner_pid, parsed.owner_start_file_time_utc) {
        return ContainerMountStatus {
            is_known: false,
            unknown_reason: Some(unknown_reasons::OWNER_IDENTITY_MISMATCH.to_string()),
            observed_utc: Some(observed),
            ..parsed
        };
    }
    ContainerMountStatus { observed_utc: Some(observed), ..parsed }
}

fn unknown(container_uuid: Option<&str>, reason: &str, observed: NetDateTime) -> ContainerMountStatus {
    let normalized = match container_uuid {
        Some(uuid) if !apfs_model::net::is_null_or_white_space(Some(uuid)) => {
            normalize_container_uuid(Some(uuid)).unwrap_or_default()
        }
        _ => String::new(),
    };
    ContainerMountStatus {
        container_uuid: normalized,
        owner_pid: 0,
        lease_held: false,
        checkpoint_xid: 0,
        volumes: Vec::new(),
        is_known: false,
        unknown_reason: Some(reason.to_string()),
        observed_utc: Some(observed),
        owner_start_file_time_utc: 0,
        recovery_required: false,
        recovery_volume_object_id: None,
        recovery_reason: String::new(),
    }
}

fn schema(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::ContainerManifest, message)
}

fn property<'a>(element: &'a JsonElement, name: &str) -> Result<Option<&'a JsonElement>> {
    element.try_get_property(name).map_err(|error| Error::invalid_operation(error.to_string()))
}

fn has_property(element: &JsonElement, name: &str) -> Result<bool> {
    Ok(property(element, name)?.is_some())
}

fn required_string(element: &JsonElement, name: &str) -> Result<String> {
    match property(element, name)? {
        Some(value) if value.kind() == JsonValueKind::String => {
            let text = value.get_string().ok().flatten().unwrap_or("");
            if apfs_model::net::is_null_or_white_space(Some(text)) {
                Err(schema(format!("Container status '{name}' must be a nonempty string.")))
            } else {
                Ok(text.to_string())
            }
        }
        _ => Err(schema(format!("Container status '{name}' must be a nonempty string."))),
    }
}

fn optional_string(element: &JsonElement, name: &str) -> Result<Option<String>> {
    match property(element, name)? {
        None => Ok(None),
        Some(value) => match value.kind() {
            JsonValueKind::String => Ok(value.get_string().ok().flatten().map(str::to_string)),
            JsonValueKind::Null => Ok(None),
            _ => Err(schema(format!("Container status '{name}' must be a string."))),
        },
    }
}

fn required_string_allow_empty(element: &JsonElement, name: &str) -> Result<String> {
    match property(element, name)? {
        Some(value) if value.kind() == JsonValueKind::String => {
            Ok(value.get_string().ok().flatten().unwrap_or("").to_string())
        }
        _ => Err(schema(format!("Container status '{name}' must be a string."))),
    }
}

fn required_i32(element: &JsonElement, name: &str) -> Result<i32> {
    property(element, name)?
        .and_then(try_get_i32)
        .ok_or_else(|| schema(format!("Container status '{name}' must be an integer.")))
}

fn required_i64(element: &JsonElement, name: &str) -> Result<i64> {
    property(element, name)?
        .and_then(try_get_i64)
        .ok_or_else(|| schema(format!("Container status '{name}' must be an integer.")))
}

/// A JSON number (`TryGetUInt64`) or a `NumberStyles.None` decimal string.
fn flexible_u64(value: &JsonElement) -> Option<u64> {
    if let Some(number) = try_get_u64(value) {
        return Some(number);
    }
    if value.kind() == JsonValueKind::String {
        return value.get_string().ok().flatten().and_then(parse_u64_none);
    }
    None
}

fn required_u64_flexible(element: &JsonElement, name: &str) -> Result<u64> {
    let Some(value) = property(element, name)? else {
        return Err(schema(format!("Container status '{name}' is missing.")));
    };
    flexible_u64(value).ok_or_else(|| schema(format!("Container status '{name}' must be a u64 number or decimal string.")))
}

fn optional_u64_flexible(element: &JsonElement, name: &str) -> Result<Option<u64>> {
    let Some(value) = property(element, name)? else {
        return Err(schema(format!("Container status '{name}' is missing.")));
    };
    if value.kind() == JsonValueKind::Null {
        return Ok(None);
    }
    flexible_u64(value)
        .map(Some)
        .ok_or_else(|| schema(format!("Container status '{name}' must be null or a u64 number or decimal string.")))
}

fn required_bool(element: &JsonElement, name: &str) -> Result<bool> {
    match property(element, name)? {
        Some(value) if matches!(value.kind(), JsonValueKind::True | JsonValueKind::False) => {
            Ok(value.kind() == JsonValueKind::True)
        }
        _ => Err(schema(format!("Container status '{name}' must be a boolean."))),
    }
}

const DRAIN_FIELDS: [&str; 13] = [
    "dirtyTransactionCount",
    "inFlightMutationCallbacks",
    "closeCommitDeferred",
    "deferredCommitRequested",
    "deferredCommitInFlight",
    "shutdownDrainActive",
    "walAcceptedSequence",
    "walApfsDurableSequence",
    "walCleanupSequence",
    "walRecoveryStateValid",
    "payloadSpoolDirtyRangeCount",
    "payloadSpoolIndexDirty",
    "payloadSpoolRecoveryRequired",
];

/// `ReadDrain`: all thirteen durability fields or none.
fn read_drain(element: &JsonElement) -> Result<Option<ContainerVolumeDrainStatus>> {
    let mut count = 0;
    for field in DRAIN_FIELDS {
        if has_property(element, field)? {
            count += 1;
        }
    }
    if count == 0 {
        return Ok(None);
    }
    if count != DRAIN_FIELDS.len() {
        return Err(schema("Incomplete container child durability status."));
    }
    let dirty = required_i32(element, "dirtyTransactionCount")?;
    let callbacks = required_i32(element, "inFlightMutationCallbacks")?;
    let accepted = required_u64_flexible(element, "walAcceptedSequence")?;
    let durable = required_u64_flexible(element, "walApfsDurableSequence")?;
    let cleanup = required_u64_flexible(element, "walCleanupSequence")?;
    if dirty < 0 || callbacks < 0 || cleanup > durable || durable > accepted {
        return Err(schema("Invalid container child durability watermarks."));
    }
    let shutdown = required_bool(element, "shutdownDrainActive")?;
    // 1.0.7 `||` short-circuits: later fields are only validated while nothing is pending yet.
    let pending = !required_bool(element, "walRecoveryStateValid")?
        || dirty > 0
        || callbacks > 0
        || shutdown
        || cleanup < accepted
        || required_bool(element, "closeCommitDeferred")?
        || required_bool(element, "deferredCommitRequested")?
        || required_bool(element, "deferredCommitInFlight")?
        || required_u64_flexible(element, "payloadSpoolDirtyRangeCount")? > 0
        || required_bool(element, "payloadSpoolIndexDirty")?
        || required_bool(element, "payloadSpoolRecoveryRequired")?;
    Ok(Some(ContainerVolumeDrainStatus {
        dirty_transactions: dirty,
        in_flight_callbacks: callbacks,
        shutdown_drain: shutdown,
        accepted,
        durable,
        cleanup,
        pending,
    }))
}

/// `ContainerStatusReader.Parse(text)`: the strict schema. Any error is a schema violation.
pub fn parse(text: &str) -> Result<ContainerMountStatus> {
    let root = JsonElement::parse(text).map_err(|error| Error::json(error.0))?;
    if root.kind() != JsonValueKind::Object {
        return Err(schema("Container status root is not an object."));
    }
    let container_uuid = normalize_container_uuid(Some(&required_string(&root, "containerUuid")?))?;
    let owner_pid = required_i32(&root, "ownerPid")?;
    if owner_pid <= 0 {
        return Err(schema("Container status ownerPid must be positive."));
    }
    let owner_start_file_time_utc = required_i64(&root, "ownerStartFileTimeUtc")?;
    if owner_start_file_time_utc <= 0 {
        return Err(schema("Container status ownerStartFileTimeUtc must be positive."));
    }
    let lease_held = match property(&root, "leaseHeld")? {
        Some(value) if matches!(value.kind(), JsonValueKind::True | JsonValueKind::False) => {
            value.kind() == JsonValueKind::True
        }
        _ => return Err(schema("Container status leaseHeld must be a boolean.")),
    };
    let checkpoint_xid = required_u64_flexible(&root, "checkpointXid")?;
    let recovery_required = required_bool(&root, "recoveryRequired")?;
    let recovery_volume_object_id = optional_u64_flexible(&root, "recoveryVolumeObjectId")?;
    let recovery_reason = required_string_allow_empty(&root, "recoveryReason")?;
    if !recovery_required && (recovery_volume_object_id.is_some() || !recovery_reason.is_empty()) {
        return Err(schema("Container status carries recovery detail while recoveryRequired is false."));
    }
    if recovery_required && apfs_model::net::is_null_or_white_space(Some(&recovery_reason)) {
        return Err(schema("Container status recoveryReason is required while recoveryRequired is true."));
    }
    let volumes_element = match property(&root, "volumes")? {
        Some(value) if value.kind() == JsonValueKind::Array => value,
        _ => return Err(schema("Container status volumes must be an array.")),
    };

    let mut volumes = Vec::new();
    let mut seen_object_ids = HashSet::new();
    for element in volumes_element.array().unwrap_or_default() {
        if element.kind() != JsonValueKind::Object {
            return Err(schema("Container status volume entry is not an object."));
        }
        let object_id = required_u64_flexible(element, "objectId")?;
        let canonical_id = required_string(element, "canonicalId")?;
        let mounted = required_bool(element, "mounted")?;
        let ready = required_bool(element, "ready")?;
        let writable = required_bool(element, "writable")?;
        let volume_recovery_active = required_bool(element, "recoveryActive")?;
        let write_degraded = required_bool(element, "writeDegraded")?;
        let volume_recovery_reason = required_string_allow_empty(element, "recoveryReason")?;
        if object_id == 0
            || !seen_object_ids.insert(object_id)
            || !apfs_model::net::eq_ignore_case(&canonical_id, &format!("apfs-vol:{container_uuid}:{object_id}"))
            || (ready && !mounted)
            || (writable && (!ready || !mounted || volume_recovery_active || write_degraded || recovery_required))
            || (volume_recovery_active && apfs_model::net::is_null_or_white_space(Some(&volume_recovery_reason)))
        {
            return Err(schema("Container status volume state is inconsistent."));
        }
        let recovery_identity = optional_string(element, "recoveryIdentity")?.unwrap_or_default();
        let drain = read_drain(element)?;
        let figure = |name| if has_property(element, name)? { optional_u64_flexible(element, name) } else { Ok(None) };
        let space = figure("allocatedBytes")?.zip(figure("quotaBytes")?);
        volumes.push(ContainerVolumeStatus {
            object_id,
            canonical_id,
            name: optional_string(element, "volumeLabel")?.filter(|name| !name.is_empty()),
            mounted,
            ready,
            writable,
            recovery_identity,
            recovery_active: volume_recovery_active,
            write_degraded,
            recovery_reason: volume_recovery_reason,
            drain,
            space,
        });
    }

    Ok(ContainerMountStatus {
        container_uuid,
        owner_pid,
        lease_held,
        checkpoint_xid,
        volumes,
        is_known: true,
        unknown_reason: None,
        observed_utc: None,
        owner_start_file_time_utc,
        recovery_required,
        recovery_volume_object_id,
        recovery_reason,
    })
}

#[cfg(test)]
mod tests;
