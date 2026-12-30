//! Observer evidence records, the
//! canonical managed identity grammar and the legacy `device|volumeName` translation.
//!
//! The app takes the JSON of ApfsObserver as it is and never parses APFS bytes.

use crate::admission::same_uuid;
use crate::error::{Error, Result};
use crate::net::{eq_ignore_case, is_ascii_hex_lower, is_null_or_white_space, parse_canonical_u64, Guid};
use crate::wire::{required_nullable, u64_string};
use serde::{Deserialize, Serialize, Serializer};
use std::cell::Cell;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsDiskRecord {
    #[serde(rename = "id", default, deserialize_with = "crate::wire::null_as_default")]
    pub id: String,
    #[serde(rename = "deviceIdentifier", default, deserialize_with = "crate::wire::null_as_default")]
    pub device_identifier: String,
    #[serde(rename = "uuid")]
    pub uuid: Option<String>,
    #[serde(rename = "sizeBytes", default)]
    pub size_bytes: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsPartitionRecord {
    #[serde(rename = "id", default, deserialize_with = "crate::wire::null_as_default")]
    pub id: String,
    #[serde(rename = "uuid", default, deserialize_with = "crate::wire::null_as_default")]
    pub uuid: String,
    #[serde(rename = "diskId", default, deserialize_with = "crate::wire::null_as_default")]
    pub disk_id: String,
    #[serde(rename = "index", default)]
    pub index: i32,
    #[serde(rename = "startByte", default)]
    pub start_byte: i64,
    #[serde(rename = "sizeBytes", default)]
    pub size_bytes: i64,
    #[serde(rename = "typeGuid", default, deserialize_with = "crate::wire::null_as_default")]
    pub type_guid: String,
    #[serde(rename = "usage", default, deserialize_with = "crate::wire::null_as_default")]
    pub usage: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsStoreRecord {
    #[serde(rename = "id", default, deserialize_with = "crate::wire::null_as_default")]
    pub id: String,
    #[serde(rename = "uuid", default, deserialize_with = "crate::wire::null_as_default")]
    pub uuid: String,
    #[serde(rename = "partitionId", default, deserialize_with = "crate::wire::null_as_default")]
    pub partition_id: String,
    #[serde(rename = "containerId", default, deserialize_with = "crate::wire::null_as_default")]
    pub container_id: String,
    #[serde(rename = "offsetBytes", default)]
    pub offset_bytes: i64,
    #[serde(rename = "sizeBytes", default)]
    pub size_bytes: i64,
    #[serde(rename = "blockSizeBytes", default, skip_serializing_if = "Option::is_none")]
    pub block_size_bytes: Option<i64>,
    #[serde(rename = "totalBlocks", default, skip_serializing_if = "Option::is_none")]
    pub total_blocks: Option<u64>,
    #[serde(rename = "diskId", default, skip_serializing_if = "Option::is_none")]
    pub disk_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsContainerRecord {
    #[serde(rename = "id", default, deserialize_with = "crate::wire::null_as_default")]
    pub id: String,
    #[serde(rename = "uuid", default, deserialize_with = "crate::wire::null_as_default")]
    pub uuid: String,
    #[serde(rename = "blockSizeBytes", default)]
    pub block_size_bytes: i64,
    #[serde(rename = "storeIds", default, deserialize_with = "crate::wire::null_as_default")]
    pub store_ids: Vec<String>,
    #[serde(rename = "volumeIds", default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_ids: Vec<String>,
    #[serde(rename = "fusion", default)]
    pub fusion: bool,
    #[serde(rename = "checkpointXid", default, deserialize_with = "crate::wire::null_as_default")]
    pub checkpoint_xid: String,
    #[serde(rename = "compatibleFeatureBits", default, deserialize_with = "crate::wire::null_as_default")]
    pub compatible_feature_bits: Vec<String>,
    #[serde(rename = "unknownFeatureBits", default, deserialize_with = "crate::wire::null_as_default")]
    pub unknown_feature_bits: Vec<String>,
    #[serde(rename = "incompatibleFeatureBits", default, deserialize_with = "crate::wire::null_as_default")]
    pub incompatible_feature_bits: Vec<String>,
    #[serde(rename = "readonlyFeatureBits", default)]
    pub readonly_feature_bits: Option<Vec<String>>,
    #[serde(rename = "sharedSpace", default, skip_serializing_if = "omit_extension")]
    pub shared_space: Option<ApfsSharedSpaceProjection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsVolumeRecord {
    #[serde(rename = "id", default, deserialize_with = "crate::wire::null_as_default")]
    pub id: String,
    #[serde(rename = "uuid", default, deserialize_with = "crate::wire::null_as_default")]
    pub uuid: String,
    #[serde(rename = "objectId", default, deserialize_with = "crate::wire::null_as_default")]
    pub object_id: String,
    #[serde(rename = "containerId", default, deserialize_with = "crate::wire::null_as_default")]
    pub container_id: String,
    #[serde(rename = "name", default, deserialize_with = "crate::wire::null_as_default")]
    pub name: String,
    #[serde(rename = "nameUtf8Valid", default)]
    pub name_utf8_valid: bool,
    #[serde(rename = "roles", default, deserialize_with = "crate::wire::null_as_default")]
    pub roles: Vec<String>,
    #[serde(rename = "roleRaw", default)]
    pub role_raw: i64,
    #[serde(rename = "groupId")]
    pub group_id: Option<String>,
    #[serde(rename = "caseMode", default, deserialize_with = "crate::wire::null_as_default")]
    pub case_mode: String,
    #[serde(rename = "encryptionMode", default, deserialize_with = "crate::wire::null_as_default")]
    pub encryption_mode: String,
    #[serde(rename = "locked", default)]
    pub locked: bool,
    #[serde(rename = "compatibleFeatureBits", default, deserialize_with = "crate::wire::null_as_default")]
    pub compatible_feature_bits: Vec<String>,
    #[serde(rename = "unknownFeatureBits", default, deserialize_with = "crate::wire::null_as_default")]
    pub unknown_feature_bits: Vec<String>,
    #[serde(rename = "incompatibleFeatureBits", default, deserialize_with = "crate::wire::null_as_default")]
    pub incompatible_feature_bits: Vec<String>,
    #[serde(rename = "superblockBlock", default, deserialize_with = "crate::wire::null_as_default")]
    pub superblock_block: String,
    #[serde(rename = "superblockXid", default, deserialize_with = "crate::wire::null_as_default")]
    pub superblock_xid: String,
    #[serde(rename = "readonlyFeatureBits", default)]
    pub readonly_feature_bits: Option<Vec<String>>,
    #[serde(rename = "roleName", default, skip_serializing_if = "omit_extension")]
    pub role_name: Option<String>,
    #[serde(rename = "groupUuid", default, skip_serializing_if = "omit_extension")]
    pub group_uuid: Option<String>,
    #[serde(rename = "groupMetadataValid", default, skip_serializing_if = "omit_extension")]
    pub group_metadata_valid: Option<bool>,
    #[serde(rename = "groupAssociationStatus", default, skip_serializing_if = "omit_extension")]
    pub group_association_status: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsGroupRecord {
    #[serde(rename = "id", default, deserialize_with = "crate::wire::null_as_default")]
    pub id: String,
    #[serde(rename = "uuid", default, deserialize_with = "crate::wire::null_as_default")]
    pub uuid: String,
    #[serde(rename = "volumeIds", default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_ids: Vec<String>,
    #[serde(rename = "containerId", default, skip_serializing_if = "omit_extension")]
    pub container_id: Option<String>,
    #[serde(rename = "associationStatus", default, skip_serializing_if = "omit_extension")]
    pub association_status: Option<String>,
    #[serde(rename = "systemVolumeId", default, skip_serializing_if = "omit_extension")]
    pub system_volume_id: Option<String>,
    #[serde(rename = "dataVolumeId", default, skip_serializing_if = "omit_extension")]
    pub data_volume_id: Option<String>,
}

/// One checkpoint observation shared by all consumers. Null projection means unknown; within a
/// known projection null reserve/quota means unset. Availability is not allocation admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ApfsSpaceAmount {
    #[serde(rename = "blocks", with = "u64_string")]
    pub blocks: u64,
    #[serde(rename = "bytes", with = "u64_string")]
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ApfsVolumeSpaceProjection {
    #[serde(rename = "volumeId")]
    pub volume_id: String,
    #[serde(rename = "objectId", with = "u64_string")]
    pub object_id: u64,
    #[serde(rename = "allocated")]
    pub allocated: ApfsSpaceAmount,
    #[serde(rename = "reserve", deserialize_with = "required_nullable")]
    pub reserve: Option<ApfsSpaceAmount>,
    #[serde(rename = "quota", deserialize_with = "required_nullable")]
    pub quota: Option<ApfsSpaceAmount>,
    #[serde(rename = "siblingReserveRemaining")]
    pub sibling_reserve_remaining: ApfsSpaceAmount,
    #[serde(rename = "available")]
    pub available: ApfsSpaceAmount,
    #[serde(rename = "snapshot", deserialize_with = "required_nullable")]
    pub snapshot: Option<ApfsSpaceAmount>,
    #[serde(rename = "purgeable", deserialize_with = "required_nullable")]
    pub purgeable: Option<ApfsSpaceAmount>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApfsSharedSpaceProjection {
    #[serde(rename = "containerId")]
    pub container_id: String,
    #[serde(rename = "checkpointXid", with = "u64_string")]
    pub checkpoint_xid: u64,
    #[serde(rename = "allocationUnitBytes")]
    pub allocation_unit_bytes: u32,
    #[serde(rename = "total")]
    pub total: ApfsSpaceAmount,
    #[serde(rename = "free")]
    pub free: ApfsSpaceAmount,
    #[serde(rename = "used")]
    pub used: ApfsSpaceAmount,
    #[serde(rename = "volumes")]
    pub volumes: Vec<ApfsVolumeSpaceProjection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ApfsTopologySnapshot {
    #[serde(rename = "disks", default, deserialize_with = "crate::wire::null_as_default")]
    pub disks: Vec<ApfsDiskRecord>,
    #[serde(rename = "partitions", default, deserialize_with = "crate::wire::null_as_default")]
    pub partitions: Vec<ApfsPartitionRecord>,
    #[serde(rename = "stores", default, deserialize_with = "crate::wire::null_as_default")]
    pub stores: Vec<ApfsStoreRecord>,
    #[serde(rename = "containers", default, deserialize_with = "crate::wire::null_as_default")]
    pub containers: Vec<ApfsContainerRecord>,
    #[serde(rename = "volumes", default, deserialize_with = "crate::wire::null_as_default")]
    pub volumes: Vec<ApfsVolumeRecord>,
    #[serde(rename = "groups", default, deserialize_with = "crate::wire::null_as_default")]
    pub groups: Vec<ApfsGroupRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApfsEvidenceSource {
    #[serde(rename = "kind", default, deserialize_with = "crate::wire::null_as_default")]
    pub kind: String,
    #[serde(rename = "path", default, deserialize_with = "crate::wire::null_as_default")]
    pub path: String,
    #[serde(rename = "sizeBytes", default)]
    pub size_bytes: i64,
    #[serde(rename = "hashScope", default, deserialize_with = "crate::wire::null_as_default")]
    pub hash_scope: String,
    #[serde(rename = "sha256")]
    pub sha256: Option<String>,
}

/// Observer evidence. Serialization follows `ApfsObserverEvidenceJsonConverter`: the extension
/// members (`topologyMetadataVersion`, container `sharedSpace`, volume group/role metadata and
/// group association metadata) are written only when `topologyMetadataVersion` has a value.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ApfsObserverEvidence {
    #[serde(rename = "format", default, deserialize_with = "crate::wire::null_as_default")]
    pub format: String,
    #[serde(rename = "version", default)]
    pub version: i32,
    #[serde(rename = "observerId", default, deserialize_with = "crate::wire::null_as_default")]
    pub observer_id: String,
    #[serde(rename = "observerVersion", default, deserialize_with = "crate::wire::null_as_default")]
    pub observer_version: String,
    #[serde(rename = "mode", default, deserialize_with = "crate::wire::null_as_default")]
    pub mode: String,
    #[serde(rename = "profile", default, deserialize_with = "crate::wire::null_as_default")]
    pub profile: String,
    #[serde(rename = "synthetic", default)]
    pub synthetic: bool,
    /// Null when absent or JSON null; the envelope validator refuses that (1.0.7 `Source is null`).
    #[serde(rename = "source", default)]
    pub source: Option<ApfsEvidenceSource>,
    /// Null when absent or JSON null; the envelope validator refuses that (1.0.7 `Topology is null`).
    #[serde(rename = "topology", default)]
    pub topology: Option<ApfsTopologySnapshot>,
    #[serde(rename = "secondarySources", default)]
    pub secondary_sources: Option<Vec<ApfsEvidenceSource>>,
    #[serde(rename = "topologyMetadataVersion", default)]
    pub topology_metadata_version: Option<i32>,
}

thread_local! {
    static WRITE_EXTENSIONS: Cell<bool> = const { Cell::new(true) };
}

fn omit_extension<T>(_: &T) -> bool {
    !WRITE_EXTENSIONS.with(Cell::get)
}

struct ExtensionScope(bool);

impl ExtensionScope {
    fn enter(write: bool) -> Self {
        ExtensionScope(WRITE_EXTENSIONS.with(|c| c.replace(write)))
    }
}

impl Drop for ExtensionScope {
    fn drop(&mut self) {
        let previous = self.0;
        WRITE_EXTENSIONS.with(|c| c.set(previous));
    }
}

#[derive(Serialize)]
struct EvidenceWire<'a> {
    format: &'a str,
    version: i32,
    #[serde(rename = "observerId")]
    observer_id: &'a str,
    #[serde(rename = "observerVersion")]
    observer_version: &'a str,
    mode: &'a str,
    profile: &'a str,
    synthetic: bool,
    source: &'a Option<ApfsEvidenceSource>,
    topology: &'a Option<ApfsTopologySnapshot>,
    #[serde(rename = "secondarySources")]
    secondary_sources: &'a Option<Vec<ApfsEvidenceSource>>,
    #[serde(rename = "topologyMetadataVersion", skip_serializing_if = "omit_extension")]
    topology_metadata_version: &'a Option<i32>,
}

impl Serialize for ApfsObserverEvidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let _scope = ExtensionScope::enter(self.topology_metadata_version.is_some());
        EvidenceWire {
            format: &self.format,
            version: self.version,
            observer_id: &self.observer_id,
            observer_version: &self.observer_version,
            mode: &self.mode,
            profile: &self.profile,
            synthetic: self.synthetic,
            source: &self.source,
            topology: &self.topology,
            secondary_sources: &self.secondary_sources,
            topology_metadata_version: &self.topology_metadata_version,
        }
        .serialize(serializer)
    }
}

pub const EVIDENCE_FORMAT: &str = "apfs-access-raw-evidence";
pub const EVIDENCE_VERSION: i32 = 1;
pub const TOPOLOGY_METADATA_VERSION: i32 = 1;
pub const OBSERVER_ID: &str = "apfs-access-owned-raw-observer";

/// `ApfsTopology.ParseEvidence`: case-sensitive member names, no comments or trailing commas.
pub fn parse_evidence(json: &str) -> Result<ApfsObserverEvidence> {
    if is_null_or_white_space(Some(json)) {
        return Err(Error::argument(
            "The value cannot be an empty string or composed entirely of whitespace. (Parameter 'json')",
        ));
    }
    let options = apfs_json::ReadOptions::default();
    let value = apfs_json::parse(json, &options).map_err(|e| Error::Json(e.to_string()))?;
    if matches!(value, apfs_json::Value::Null) {
        return Err(Error::Json("Observer evidence JSON deserialized to null.".into()));
    }
    apfs_json::from_value(&value, &options).map_err(|e| Error::Json(e.to_string()))
}

// ---- Canonical ID builders / validators (freeze section 3) ----

pub fn build_disk_id(slug: &str) -> Result<String> {
    if !is_valid_slug(Some(slug)) {
        return Err(Error::argument(
            "Disk slug must be a nonempty [A-Za-z0-9_.\\-] token. (Parameter 'slug')",
        ));
    }
    Ok(format!("apfs-disk:{slug}"))
}

pub fn try_parse_disk_id(id: Option<&str>) -> Option<String> {
    let tail = strip_prefix(id, "apfs-disk:")?;
    is_valid_slug(Some(tail)).then(|| tail.to_string())
}

pub fn try_parse_partition_id(id: Option<&str>) -> Option<Guid> {
    is_lowercase_guid_d(strip_prefix(id, "apfs-part:")?)
}

pub fn build_container_id(container_hex32: &str) -> Result<String> {
    if !is_hex32(Some(container_hex32)) {
        return Err(Error::argument(
            "Container hex32 must be 32 lowercase hex chars. (Parameter 'containerHex32')",
        ));
    }
    Ok(format!("apfs-container:{container_hex32}"))
}

pub fn try_parse_container_id(id: Option<&str>) -> Option<String> {
    let tail = strip_prefix(id, "apfs-container:")?;
    is_hex32(Some(tail)).then(|| tail.to_string())
}

/// Container-membership match shared by service, worker and CLI surfaces. Accepts the canonical
/// `apfs-container:hex32` shape, bare hex32/Guid text and case variants; it only compares
/// spellings, never admits a container by itself.
pub fn matches_container_uuid(requested: Option<&str>, member: Option<&str>) -> bool {
    let (Some(requested), Some(member)) = (requested, member) else {
        return false;
    };
    if is_null_or_white_space(Some(requested)) || is_null_or_white_space(Some(member)) {
        return false;
    }
    let normalized = canonicalize_container_uuid(requested);
    let candidate = crate::net::trim(member);
    eq_ignore_case(&normalized, candidate) || same_uuid(Some(&normalized), Some(candidate))
}

pub fn canonicalize_container_uuid(value: &str) -> String {
    let trimmed = crate::net::trim(value);
    try_parse_container_id(Some(trimmed)).unwrap_or_else(|| trimmed.to_string())
}

pub fn build_volume_id(container_hex32: &str, object_id: u64) -> Result<String> {
    if !is_hex32(Some(container_hex32)) {
        return Err(Error::argument(
            "Container hex32 must be 32 lowercase hex chars. (Parameter 'containerHex32')",
        ));
    }
    Ok(format!("apfs-vol:{container_hex32}:{object_id}"))
}

/// `TryParseVolumeId`: `Some((containerHex32, objectId))`.
pub fn try_parse_volume_id(id: Option<&str>) -> Option<(String, u64)> {
    let tail = strip_prefix(id, "apfs-vol:")?;
    // LastIndexOf(':') must be at UTF-16 index >= 32; hex32 is ASCII so byte and unit
    // indices agree whenever the prefix could be valid.
    let separator = tail.rfind(':')?;
    if crate::net::utf16_len(&tail[..separator]) < 32 {
        return None;
    }
    let hex = &tail[..separator];
    let oid = &tail[separator + 1..];
    if !is_hex32(Some(hex)) {
        return None;
    }
    let parsed = parse_canonical_u64(oid)?;
    Some((hex.to_string(), parsed))
}

pub fn try_parse_group_id(id: Option<&str>) -> Option<String> {
    let tail = strip_prefix(id, "apfs-group:")?;
    is_hex32(Some(tail)).then(|| tail.to_string())
}

// ---- Legacy device|volumeName <-> typed lookup ----

// ---- Private helpers ----

fn strip_prefix<'a>(id: Option<&'a str>, prefix: &str) -> Option<&'a str> {
    let id = id?;
    if id.is_empty() {
        return None;
    }
    id.strip_prefix(prefix)
}

fn is_valid_slug(slug: Option<&str>) -> bool {
    if is_null_or_white_space(slug) {
        return false;
    }
    slug.unwrap_or_default()
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

pub(crate) fn is_hex32(value: Option<&str>) -> bool {
    matches!(value, Some(v) if v.len() == 32 && v.chars().all(is_ascii_hex_lower))
}

fn is_lowercase_guid_d(value: &str) -> Option<Guid> {
    let guid = Guid::try_parse_exact_d(value)?;
    (guid.to_d() == value).then_some(guid)
}
