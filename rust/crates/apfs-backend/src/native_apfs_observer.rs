//! The managed half of the native catalog evidence seam. Observer
//! JSON is consumed opaquely (no APFS byte parsing here): argv construction, fail-closed envelope,
//! relational and metadata validation, and catalog attachment with the provenance cap.
//!
//! - `ProcessObserverRunner` / `IObserverRunner` are `apfs_win::tool_runner` ([`ToolRunner`]),
//!   reached through [`crate::platform::Platform::tools`].
//! - `ResolveNativeObserverPath` / `IsPackagedObserverPath` are `apfs_win::tool_location`.
//! - `BuildFusionObserverArguments` is not ported (Fusion is a product cut); evidence in `fusion`
//!   mode is still validated exactly as 1.0.7 does, since that is part of the observer contract.
//!
//! 1.0.7 record properties can be null where the Rust model reads JSON null as an empty value. Every
//! 1.0.7 `is null` check that would otherwise pass in Rust (a null collection, feature-bit list,
//! volume uuid/name or store partitionId) is made on the raw JSON at the same point, with the
//! same message. A null element inside an array fails the typed parse instead of a later
//! relational check: refused either way, with the malformed-evidence message.

use std::collections::{HashMap, HashSet};

use apfs_json::Value;
use apfs_model::capabilities::{self, ApfsCapabilityDecision, ApfsVolumeCapability};
use apfs_model::models::ApfsVolumeSpaceObservation;
use apfs_model::net::{is_ascii_hex_lower, is_null_or_white_space, parse_canonical_u64};
use apfs_model::topology::{
    self, try_parse_container_id, try_parse_disk_id, try_parse_partition_id, try_parse_volume_id, ApfsContainerRecord,
    ApfsEvidenceSource, ApfsObserverEvidence, ApfsTopologySnapshot, ApfsVolumeRecord,
};

pub use apfs_win::tool_location::{
    is_packaged_observer_path, OBSERVER_EXE_NAME,
};
pub use apfs_win::tool_runner::ToolRunner;

use crate::error::{Error, Result};
use crate::observer_topology_metadata_validation as metadata;

pub const DISCOVERY_PROFILE: &str = "managed-discovery";
pub const UNTRUSTED_OBSERVER_SOURCE_REASON: &str = "untrusted-observer-source";

const PREFIX: &str = "ApfsObserver.exe emitted";
/// Message prefix of every refusal raised while parsing (`ValidateShape` and `ParseEvidence`).
pub const MALFORMED_PREFIX: &str = "ApfsObserver.exe emitted malformed evidence JSON: ";

/// Opaque catalog attachment selected for one legacy discovered volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogAttachment {
    pub volume_object_id: u64,
    pub container_uuid_hex: Option<String>,
    pub catalog_volume_id: String,
    pub decision: ApfsCapabilityDecision,
    pub reasons: Vec<String>,
    pub auto_mount_allowed: bool,
    pub space: Option<ApfsVolumeSpaceObservation>,
}

fn refuse(message: impl AsRef<str>) -> Error {
    Error::invalid_operation(format!("{PREFIX} {}", message.as_ref()))
}

fn blank_argument(parameter: &str) -> Error {
    Error::argument(format!(
        "The value cannot be an empty string or composed entirely of whitespace. (Parameter '{parameter}')"
    ))
}

/// `ApplyObserverProvenanceCap`: decisions derived from override-sourced evidence are capped at
/// Readable (never Writable). Packaged evidence keeps the evaluator decision; non-writable
/// decisions pass through unchanged either way.
pub fn apply_observer_provenance_cap(capability: ApfsVolumeCapability, is_packaged: bool) -> ApfsVolumeCapability {
    if is_packaged || capability.decision != ApfsCapabilityDecision::Writable {
        return capability;
    }
    let mut reasons = Vec::with_capacity(capability.reasons.len() + 1);
    reasons.push(UNTRUSTED_OBSERVER_SOURCE_REASON.to_string());
    reasons.extend(capability.reasons);
    ApfsVolumeCapability { decision: ApfsCapabilityDecision::Readable, reasons, auto_mount_allowed: false }
}

fn is_slug_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

pub fn build_device_slug(device_path: &str) -> Result<String> {
    if is_null_or_white_space(Some(device_path)) {
        return Err(blank_argument("devicePath"));
    }
    let base = match device_path.rfind(['/', '\\']) {
        Some(slash) => &device_path[slash + 1..],
        None => device_path,
    };
    // 1.0.7 maps UTF-16 units; every non-ASCII unit becomes one '-'.
    let slug: String = base
        .encode_utf16()
        .map(|u| match char::from_u32(u32::from(u)) {
            Some(c) if is_slug_char(c) => c,
            _ => '-',
        })
        .collect::<String>()
        .trim_start_matches('-')
        .to_string();
    let valid = !slug.is_empty() && slug.len() <= 128 && slug.chars().all(is_slug_char);
    Ok(if valid { slug } else { "device".to_string() })
}

fn is_raw_physical_device_path(path: &str) -> bool {
    !is_null_or_white_space(Some(path))
        && (apfs_win::ordinal::starts_with_ignore_case(path, r"\\.\PhysicalDrive")
            || apfs_win::ordinal::starts_with_ignore_case(path, r"\\?\PhysicalDrive"))
}

/// `BuildObserverArguments(devicePath, profile, deviceSlug)`: raw physical devices use
/// `--device` (hashScope none); image files use `--image`.
pub fn build_observer_arguments(device_path: &str, profile: &str, device_slug: &str) -> Result<Vec<String>> {
    for (value, name) in [(device_path, "devicePath"), (profile, "profile"), (device_slug, "deviceSlug")] {
        if is_null_or_white_space(Some(value)) {
            return Err(blank_argument(name));
        }
    }
    let source_flag = if is_raw_physical_device_path(device_path) { "--device" } else { "--image" };
    Ok([source_flag, device_path, "--profile", profile, "--mode", "collect", "--device-id", device_slug]
        .map(str::to_string)
        .to_vec())
}

pub fn parse_and_validate_evidence(stdout: &str) -> Result<ApfsObserverEvidence> {
    if is_null_or_white_space(Some(stdout)) {
        return Err(blank_argument("stdout"));
    }
    let malformed = |message: &str| Error::invalid_operation(format!("{MALFORMED_PREFIX}{message}"));
    // ObserverTopologyMetadataValidation.ValidateShape: JsonDocument.Parse, then the shape rules.
    let raw = apfs_json::parse(stdout, &apfs_json::ReadOptions::default()).map_err(|e| malformed(&e.to_string()))?;
    metadata::validate_shape(&raw).map_err(|e| malformed(e.message()))?;
    let evidence = topology::parse_evidence(stdout).map_err(|e| malformed(e.message()))?;

    let envelope_ok = evidence.format == topology::EVIDENCE_FORMAT
        && evidence.version == topology::EVIDENCE_VERSION
        && evidence.observer_id == topology::OBSERVER_ID
        && !evidence.synthetic
        && !is_null_or_white_space(Some(&evidence.mode))
        && !is_null_or_white_space(Some(&evidence.profile))
        && evidence.source.is_some()
        && evidence.secondary_sources.is_some()
        && evidence.topology.is_some();
    if !envelope_ok {
        return Err(refuse("an evidence envelope that failed fail-closed validation."));
    }
    validate_relational_evidence(&evidence, &raw)?;
    Ok(evidence)
}

/// 1.0.7 `property is null`: absent or JSON null.
fn null_member(object: Option<&Value>, name: &str) -> bool {
    matches!(object.and_then(|o| o.get(name)), None | Some(Value::Null))
}

fn raw_items<'a>(topology: Option<&'a Value>, collection: &str) -> &'a [Value] {
    topology.and_then(|t| t.get(collection)).and_then(Value::as_array).unwrap_or(&[])
}

/// `observerVersion` must match `^1\.[0-9]+\.[0-9]+$` (.NET: `$` also matches before a final
/// newline).
fn is_valid_observer_version(version: &str) -> bool {
    let text = version.strip_suffix('\n').unwrap_or(version);
    let Some(rest) = text.strip_prefix("1.") else {
        return false;
    };
    let mut parts = rest.split('.');
    let digits = |p: Option<&str>| p.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    digits(parts.next()) && digits(parts.next()) && parts.next().is_none()
}

/// A9 managed relational validation: full topology consistency, fail-closed. Every failure is an
/// `InvalidOperationException`.
fn validate_relational_evidence(evidence: &ApfsObserverEvidence, raw: &Value) -> Result<()> {
    if is_null_or_white_space(Some(&evidence.observer_version)) || !is_valid_observer_version(&evidence.observer_version) {
        return Err(refuse("evidence with invalid observerVersion."));
    }
    if evidence.mode != "collect" && evidence.mode != "fusion" {
        return Err(refuse(format!("evidence with invalid mode '{}'.", evidence.mode)));
    }
    let raw_topology = raw.get("topology");
    if ["disks", "partitions", "stores", "containers", "volumes", "groups"]
        .iter()
        .any(|collection| null_member(raw_topology, collection))
    {
        return Err(refuse("evidence with missing topology collections."));
    }
    let topology = evidence.topology.as_ref().expect("envelope");
    if topology.disks.is_empty() || topology.stores.is_empty() || topology.containers.is_empty() || topology.volumes.is_empty() {
        return Err(refuse("evidence with empty topology."));
    }
    if evidence.mode == "fusion" && topology.stores.len() < 2 {
        return Err(refuse("fusion mode evidence with fewer than 2 stores."));
    }
    validate_sources(evidence)?;

    require_unique_ids(topology.disks.iter().map(|d| d.id.as_str()), "disk")?;
    require_unique_ids(topology.partitions.iter().map(|p| p.id.as_str()), "partition")?;
    require_unique_ids(topology.stores.iter().map(|s| s.id.as_str()), "store")?;
    require_unique_ids(topology.containers.iter().map(|c| c.id.as_str()), "container")?;
    require_unique_ids(topology.volumes.iter().map(|v| v.id.as_str()), "volume")?;

    let mut disk_ids = HashSet::new();
    for disk in &topology.disks {
        if is_null_or_white_space(Some(&disk.id)) || is_null_or_white_space(Some(&disk.device_identifier)) || disk.size_bytes < 1 {
            return Err(refuse("evidence with invalid disk record."));
        }
        if try_parse_disk_id(Some(&disk.id)).is_none() {
            return Err(refuse(format!("evidence with invalid disk id '{}'.", disk.id)));
        }
        if let Some(uuid) = &disk.uuid {
            if !is_lower_guid_d(uuid) {
                return Err(refuse(format!("evidence with invalid disk uuid '{uuid}'.")));
            }
        }
        disk_ids.insert(disk.id.as_str());
    }

    let mut partition_ids = HashSet::new();
    for partition in &topology.partitions {
        if [&partition.id, &partition.uuid, &partition.disk_id, &partition.type_guid, &partition.usage]
            .iter()
            .any(|field| is_null_or_white_space(Some(field)))
        {
            return Err(refuse("evidence with invalid partition record."));
        }
        if try_parse_partition_id(Some(&partition.id)).is_none() {
            return Err(refuse(format!("evidence with invalid partition id '{}'.", partition.id)));
        }
        if partition.id != format!("apfs-part:{}", partition.uuid) || !is_lower_guid_d(&partition.uuid) {
            return Err(refuse(format!("evidence with mismatched partition uuid '{}'.", partition.uuid)));
        }
        if !is_lower_guid_d(&partition.type_guid) {
            return Err(refuse(format!("evidence with invalid partition typeGuid '{}'.", partition.type_guid)));
        }
        if partition.index < 1 || partition.start_byte < 0 || partition.size_bytes < 1 {
            return Err(refuse("evidence with invalid partition range."));
        }
        if !matches!(partition.usage.as_str(), "apfs" | "other" | "empty") {
            return Err(refuse(format!("evidence with invalid partition usage '{}'.", partition.usage)));
        }
        if !disk_ids.contains(partition.disk_id.as_str()) {
            return Err(refuse(format!("evidence with dangling partition.diskId '{}'.", partition.disk_id)));
        }
        partition_ids.insert(partition.id.as_str());
    }

    let raw_containers = raw_items(raw_topology, "containers");
    let mut container_ids = HashSet::new();
    for (index, container) in topology.containers.iter().enumerate() {
        let raw_container = raw_containers.get(index);
        if is_null_or_white_space(Some(&container.id))
            || is_null_or_white_space(Some(&container.uuid))
            || ["storeIds", "volumeIds", "compatibleFeatureBits", "unknownFeatureBits", "incompatibleFeatureBits"]
                .iter()
                .any(|name| null_member(raw_container, name))
            || is_null_or_white_space(Some(&container.checkpoint_xid))
        {
            return Err(refuse("evidence with invalid container record."));
        }
        let Some(container_hex) = try_parse_container_id(Some(&container.id)) else {
            return Err(refuse(format!("evidence with invalid container id '{}'.", container.id)));
        };
        if !is_hex(&container.uuid, 32) || container_hex != container.uuid {
            return Err(refuse(format!("evidence with invalid container uuid '{}'.", container.uuid)));
        }
        if container.block_size_bytes < 512 {
            return Err(refuse("evidence with invalid container blockSizeBytes."));
        }
        if container.store_ids.is_empty() || container.volume_ids.is_empty() {
            return Err(refuse("evidence with empty container membership."));
        }
        if !are_distinct(&container.store_ids) || !are_distinct(&container.volume_ids) {
            return Err(refuse("evidence with duplicate container membership."));
        }
        if !is_canonical_u64(&container.checkpoint_xid) {
            return Err(refuse(format!("evidence with invalid container checkpointXid '{}'.", container.checkpoint_xid)));
        }
        validate_feature_bits(&container.compatible_feature_bits, "container compatibleFeatureBits")?;
        validate_feature_bits(&container.unknown_feature_bits, "container unknownFeatureBits")?;
        validate_feature_bits(&container.incompatible_feature_bits, "container incompatibleFeatureBits")?;
        if let Some(bits) = &container.readonly_feature_bits {
            validate_feature_bits(bits, "container readonlyFeatureBits")?;
        }
        container_ids.insert(container.id.as_str());
    }

    let raw_volumes = raw_items(raw_topology, "volumes");
    for (index, volume) in topology.volumes.iter().enumerate() {
        let raw_volume = raw_volumes.get(index);
        if is_null_or_white_space(Some(&volume.id))
            || null_member(raw_volume, "uuid")
            || is_null_or_white_space(Some(&volume.object_id))
            || is_null_or_white_space(Some(&volume.container_id))
            || null_member(raw_volume, "name")
            || null_member(raw_volume, "roles")
            || is_null_or_white_space(Some(&volume.case_mode))
            || is_null_or_white_space(Some(&volume.encryption_mode))
            || ["compatibleFeatureBits", "unknownFeatureBits", "incompatibleFeatureBits"]
                .iter()
                .any(|name| null_member(raw_volume, name))
            || is_null_or_white_space(Some(&volume.superblock_block))
            || is_null_or_white_space(Some(&volume.superblock_xid))
        {
            return Err(refuse("evidence with invalid volume record."));
        }
        let Some((volume_hex, volume_oid)) = try_parse_volume_id(Some(&volume.id)) else {
            return Err(refuse(format!("evidence with invalid volume id '{}'.", volume.id)));
        };
        let Some(volume_container_hex) = try_parse_container_id(Some(&volume.container_id)) else {
            return Err(refuse(format!("evidence with invalid volume containerId '{}'.", volume.container_id)));
        };
        if volume_hex != volume_container_hex {
            return Err(refuse(format!("evidence with mismatched volume/container hex '{}'.", volume.id)));
        }
        if !is_canonical_u64(&volume.object_id) || volume_oid.to_string() != volume.object_id || volume_oid == 0 {
            return Err(refuse(format!("evidence with invalid volume objectId '{}'.", volume.object_id)));
        }
        if !volume.uuid.is_empty() && !is_hex(&volume.uuid, 32) {
            return Err(refuse(format!("evidence with invalid volume uuid '{}'.", volume.uuid)));
        }
        if !container_ids.contains(volume.container_id.as_str()) {
            return Err(refuse(format!("evidence with dangling volume.containerId '{}'.", volume.container_id)));
        }
        if volume.roles.is_empty() || !are_distinct(&volume.roles) || volume.roles.iter().any(|r| is_null_or_white_space(Some(r))) {
            return Err(refuse("evidence with invalid volume roles."));
        }
        if volume.role_raw < 0 {
            return Err(refuse("evidence with invalid volume roleRaw."));
        }
        if !matches!(volume.case_mode.as_str(), "sensitive" | "insensitive" | "unknown") {
            return Err(refuse(format!("evidence with invalid volume caseMode '{}'.", volume.case_mode)));
        }
        if !matches!(volume.encryption_mode.as_str(), "none" | "password" | "hardware-bound" | "unknown") {
            return Err(refuse(format!("evidence with invalid volume encryptionMode '{}'.", volume.encryption_mode)));
        }
        if !is_canonical_u64(&volume.superblock_block) || !is_canonical_u64(&volume.superblock_xid) {
            return Err(refuse("evidence with invalid volume superblock fields."));
        }
        validate_feature_bits(&volume.compatible_feature_bits, "volume compatibleFeatureBits")?;
        validate_feature_bits(&volume.unknown_feature_bits, "volume unknownFeatureBits")?;
        validate_feature_bits(&volume.incompatible_feature_bits, "volume incompatibleFeatureBits")?;
        if let Some(bits) = &volume.readonly_feature_bits {
            validate_feature_bits(bits, "volume readonlyFeatureBits")?;
        }
    }

    let raw_stores = raw_items(raw_topology, "stores");
    for (index, store) in topology.stores.iter().enumerate() {
        if is_null_or_white_space(Some(&store.id))
            || is_null_or_white_space(Some(&store.uuid))
            || null_member(raw_stores.get(index), "partitionId")
            || is_null_or_white_space(Some(&store.container_id))
            || store.offset_bytes < 0
            || store.size_bytes < 1
        {
            return Err(refuse("evidence with invalid store record."));
        }
        if !is_hex(&store.uuid, 32) {
            return Err(refuse(format!("evidence with invalid store uuid '{}'.", store.uuid)));
        }
        if !container_ids.contains(store.container_id.as_str()) {
            return Err(refuse(format!("evidence with dangling store.containerId '{}'.", store.container_id)));
        }
        if !store.partition_id.is_empty() && !partition_ids.contains(store.partition_id.as_str()) {
            return Err(refuse(format!("evidence with dangling store.partitionId '{}'.", store.partition_id)));
        }
    }

    // Container.storeIds/volumeIds must exactly match actual members.
    let mut stores_by_container: HashMap<&str, HashSet<&str>> = HashMap::new();
    for store in &topology.stores {
        stores_by_container.entry(store.container_id.as_str()).or_default().insert(store.id.as_str());
    }
    let mut volumes_by_container: HashMap<&str, HashSet<&str>> = HashMap::new();
    for volume in &topology.volumes {
        volumes_by_container.entry(volume.container_id.as_str()).or_default().insert(volume.id.as_str());
    }
    let empty = HashSet::new();
    for container in &topology.containers {
        let declared: HashSet<&str> = container.store_ids.iter().map(String::as_str).collect();
        if &declared != stores_by_container.get(container.id.as_str()).unwrap_or(&empty) {
            return Err(refuse(format!("evidence with mismatched container.storeIds for '{}'.", container.id)));
        }
        let declared: HashSet<&str> = container.volume_ids.iter().map(String::as_str).collect();
        if &declared != volumes_by_container.get(container.id.as_str()).unwrap_or(&empty) {
            return Err(refuse(format!("evidence with mismatched container.volumeIds for '{}'.", container.id)));
        }
    }

    metadata::validate(evidence)
}

fn validate_sources(evidence: &ApfsObserverEvidence) -> Result<()> {
    validate_source(evidence.source.as_ref().expect("envelope"), "source")?;
    for secondary in evidence.secondary_sources.as_ref().expect("envelope") {
        validate_source(secondary, "secondarySources")?;
    }
    Ok(())
}

fn validate_source(source: &ApfsEvidenceSource, location: &str) -> Result<()> {
    if is_null_or_white_space(Some(&source.kind))
        || is_null_or_white_space(Some(&source.path))
        || is_null_or_white_space(Some(&source.hash_scope))
        || source.size_bytes < 1
    {
        return Err(refuse(format!("evidence with invalid {location} record.")));
    }
    if source.kind != "image" && source.kind != "device" {
        return Err(refuse(format!("evidence with invalid {location}.kind '{}'.", source.kind)));
    }
    if source.hash_scope != "full" && source.hash_scope != "none" {
        return Err(refuse(format!("evidence with invalid {location}.hashScope '{}'.", source.hash_scope)));
    }
    if source.hash_scope == "full" {
        if !source.sha256.as_deref().is_some_and(|sha| !is_null_or_white_space(Some(sha)) && is_hex(sha, 64)) {
            return Err(refuse(format!("evidence with invalid {location}.sha256 for full hashScope.")));
        }
    } else if source.sha256.is_some() {
        return Err(refuse(format!("evidence with unexpected {location}.sha256 for none hashScope.")));
    }
    Ok(())
}

fn require_unique_ids<'a>(ids: impl Iterator<Item = &'a str>, what: &str) -> Result<()> {
    let mut seen = HashSet::new();
    for id in ids {
        if is_null_or_white_space(Some(id)) || !seen.insert(id) {
            return Err(refuse(format!("evidence with duplicate or missing {what} id.")));
        }
    }
    Ok(())
}

fn are_distinct(values: &[String]) -> bool {
    let mut seen = HashSet::new();
    values.iter().all(|v| seen.insert(v.as_str()))
}

fn validate_feature_bits(bits: &[String], what: &str) -> Result<()> {
    let mut seen = HashSet::new();
    for bit in bits {
        let bad = || refuse(format!("evidence with invalid {what} entry '{bit}'."));
        if is_null_or_white_space(Some(bit)) || bit.encode_utf16().count() < 3 || !bit.starts_with("0x") || !seen.insert(bit.as_str()) {
            return Err(bad());
        }
        if !bit[2..].chars().all(is_ascii_hex_lower) {
            return Err(bad());
        }
    }
    Ok(())
}

fn is_hex(value: &str, length: usize) -> bool {
    value.len() == length && value.chars().all(is_ascii_hex_lower)
}

/// `IsLowerGuidD`: `Guid.TryParseExact(value, "D")` whose lowercase "D" form is `value` itself.
fn is_lower_guid_d(value: &str) -> bool {
    value.len() == 36
        && value.char_indices().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == '-' } else { is_ascii_hex_lower(c) })
}

fn is_canonical_u64(value: &str) -> bool {
    parse_canonical_u64(value).is_some()
}

/// `ResolveCatalogAttachments(legacyVolumeNames, snapshot, observerEvidencePackaged)`: a
/// single-container single-volume snapshot attaches to the single legacy volume regardless of
/// name; otherwise legacy volumes match observer volumes by exact (ordinal) name, unique or none.
/// Override-sourced evidence is provenance-capped (Writable -> Readable).
pub fn resolve_catalog_attachments(
    legacy_volume_names: &[String],
    snapshot: Option<&ApfsTopologySnapshot>,
    observer_evidence_packaged: bool,
) -> Vec<Option<CatalogAttachment>> {
    let mut attachments = vec![None; legacy_volume_names.len()];
    let Some(snapshot) = snapshot else {
        return attachments;
    };
    if snapshot.containers.len() == 1 && snapshot.volumes.len() == 1 && legacy_volume_names.len() == 1 {
        attachments[0] = try_build_attachment(&snapshot.volumes[0], snapshot, observer_evidence_packaged);
        return attachments;
    }
    for (index, name) in legacy_volume_names.iter().enumerate() {
        let matches: Vec<&ApfsVolumeRecord> = snapshot.volumes.iter().filter(|v| v.name == *name).collect();
        attachments[index] = match matches.as_slice() {
            [only] => try_build_attachment(only, snapshot, observer_evidence_packaged),
            _ => None,
        };
    }
    attachments
}

fn try_build_attachment(volume: &ApfsVolumeRecord, snapshot: &ApfsTopologySnapshot, packaged: bool) -> Option<CatalogAttachment> {
    let object_id = parse_u64_none(&volume.object_id).filter(|oid| *oid != 0)?;
    let container = snapshot.containers.iter().find(|c| c.id == volume.container_id)?;
    let capped = apply_observer_provenance_cap(capabilities::evaluate(volume, container), packaged);
    Some(CatalogAttachment {
        volume_object_id: object_id,
        container_uuid_hex: Some(container.uuid.clone()),
        catalog_volume_id: volume.id.clone(),
        decision: capped.decision,
        reasons: capped.reasons,
        auto_mount_allowed: capped.auto_mount_allowed,
        space: observe_volume_space(container, volume),
    })
}

/// `ulong.TryParse(text, NumberStyles.None, InvariantCulture)`: ASCII digits only, no sign or
/// white space, leading zeros allowed.
fn parse_u64_none(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.bytes().try_fold(0u64, |acc, b| acc.checked_mul(10)?.checked_add(u64::from(b - b'0')))
}

/// `ObserveVolumeSpace(container, volume)`: the volume's row of the container's shared-space
/// projection at the container's checkpoint, or none.
pub fn observe_volume_space(container: &ApfsContainerRecord, volume: &ApfsVolumeRecord) -> Option<ApfsVolumeSpaceObservation> {
    let space = container.shared_space.as_ref()?;
    if space.container_id != container.id || volume.container_id != container.id {
        return None;
    }
    let object_id = parse_u64_none(&volume.object_id)?;
    let xid = parse_u64_none(&container.checkpoint_xid)?;
    if space.checkpoint_xid != xid {
        return None;
    }
    let matches: Vec<_> = space.volumes.iter().filter(|c| c.volume_id == volume.id && c.object_id == object_id).collect();
    match matches.as_slice() {
        [only] => Some(ApfsVolumeSpaceObservation {
            container_id: container.id.clone(),
            checkpoint_xid: xid,
            container_total: space.total,
            container_free: space.free,
            volume: (*only).clone(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
