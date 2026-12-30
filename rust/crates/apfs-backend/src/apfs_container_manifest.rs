//! The protected JSON session manifest for one APFS container
//! (frozen contract v1.3 section 7, managed side).
//!
//! FsHost launches one process per container with `--container-manifest <file>`. Managed owns
//! the byte-identical checksum, the collision checks, and a write self-verify step that fails
//! closed on any mismatch.

use std::collections::HashSet;
use std::io::{Read, Write};

use apfs_json::Layout;
use apfs_model::element::{JsonElement, JsonValueKind};
use apfs_win::dotnet::{get_full_path, get_path_root, is_path_fully_qualified};
use serde::Serialize;

use crate::dotnet::try_get_u64;
use crate::error::{Error, ErrorKind, Result};
use crate::win;

pub const MANIFEST_FORMAT: &str = "apfs-access-container-manifest";
const CHECKSUM_DOMAIN: &str = "manifest-check-v1";
const CHECKSUM_DOMAIN_V2: &str = "manifest-check-v2";

pub const CONTAINER_UUID_REQUIRED: &str = "Container UUID is required for a container manifest.";
pub const DEVICE_PATH_REQUIRED: &str = "Device path is required for a container manifest.";
pub const AT_LEAST_ONE_VOLUME: &str = "A container manifest requires at least one volume.";
pub const OBJECT_IDS_NONZERO: &str = "Manifest volume object IDs must be nonzero.";
pub const DORMANT_MEMBER_RULE: &str =
    "Dormant census members require admitted recovery write access and no mount target.";
pub const PREPARE_DIRECTORY_FAILED: &str = "Unable to prepare the D:-rooted container manifest directory.";
pub const RESOLVE_DIRECTORY_FAILED: &str = "Unable to resolve the container-manifest runtime directory.";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContainerManifestVolume {
    pub object_id: u64,
    pub container_uuid: String,
    pub name: Option<String>,
    pub mount_point: String,
    pub requested_write: bool,
    pub recovery_identity: Option<String>,
    /// Defaults to `true` in 1.0.7.
    pub initially_active: bool,
}

impl ContainerManifestVolume {
    /// The positional constructor with `InitiallyActive = true`.
    pub fn new(
        object_id: u64,
        container_uuid: impl Into<String>,
        name: Option<String>,
        mount_point: impl Into<String>,
        requested_write: bool,
        recovery_identity: Option<String>,
    ) -> Self {
        Self {
            object_id,
            container_uuid: container_uuid.into(),
            name,
            mount_point: mount_point.into(),
            requested_write,
            recovery_identity,
            initially_active: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenContainerManifest {
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub container_uuid: String,
    pub device: String,
    pub device_offset_bytes: u64,
    pub volumes: Vec<ContainerManifestVolume>,
}

/// `new ContainerManifestException(message)`.
fn manifest_error(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::ContainerManifest, message)
}

fn manifest_error_with(message: impl Into<String>, inner: Error) -> Error {
    manifest_error(message).with_source(inner)
}

fn is_null_or_white_space(text: &str) -> bool {
    apfs_model::net::is_null_or_white_space(Some(text))
}

fn all_active(volumes: &[ContainerManifestVolume]) -> bool {
    volumes.iter().all(|volume| volume.initially_active)
}

/// `ContainerManifestWriter.NormalizeContainerUuid`: trimmed, lowercased, exactly 32 hex digits.
pub fn normalize_container_uuid(container_uuid: Option<&str>) -> Result<String> {
    let Some(raw) = container_uuid.filter(|value| !is_null_or_white_space(value)) else {
        return Err(manifest_error(CONTAINER_UUID_REQUIRED));
    };
    let normalized = apfs_model::net::to_lower_invariant(apfs_model::net::trim(raw));
    if apfs_model::net::utf16_len(&normalized) != 32
        || !normalized.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err(manifest_error(format!("Container UUID '{raw}' is not 32 lowercase hex digits.")));
    }
    Ok(normalized)
}

/// `ContainerManifestWriter.ComputeManifestSha256`. A blank device is an `ArgumentException`
/// (`ArgumentException.ThrowIfNullOrWhiteSpace`), raised after the container UUID check.
pub fn compute_manifest_sha256(
    container_uuid: &str,
    device: &str,
    device_offset_bytes: u64,
    volumes: &[ContainerManifestVolume],
) -> Result<String> {
    let normalized_container = normalize_container_uuid(Some(container_uuid))?;
    if is_null_or_white_space(device) {
        return Err(if device.is_empty() {
            Error::argument("The value cannot be an empty string. (Parameter 'device')")
        } else {
            Error::argument("The value cannot be an empty string or composed entirely of whitespace. (Parameter 'device')")
        });
    }
    let version = if all_active(volumes) { 1 } else { 2 };
    let mut text = String::new();
    text.push_str(if version == 1 { CHECKSUM_DOMAIN } else { CHECKSUM_DOMAIN_V2 });
    text.push('\n');
    text.push_str(&normalized_container);
    text.push('\n');
    text.push_str(device);
    text.push('\n');
    text.push_str(&device_offset_bytes.to_string());
    text.push('\n');
    for volume in volumes {
        text.push_str(&volume.object_id.to_string());
        text.push('\n');
        text.push_str(&normalize_container_uuid(Some(&volume.container_uuid))?);
        text.push('\n');
        text.push_str(volume.name.as_deref().unwrap_or(""));
        text.push('\n');
        text.push_str(&volume.mount_point);
        text.push('\n');
        text.push_str(if volume.requested_write { "W" } else { "R" });
        text.push('\n');
        text.push_str(volume.recovery_identity.as_deref().unwrap_or(""));
        text.push('\n');
        if version == 2 {
            text.push_str(if volume.initially_active { "A" } else { "I" });
            text.push('\n');
        }
    }
    Ok(apfs_model::net::hex_lower(&apfs_model::net::sha256(text.as_bytes())))
}

/// `ContainerManifestWriter.ResolveManifestDirectory`:
/// `GetFullPath(runtimeRoot ?? GetTempPath())\ApfsAccess\manifests`.
pub fn resolve_manifest_directory(runtime_root: Option<&str>) -> Result<String> {
    let temp;
    let root = match runtime_root {
        Some(root) => root,
        None => {
            temp = std::env::temp_dir().to_string_lossy().into_owned();
            &temp
        }
    };
    match get_full_path(root) {
        Ok(full) => Ok(apfs_win::dotnet::combine_all(&[&full, "ApfsAccess", "manifests"])),
        Err(error) => Err(manifest_error_with(RESOLVE_DIRECTORY_FAILED, Error::from(error))),
    }
}

pub fn normalize_mount_target_for_comparison(mount_point: &str) -> Result<String> {
    let mut normalized = apfs_model::net::trim(mount_point).replace('/', "\\");
    if is_path_fully_qualified(&normalized) {
        normalized = get_full_path(&normalized).map_err(|error| {
            manifest_error_with(format!("Manifest mount target '{mount_point}' is invalid."), Error::from(error))
        })?;
    }
    let root = get_path_root(&normalized);
    if !apfs_model::net::eq_ignore_case_opt(root.as_deref(), Some(&normalized)) {
        normalized = normalized.trim_end_matches('\\').to_string();
    }
    Ok(normalized)
}

#[derive(Serialize)]
struct ManifestJson<'a> {
    format: &'a str,
    version: i32,
    #[serde(rename = "containerUuid")]
    container_uuid: &'a str,
    device: &'a str,
    #[serde(rename = "deviceOffsetBytes")]
    device_offset_bytes: u64,
    #[serde(rename = "manifestSha256")]
    manifest_sha256: &'a str,
    volumes: Vec<ManifestVolumeJson<'a>>,
}

#[derive(Serialize)]
struct ManifestVolumeJson<'a> {
    #[serde(rename = "objectId")]
    object_id: u64,
    #[serde(rename = "containerUuid")]
    container_uuid: String,
    name: &'a str,
    mount: &'a str,
    #[serde(rename = "requestedWrite")]
    requested_write: bool,
    #[serde(rename = "recoveryIdentity")]
    recovery_identity: &'a str,
    #[serde(rename = "initiallyActive", skip_serializing_if = "Option::is_none")]
    initially_active: Option<bool>,
}

/// The exact bytes `WriteManifestJson` emits (Utf8JsonWriter, Indented, default encoder).
pub fn manifest_json_bytes(
    container_uuid: &str,
    device: &str,
    device_offset_bytes: u64,
    manifest_sha256: &str,
    volumes: &[ContainerManifestVolume],
) -> Result<Vec<u8>> {
    let version = if all_active(volumes) { 1 } else { 2 };
    let mut rows = Vec::with_capacity(volumes.len());
    for volume in volumes {
        rows.push(ManifestVolumeJson {
            object_id: volume.object_id,
            container_uuid: normalize_container_uuid(Some(&volume.container_uuid))?,
            name: volume.name.as_deref().unwrap_or(""),
            mount: &volume.mount_point,
            requested_write: volume.requested_write,
            recovery_identity: volume.recovery_identity.as_deref().unwrap_or(""),
            initially_active: (version == 2).then_some(volume.initially_active),
        });
    }
    let document = ManifestJson {
        format: MANIFEST_FORMAT,
        version,
        container_uuid,
        device,
        device_offset_bytes,
        manifest_sha256,
        volumes: rows,
    };
    apfs_json::to_vec(&document, Layout::Indented).map_err(|error| Error::json(error.to_string()))
}

pub fn write_manifest(
    container_uuid: &str,
    device_path: &str,
    device_offset_bytes: u64,
    volumes: &[ContainerManifestVolume],
    temp_root: Option<&str>,
) -> Result<WrittenContainerManifest> {
    let normalized_container = normalize_container_uuid(Some(container_uuid))?;
    if is_null_or_white_space(device_path) {
        return Err(manifest_error(DEVICE_PATH_REQUIRED));
    }
    if volumes.is_empty() || !volumes.iter().any(|volume| volume.initially_active) {
        return Err(manifest_error(AT_LEAST_ONE_VOLUME));
    }
    validate_volumes(&normalized_container, volumes)?;

    let directory = resolve_manifest_directory(temp_root)
        .and_then(|directory| std::fs::create_dir_all(&directory).map(|()| directory).map_err(Error::from))
        .map_err(|error| {
            if error.kind() == ErrorKind::ContainerManifest {
                error
            } else {
                manifest_error_with(PREPARE_DIRECTORY_FAILED, error)
            }
        })?;

    let manifest_sha256 = compute_manifest_sha256(&normalized_container, device_path, device_offset_bytes, volumes)?;
    let file_name = format!(
        "container_{normalized_container}_{}.container-manifest.json",
        apfs_win::sentinels::new_guid_n()
    );
    let manifest_path = apfs_win::dotnet::combine(&directory, &file_name);

    let written = (|| -> Result<()> {
        let bytes =
            manifest_json_bytes(&normalized_container, device_path, device_offset_bytes, &manifest_sha256, volumes)?;
        let mut file = win::create_new(&manifest_path, 0, 0)?;
        file.write_all(&bytes)?;
        Ok(())
    })();
    if let Err(error) = written {
        try_delete_quietly(&manifest_path);
        if error.kind() == ErrorKind::ContainerManifest {
            return Err(error);
        }
        return Err(manifest_error_with(format!("Unable to write the container manifest to '{manifest_path}'."), error));
    }

    if let Err(error) =
        self_verify_manifest_file(&manifest_path, &normalized_container, device_path, device_offset_bytes, volumes)
    {
        try_delete_quietly(&manifest_path);
        if error.kind() == ErrorKind::ContainerManifest {
            return Err(error);
        }
        return Err(manifest_error_with(format!("Container manifest self-verify failed for '{manifest_path}'."), error));
    }

    Ok(WrittenContainerManifest {
        manifest_path,
        manifest_sha256,
        container_uuid: normalized_container,
        device: device_path.to_string(),
        device_offset_bytes,
        volumes: volumes.to_vec(),
    })
}

/// The per-volume collision checks of `WriteManifest`, in 1.0.7 order.
fn validate_volumes(normalized_container: &str, volumes: &[ContainerManifestVolume]) -> Result<()> {
    let mut seen_object_ids = HashSet::new();
    let mut seen_mount_points: HashSet<String> = HashSet::new();
    let mut seen_recovery_identities: HashSet<&str> = HashSet::new();
    for volume in volumes {
        if volume.object_id == 0 {
            return Err(manifest_error(OBJECT_IDS_NONZERO));
        }
        if !seen_object_ids.insert(volume.object_id) {
            return Err(manifest_error(format!("Duplicate manifest volume object ID {}.", volume.object_id)));
        }
        if normalize_container_uuid(Some(&volume.container_uuid))? != normalized_container {
            return Err(manifest_error(format!(
                "Manifest volume object ID {} belongs to a different container.",
                volume.object_id
            )));
        }
        if !volume.initially_active && (!volume.mount_point.is_empty() || !volume.requested_write) {
            return Err(manifest_error(DORMANT_MEMBER_RULE));
        }
        if volume.initially_active && is_null_or_white_space(&volume.mount_point) {
            return Err(manifest_error(format!(
                "Manifest volume object ID {} is missing its mount point.",
                volume.object_id
            )));
        }
        let mount_key = normalize_mount_target_for_comparison(&volume.mount_point)?;
        // HashSet<string>(OrdinalIgnoreCase): fold with the simple upper-case mapping.
        if volume.initially_active && !seen_mount_points.insert(apfs_model::net::to_upper_invariant(&mount_key)) {
            return Err(manifest_error(format!("Duplicate manifest mount target '{}'.", volume.mount_point)));
        }
        if volume.requested_write && volume.recovery_identity.as_deref().is_none_or(is_null_or_white_space) {
            return Err(manifest_error(format!(
                "Writable manifest volume object ID {} is missing its recovery identity.",
                volume.object_id
            )));
        }
        if let Some(identity) = volume.recovery_identity.as_deref().filter(|identity| !identity.is_empty()) {
            if !seen_recovery_identities.insert(identity) {
                return Err(manifest_error(format!("Duplicate manifest recovery identity '{identity}'.")));
            }
        }
    }
    Ok(())
}

fn self_verify_error(message: impl Into<String>) -> Error {
    manifest_error(message)
}

/// `SelfVerifyManifestFile`: recompute the checksum from the parsed file content (not from the
/// in-memory inputs) and fail closed on any mismatch.
fn self_verify_manifest_file(
    manifest_path: &str,
    expected_container_uuid: &str,
    expected_device: &str,
    expected_device_offset_bytes: u64,
    expected_volumes: &[ContainerManifestVolume],
) -> Result<()> {
    let mut bytes = Vec::new();
    win::open_read(manifest_path, win::FILE_SHARE_READ)?.read_to_end(&mut bytes)?;
    let root = JsonElement::parse_bytes(&bytes, Default::default(), true).map_err(|error| Error::json(error.0))?;
    verify_manifest_document(&root, expected_container_uuid, expected_device, expected_device_offset_bytes, expected_volumes)
}

/// The checks of `SelfVerifyManifestFile` over a parsed document.
pub fn verify_manifest_document(
    root: &JsonElement,
    expected_container_uuid: &str,
    expected_device: &str,
    expected_device_offset_bytes: u64,
    expected_volumes: &[ContainerManifestVolume],
) -> Result<()> {
    if root.kind() != JsonValueKind::Object {
        return Err(self_verify_error("Manifest self-verify: root is not an object."));
    }
    let property = |element: &'_ JsonElement, name: &str| -> Option<JsonElement> {
        element.try_get_property(name).ok().flatten().cloned()
    };
    match property(root, "format") {
        Some(format) if format.kind() == JsonValueKind::String && format.get_string().ok().flatten() == Some(MANIFEST_FORMAT) => {}
        _ => return Err(self_verify_error("Manifest self-verify: unexpected format marker.")),
    }
    let expected_version = if all_active(expected_volumes) { 1 } else { 2 };
    let version_number = match property(root, "version").and_then(|v| crate::dotnet::try_get_i32(&v)) {
        Some(number) if number == expected_version => number,
        _ => return Err(self_verify_error("Manifest self-verify: unexpected version.")),
    };
    let sha = match property(root, "manifestSha256") {
        Some(sha) if sha.kind() == JsonValueKind::String => sha.get_string().ok().flatten().unwrap_or("").to_string(),
        _ => return Err(self_verify_error("Manifest self-verify: manifestSha256 is missing.")),
    };
    let volumes_element = match property(root, "volumes") {
        Some(volumes) if volumes.kind() == JsonValueKind::Array && volumes.array_length().ok() == Some(expected_volumes.len()) => {
            volumes
        }
        _ => return Err(self_verify_error("Manifest self-verify: volume list does not round-trip.")),
    };
    let mut parsed_volumes = Vec::with_capacity(expected_volumes.len());
    for element in volumes_element.array().unwrap_or_default() {
        let object_id = verify_u64(element, "objectId")?;
        let container_uuid = verify_string(element, "containerUuid")?;
        let name = verify_optional_string(element, "name")?;
        let mount_point = verify_string(element, "mount")?;
        let requested_write = verify_bool(element, "requestedWrite")?;
        let recovery_identity = verify_optional_string(element, "recoveryIdentity")?;
        let initially_active = version_number == 1 || verify_bool(element, "initiallyActive")?;
        parsed_volumes.push(ContainerManifestVolume {
            object_id,
            container_uuid,
            name,
            mount_point,
            requested_write,
            recovery_identity,
            initially_active,
        });
    }
    let parsed_container = verify_string(root, "containerUuid")?;
    let parsed_device = verify_string(root, "device")?;
    let parsed_offset = verify_u64(root, "deviceOffsetBytes")?;
    let recomputed = compute_manifest_sha256(&parsed_container, &parsed_device, parsed_offset, &parsed_volumes)?;
    if parsed_container != expected_container_uuid
        || parsed_device != expected_device
        || parsed_offset != expected_device_offset_bytes
        || !apfs_model::net::eq_ignore_case(&sha, &recomputed)
        || !apfs_model::net::eq_ignore_case(
            &sha,
            &compute_manifest_sha256(expected_container_uuid, expected_device, expected_device_offset_bytes, expected_volumes)?,
        )
    {
        return Err(self_verify_error("Manifest self-verify: checksum or identity mismatch."));
    }
    Ok(())
}

fn verify_string(element: &JsonElement, name: &str) -> Result<String> {
    match element.try_get_property(name) {
        Ok(Some(value)) if value.kind() == JsonValueKind::String => {
            Ok(value.get_string().ok().flatten().unwrap_or("").to_string())
        }
        _ => Err(self_verify_error(format!("Manifest self-verify: '{name}' is missing."))),
    }
}

fn verify_optional_string(element: &JsonElement, name: &str) -> Result<Option<String>> {
    match element.try_get_property(name) {
        Ok(None) => Ok(None),
        Ok(Some(value)) => match value.kind() {
            JsonValueKind::String => Ok(value.get_string().ok().flatten().map(str::to_string)),
            JsonValueKind::Null => Ok(None),
            _ => Err(self_verify_error(format!("Manifest self-verify: '{name}' is not a string."))),
        },
        Err(error) => Err(Error::invalid_operation(error.to_string())),
    }
}

fn verify_u64(element: &JsonElement, name: &str) -> Result<u64> {
    match element.try_get_property(name) {
        Ok(Some(value)) => {
            try_get_u64(value).ok_or_else(|| self_verify_error(format!("Manifest self-verify: '{name}' is not a u64 number.")))
        }
        _ => Err(self_verify_error(format!("Manifest self-verify: '{name}' is not a u64 number."))),
    }
}

fn verify_bool(element: &JsonElement, name: &str) -> Result<bool> {
    match element.try_get_property(name) {
        Ok(Some(value)) if matches!(value.kind(), JsonValueKind::True | JsonValueKind::False) => {
            Ok(value.kind() == JsonValueKind::True)
        }
        _ => Err(self_verify_error(format!("Manifest self-verify: '{name}' is not a boolean."))),
    }
}

fn try_delete_quietly(path: &str) {
    if apfs_win::dotnet::file_exists(path) {
        win::delete_best_effort(path);
    }
}

#[cfg(test)]
mod tests;
