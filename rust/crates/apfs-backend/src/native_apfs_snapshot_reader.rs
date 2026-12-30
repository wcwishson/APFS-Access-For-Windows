//! Reads validated snapshot inventory of one volume of a
//! local image from the packaged, read-only native observer (`--mode snapshots`).
//!
//! The image is held open with read sharing only (no writers, no replacement) while it is hashed
//! and observed; the inventory must name the same image, size and full SHA-256.

use std::collections::HashSet;
use std::io::Read;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::sync::Arc;

use apfs_json::Value;
use apfs_model::topology::{build_container_id, try_parse_container_id};
use apfs_win::dotnet::{get_full_path, open_handle, FILE_SHARE_READ, GENERIC_READ};
use apfs_win::ordinal::equals_ignore_case;
use apfs_win::paths::{validate_identity, validate_local_file};
use apfs_win::tool_location::{resolve_packaged_tool, OBSERVER_EXE_NAME};
use apfs_win::tool_runner::{ProcessToolRunner, ToolRunner};
use sha2::{Digest, Sha256};

use crate::cancel::CancelToken;
use crate::error::{Error, ErrorKind, Result};

pub const REQUEST_INVALID: &str =
    "An exact canonical apfs-container:lowercase32hex and nonzero decimal volume OID are required.";
pub const OBSERVER_NOT_PACKAGED: &str = "Package ApfsObserver.exe adjacent to the CLI or in its native directory.";
pub const INVENTORY_INVALID: &str = "Native observer returned invalid or mismatched snapshot inventory.";
pub const NULL_INVENTORY_STRING: &str = "Null inventory string.";
pub const INVENTORY_FORMAT: &str = "apfs-access-snapshot-inventory";

/// Reads validated snapshot inventory from a packaged, read-only native observer.
pub struct NativeApfsSnapshotReader {
    runner: Arc<dyn ToolRunner>,
    observer_path: Option<String>,
}

impl Default for NativeApfsSnapshotReader {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeApfsSnapshotReader {
    /// The production reader: `ProcessObserverRunner` and the packaged observer, if any.
    pub fn new() -> Self {
        Self::with(Arc::new(ProcessToolRunner::new()), resolve_packaged_observer())
    }

    pub fn with(runner: Arc<dyn ToolRunner>, observer_path: Option<String>) -> Self {
        Self { runner, observer_path }
    }

    pub fn read(&self, image: &str, container_id: &str, volume_oid: &str, cancel: &CancelToken) -> Result<Value> {
        validate_request(image, container_id, volume_oid)?;
        let Some(observer) = &self.observer_path else {
            return Err(Error::new(ErrorKind::FileNotFound, OBSERVER_NOT_PACKAGED));
        };
        validate_local_file(observer)?;
        // Keep a read-only sharing lease throughout hashing and native observation.
        let handle = open_handle(image, GENERIC_READ, FILE_SHARE_READ, 0)?;
        validate_identity(handle.as_handle(), image)?;
        cancel.check()?;
        let (lease, size, hash) = hash_stream(handle, cancel)?;
        let container_hex = &container_id[15..];
        let arguments: Vec<String> =
            ["--image", image, "--mode", "snapshots", "--container-uuid", container_hex, "--volume-oid", volume_oid]
                .map(str::to_string)
                .to_vec();
        let result = self.runner.run(observer, &arguments, cancel)?;
        if result.exit_code != 0 {
            return Err(Error::invalid_data(format!(
                "Native snapshot inventory refused (exit {}): {}",
                result.exit_code, result.stderr
            )));
        }
        let inventory = parse_inventory(&result.stdout, image, container_id, volume_oid, size, &hash)?;
        // Read sharing excludes writers and replacement until the lease closes; the inventory
        // also has to agree with the full-source hash.
        drop(lease);
        cancel.check()?;
        Ok(inventory)
    }
}

/// Hashes the whole file from its start, returning the still-open lease, the length and the
/// lowercase SHA-256.
pub(crate) fn hash_stream(handle: OwnedHandle, cancel: &CancelToken) -> Result<(std::fs::File, i64, String)> {
    let mut file = std::fs::File::from(handle);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 81920];
    let mut length: i64 = 0;
    loop {
        cancel.check()?;
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        length += read as i64;
    }
    let hash: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let size = i64::try_from(file.metadata()?.len()).map_err(|_| Error::overflow())?;
    debug_assert_eq!(size, length);
    Ok((file, size, hash))
}

/// The packaged program that reads drives and images.
pub fn resolve_packaged_observer() -> Option<String> {
    resolve_packaged_tool(OBSERVER_EXE_NAME, None)
}

pub fn validate_request(image: &str, container_id: &str, volume_oid: &str) -> Result<()> {
    validate_scope(container_id, volume_oid)?;
    validate_local_file(image)?;
    Ok(())
}

pub fn validate_scope(container_id: &str, volume_oid: &str) -> Result<()> {
    let valid = try_parse_container_id(Some(container_id)).is_some_and(|hex| {
        build_container_id(&hex).is_ok_and(|built| built == container_id) && !hex.chars().all(|c| c == '0')
    }) && is_u64(Some(volume_oid), false);
    if !valid {
        return Err(Error::argument(REQUEST_INVALID));
    }
    Ok(())
}

/// `IsU64(text, zero)`: canonical decimal (no leading zero, ASCII digits, fits u64), nonzero
/// unless `zero`.
pub fn is_u64(text: Option<&str>, zero: bool) -> bool {
    let Some(text) = text.filter(|t| !t.is_empty()) else {
        return false;
    };
    (text.len() == 1 || !text.starts_with('0'))
        && text.bytes().all(|b| b.is_ascii_digit())
        && text.parse::<u64>().is_ok_and(|value| zero || value != 0)
}

/// Why an inventory was refused: the generic message (1.0.7 caught exception types and
/// `Require`) or the uncaught `Null inventory string.`.
enum Refusal {
    Generic,
    NullString,
}

type Check<T> = std::result::Result<T, Refusal>;

fn require(condition: bool) -> Check<()> {
    if condition {
        Ok(())
    } else {
        Err(Refusal::Generic)
    }
}

/// `Text(element, key)`: `GetProperty` (missing: generic), `GetString` (null: the uncaught
/// null-string failure; not a string: generic).
fn text<'a>(element: &'a Value, key: &str) -> Check<&'a str> {
    match element.get(key) {
        None => Err(Refusal::Generic),
        Some(Value::Null) => Err(Refusal::NullString),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(Refusal::Generic),
    }
}

fn number(element: &Value, key: &str, zero: bool) -> Check<u64> {
    let text = text(element, key)?;
    require(is_u64(Some(text), zero))?;
    Ok(text.parse().expect("checked"))
}

fn hex(value: &str) -> Check<()> {
    require(value.len() == 32 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && value.bytes().any(|b| b != b'0'))
}

/// `CheckObject(element, fields, optional)`: an object whose members are exactly `fields`, each
/// once (`optional` may be absent).
fn check_object(element: &Value, fields: &str, optional: Option<&str>) -> Check<()> {
    let Value::Object(members) = element else {
        return Err(Refusal::Generic);
    };
    let expected: HashSet<&str> = fields.split(' ').collect();
    let mut seen = HashSet::new();
    for (name, _) in members {
        require(expected.contains(name.as_str()) && seen.insert(name.as_str()))?;
    }
    require(expected.iter().all(|key| Some(*key) == optional || seen.contains(key)))
}

/// `JsonElement.GetInt32()` / `GetInt64()`: a JSON number that is an integer in range.
fn get_i64(element: &Value, key: &str) -> Check<i64> {
    match element.get(key) {
        Some(value @ Value::Number(_)) => value.as_i64().ok_or(Refusal::Generic),
        _ => Err(Refusal::Generic),
    }
}

pub fn parse_inventory(json: &str, image: &str, container_id: &str, oid: &str, size: i64, hash: &str) -> Result<Value> {
    let root = apfs_json::parse(json, &apfs_json::ReadOptions::default()).map_err(|_| Error::invalid_data(INVENTORY_INVALID))?;
    validate_inventory(&root, image, container_id, oid, size, hash)?;
    Ok(root)
}

/// The checks of `ParseInventory` applied to an inventory that is already parsed (the 1.0.7
/// re-parses `GetRawText()`, which yields the same tree).
pub fn validate_inventory(root: &Value, image: &str, container_id: &str, oid: &str, size: i64, hash: &str) -> Result<()> {
    match check_inventory(root, image, container_id, oid, size, hash) {
        Ok(()) => Ok(()),
        Err(Refusal::Generic) => Err(Error::invalid_data(INVENTORY_INVALID)),
        Err(Refusal::NullString) => Err(Error::invalid_data(NULL_INVENTORY_STRING)),
    }
}

fn check_inventory(root: &Value, image: &str, container_id: &str, oid: &str, size: i64, hash: &str) -> Check<()> {
    let container_hex = &container_id[15..];
    check_object(
        root,
        "format version readOnly source containerUuid volumeUuid volumeId volumeOid checkpointXid storeOffsetBytes storeSizeBytes snapshots",
        None,
    )?;
    require(
        text(root, "format")? == INVENTORY_FORMAT
            && i32::try_from(get_i64(root, "version")?).map_err(|_| Refusal::Generic)? == 1
            && matches!(root.get("readOnly"), Some(Value::Bool(true))),
    )?;
    require(
        text(root, "containerUuid")? == container_hex
            && text(root, "volumeOid")? == oid
            && text(root, "volumeId")? == format!("apfs-vol:{container_hex}:{oid}"),
    )?;
    hex(text(root, "containerUuid")?)?;
    hex(text(root, "volumeUuid")?)?;
    number(root, "volumeOid", false)?;
    number(root, "checkpointXid", false)?;
    let offset = number(root, "storeOffsetBytes", true)?;
    let store_size = number(root, "storeSizeBytes", false)?;
    let size_u = size as u64;
    require(offset <= size_u && store_size <= size_u - offset)?;
    let source = root.get("source").ok_or(Refusal::Generic)?;
    check_object(source, "kind path sizeBytes hashScope sha256", None)?;
    let same_path = |claimed: &str| -> Check<bool> {
        let claimed = get_full_path(claimed).map_err(|_| Refusal::Generic)?;
        let image = get_full_path(image).map_err(|_| Refusal::Generic)?;
        Ok(equals_ignore_case(&claimed, &image))
    };
    require(
        text(source, "kind")? == "image"
            && text(source, "hashScope")? == "full"
            && same_path(text(source, "path")?)?
            && get_i64(source, "sizeBytes")? == size
            && text(source, "sha256")? == hash,
    )?;
    let Some(Value::Array(snapshots)) = root.get("snapshots") else {
        return Err(Refusal::Generic);
    };
    let (mut xids, mut names, mut uuids) = (HashSet::new(), HashSet::new(), HashSet::new());
    for snapshot in snapshots {
        check_object(
            snapshot,
            "xid name uuid createTimeNs superblockPhysicalBlock omapPhysicalBlock omapTreePhysicalBlock rootOid rootPhysicalBlock extentrefPhysicalBlock",
            Some("uuid"),
        )?;
        number(snapshot, "xid", false)?;
        require(
            xids.insert(text(snapshot, "xid")?)
                && names.insert(text(snapshot, "name")?)
                && !text(snapshot, "name")?.is_empty()
                && !text(snapshot, "name")?.contains('\0'),
        )?;
        number(snapshot, "createTimeNs", true)?;
        number(snapshot, "superblockPhysicalBlock", false)?;
        number(snapshot, "extentrefPhysicalBlock", false)?;
        // A snapshot has no object map of its own, so there may be nothing to name here.
        for key in ["omapPhysicalBlock", "omapTreePhysicalBlock", "rootOid", "rootPhysicalBlock"] {
            number(snapshot, key, true)?;
        }
        match snapshot.get("uuid") {
            None | Some(Value::Null) => {}
            Some(Value::String(value)) => {
                hex(value)?;
                require(uuids.insert(value.as_str()))?;
            }
            Some(_) => return Err(Refusal::Generic),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
