//! The durable record binding an ordinary image (by
//! file identity) to its original launch roots and every recovery identity it was launched
//! with, plus the retained identity handle a running launch keeps.
//!
//! Records live at `<journalRoot>\ordinary-image-<locator>.json` as a frame
//! `{"schema":1,"digest":sha256(payload),"payload":"<record JSON>"}` written with System.Text.Json
//! camelCase compact output, so the digest input is byte-identical to the 1.0.7 writer.

use std::io::{Read, Write};
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::sync::Mutex;

use apfs_json::Layout;
use apfs_model::models::{OrdinaryManagementImageRegistration, VolumeInfo};
use apfs_model::volume_topology::{self};
use apfs_win::environment::EnvironmentVariables;
use serde::{Deserialize, Serialize};

use crate::error::{Error, ErrorKind, Result};
use crate::native_apfs_volume_management::{source_identity, source_identity_handle, validate_store_root};
use crate::native_apfs_volume_management::validate_journal_root;
use crate::native_recovery_storage::canonical_wal;
use crate::win;

pub const SEPARATE_LOCAL_PATHS: &str = "Fresh ordinary image requires separate exact local paths.";
pub const NO_MATCHING_PROVENANCE: &str = "Existing image has no matching fresh registration provenance.";
pub const WHOLE_IMAGE_REQUIRED: &str = "Fresh registration requires a whole ordinary image of 1-256 MiB.";
pub const COPY_READBACK_FAILED: &str = "Fresh ordinary image flushed copy readback failed.";
pub const SPOOL_ROOT_REQUIRED: &str = "Explicit original spool root is required.";
pub const RECOVERY_ROOT_REQUIRED: &str = "Explicit stable recovery root is required.";
pub const LAUNCH_ROOTS_CHANGED: &str = "Original ordinary image launch roots changed.";
pub const LAUNCH_LACKS_IDENTITY: &str = "Original ordinary image launch lacks exact writable catalog identity.";
pub const LAUNCH_BINDING_DRIFT: &str = "Original ordinary image launch binding drift.";
pub const LAUNCH_HISTORY_BOUND: &str = "Ordinary image launch history exceeds its census bound.";
pub const OWNERSHIP_MISSING: &str = "OrdinaryImageOriginalLaunchOwnershipMissing";
pub const FRAME_TOO_LARGE: &str = "Ordinary image ownership frame exceeds its bound.";
pub const MISSING_OWNERSHIP: &str = "Missing original launch ownership.";
pub const CORRUPT_OWNERSHIP: &str = "Corrupt original launch ownership.";
pub const BINDING_CHANGED: &str = "Original launch ownership binding changed.";
pub const LAUNCH_SOURCE_CHANGED: &str = "OrdinaryImageLaunchSourceChanged";
pub const RETAINED_REGISTRATION_CHANGED: &str = "OrdinaryImageRetainedRegistrationChanged";
pub const RETAINED_SOURCE_CHANGED: &str = "OrdinaryImageRetainedSourceChanged";
pub const RETAINED_BINDING_CHANGED: &str = "OrdinaryImageRetainedLaunchBindingChanged";
pub const DURABLE_READBACK_FAILED: &str = "Original launch ownership durable readback failed.";
use crate::error::NULL_REFERENCE;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    #[serde(default)]
    pub container_uuid: Option<String>,
    #[serde(default)]
    pub volume_uuid: Option<String>,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default)]
    pub recovery_identity: Option<String>,
    #[serde(default)]
    pub wal: Option<String>,
}

impl Binding {
    pub fn new(container_uuid: &str, volume_uuid: &str, oid: &str, recovery_identity: &str, wal: &str) -> Self {
        Self {
            container_uuid: Some(container_uuid.into()),
            volume_uuid: Some(volume_uuid.into()),
            oid: Some(oid.into()),
            recovery_identity: Some(recovery_identity.into()),
            wal: Some(wal.into()),
        }
    }

    pub fn container_uuid(&self) -> &str {
        self.container_uuid.as_deref().unwrap_or_default()
    }
    pub fn oid(&self) -> &str {
        self.oid.as_deref().unwrap_or_default()
    }
    pub fn recovery_identity(&self) -> &str {
        self.recovery_identity.as_deref().unwrap_or_default()
    }
}

/// `Record(Image, Locator, JournalRoot, SpoolRoot, RecoveryRoot, FreshCopy, CopiedFrom,
/// OriginalDigest, LaunchBindings)`. Members are optional only because the 1.0.7 reader binds an
/// absent member as `null`; every validated record has the required ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub locator: Option<String>,
    #[serde(default)]
    pub journal_root: Option<String>,
    #[serde(default)]
    pub spool_root: Option<String>,
    #[serde(default)]
    pub recovery_root: Option<String>,
    #[serde(default)]
    pub fresh_copy: bool,
    #[serde(default)]
    pub copied_from: Option<String>,
    #[serde(default)]
    pub original_digest: Option<String>,
    #[serde(default)]
    pub launch_bindings: Option<Vec<Binding>>,
}

impl Record {
    pub fn image(&self) -> &str {
        self.image.as_deref().unwrap_or_default()
    }
    pub fn locator(&self) -> &str {
        self.locator.as_deref().unwrap_or_default()
    }
    pub fn journal_root(&self) -> &str {
        self.journal_root.as_deref().unwrap_or_default()
    }
    pub fn spool_root(&self) -> &str {
        self.spool_root.as_deref().unwrap_or_default()
    }
    pub fn recovery_root(&self) -> &str {
        self.recovery_root.as_deref().unwrap_or_default()
    }
    pub fn launch_bindings(&self) -> &[Binding] {
        self.launch_bindings.as_deref().unwrap_or_default()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Frame {
    #[serde(default)]
    schema: i32,
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    payload: Option<String>,
}

fn same(a: &str, b: &str) -> bool {
    apfs_model::net::eq_ignore_case(a, b)
}

fn same_opt(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|a| same(a, b))
}

fn roots(list: &[&str]) -> Result<()> {
    for root in list {
        validate_store_root(root)?;
    }
    Ok(())
}

pub fn path_for(root: &str, locator: &str) -> String {
    apfs_win::dotnet::combine(root, &format!("ordinary-image-{locator}.json"))
}

/// `Hash(text)`: lowercase SHA-256 hex of the UTF-8 text.
pub fn hash(text: &str) -> String {
    apfs_model::net::hex_lower(&apfs_model::net::sha256(text.as_bytes()))
}

/// `JsonSerializer.Serialize(record, Json)`: camelCase, compact, default encoder.
pub fn serialize_record(record: &Record) -> Result<String> {
    apfs_json::to_string(record, Layout::Compact).map_err(|error| Error::json(error.to_string()))
}

/// The frame bytes `Save` writes for `record`.
pub fn frame_bytes(record: &Record) -> Result<Vec<u8>> {
    let payload = serialize_record(record)?;
    let frame = Frame { schema: 1, digest: Some(hash(&payload)), payload: Some(payload) };
    apfs_json::to_vec(&frame, Layout::Compact).map_err(|error| Error::json(error.to_string()))
}

fn json_options() -> apfs_json::ReadOptions {
    apfs_json::ReadOptions::default()
}

/// Parses frame bytes back to the record they carry, with the 1.0.7 integrity checks (schema 1 and
/// a matching digest), but without the binding checks of `ReadBoundRecord`.
pub fn decode_frame(bytes: &[u8]) -> Result<Record> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::json("The input is not valid UTF-8."))?;
    let frame: Option<Frame> = apfs_json::from_str(text, &json_options()).map_err(|error| Error::json(error.to_string()))?;
    let frame = frame.ok_or_else(|| Error::io(MISSING_OWNERSHIP))?;
    let payload = frame
        .payload
        .ok_or_else(|| Error::new(ErrorKind::ArgumentNull, "Value cannot be null. (Parameter 's')"))?;
    if frame.schema != 1 || Some(hash(&payload)) != frame.digest {
        return Err(Error::io(CORRUPT_OWNERSHIP));
    }
    let record: Option<Record> =
        apfs_json::from_str(&payload, &json_options()).map_err(|error| Error::json(error.to_string()))?;
    record.ok_or_else(|| Error::io(MISSING_OWNERSHIP))
}

/// `RegisterFreshCopy(registration, root, spool, recovery)`: copies a whole 1-256 MiB ordinary
/// image to a new destination (write-through, flushed, read back) and records it as a fresh copy
/// of its source. An existing destination must already carry matching provenance.
pub fn register_fresh_copy(registration: &OrdinaryManagementImageRegistration, root: &str, spool: &str, recovery: &str) -> Result<()> {
    roots(&[root, spool, recovery])?;
    let source = &registration.source_image;
    let destination = &registration.destination_image;
    if !volume_topology::local_path(Some(source)) || !volume_topology::local_path(Some(destination)) || same(source, destination) {
        return Err(Error::io(SEPARATE_LOCAL_PATHS));
    }
    if apfs_win::dotnet::file_exists(destination) {
        let existing = read(root, destination, "0")?;
        if !existing.fresh_copy
            || !same_opt(existing.copied_from.as_deref(), source)
            || !same(existing.spool_root(), spool)
            || !same(existing.recovery_root(), recovery)
        {
            return Err(Error::io(NO_MATCHING_PROVENANCE));
        }
        return Ok(());
    }
    apfs_win::paths::validate_local_file(source)?;
    let parent = apfs_win::dotnet::get_directory_name(destination).unwrap_or_default();
    validate_journal_root(&parent)?;
    let mut input = win::open_read(source, win::FILE_SHARE_READ)?;
    let length = input.metadata()?.len();
    if !(1_048_576..=268_435_456).contains(&length) || length % 4096 != 0 {
        return Err(Error::io(WHOLE_IMAGE_REQUIRED));
    }
    let mut output = win::create_new(destination, win::FILE_SHARE_READ, win::FILE_FLAG_WRITE_THROUGH)?;
    let digest = {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0u8; 65536];
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            output.write_all(&buffer[..read])?;
            hasher.update(&buffer[..read]);
        }
        output.sync_all()?;
        apfs_model::net::hex_lower(&hasher.finalize())
    };
    let mut readback = win::open_read(destination, win::FILE_SHARE_READ | win::FILE_SHARE_WRITE)?;
    let mut copied = Vec::new();
    readback.read_to_end(&mut copied)?;
    if copied.len() as u64 != length || apfs_model::net::hex_lower(&apfs_model::net::sha256(&copied)) != digest {
        return Err(Error::io(COPY_READBACK_FAILED));
    }
    let identity = source_identity_handle(output.as_handle(), destination, "0", true)?;
    save(&Record {
        image: Some(destination.clone()),
        locator: Some(identity[..64].to_string()),
        journal_root: Some(root.to_string()),
        spool_root: Some(spool.to_string()),
        recovery_root: Some(recovery.to_string()),
        fresh_copy: true,
        copied_from: Some(source.clone()),
        original_digest: Some(digest),
        launch_bindings: Some(Vec::new()),
    })
}

/// `CaptureLaunch(start, root, image, offset, volumes)`: binds every launched writable volume's
/// recovery identity to the image record (idempotent; drift refused) and pins the launch's
/// explicit spool and recovery roots into its environment.
pub fn capture_launch(
    environment: &mut EnvironmentVariables,
    root: &str,
    image: &str,
    offset: &str,
    volumes: &[VolumeInfo],
) -> Result<Record> {
    let spool = environment
        .get("APFSACCESS_SPOOL_ROOT")
        .flatten()
        .map(str::to_string)
        .ok_or_else(|| Error::io(SPOOL_ROOT_REQUIRED))?;
    let recovery = environment
        .get("APFSACCESS_RECOVERY_ROOT")
        .flatten()
        .map(str::to_string)
        .ok_or_else(|| Error::io(RECOVERY_ROOT_REQUIRED))?;
    roots(&[root, &spool, &recovery])?;
    let locator = source_identity(image, offset, false)?[..64].to_string();
    let path = path_for(root, &locator);
    let mut record = if apfs_win::dotnet::file_exists(&path) {
        read(root, image, offset)?
    } else {
        Record {
            image: Some(image.to_string()),
            locator: Some(locator),
            journal_root: Some(root.to_string()),
            spool_root: Some(spool.clone()),
            recovery_root: Some(recovery.clone()),
            fresh_copy: false,
            copied_from: None,
            original_digest: None,
            launch_bindings: Some(Vec::new()),
        }
    };
    if !same(record.spool_root(), &spool) || !same(record.recovery_root(), &recovery) {
        return Err(Error::io(LAUNCH_ROOTS_CHANGED));
    }
    let mut bindings = record.launch_bindings().to_vec();
    for volume in volumes {
        let (Some(container), Some(volume_uuid), Some(oid), Some(identity)) = (
            volume.catalog_container_uuid.as_deref(),
            volume.catalog_volume_uuid.as_deref(),
            volume.catalog_volume_object_id.filter(|oid| *oid > 0),
            volume.recovery_identity.as_deref(),
        ) else {
            return Err(Error::io(LAUNCH_LACKS_IDENTITY));
        };
        if volume.registered_image.is_some() || !volume_topology::uuid(Some(container)) || !volume_topology::uuid(Some(volume_uuid)) {
            return Err(Error::io(LAUNCH_LACKS_IDENTITY));
        }
        let binding = Binding::new(container, volume_uuid, &oid.to_string(), identity, &canonical_wal(&spool, identity)?);
        let prior: Vec<&Binding> =
            bindings.iter().filter(|b| b.container_uuid == binding.container_uuid && b.oid == binding.oid).collect();
        if prior.len() > 1 || prior.len() == 1 && *prior[0] != binding {
            return Err(Error::io(LAUNCH_BINDING_DRIFT));
        }
        if prior.is_empty() {
            bindings.push(binding);
        }
    }
    if bindings.len() > 100 {
        return Err(Error::io(LAUNCH_HISTORY_BOUND));
    }
    record.launch_bindings = Some(bindings);
    save(&record)?;
    environment.set("APFSACCESS_SPOOL_ROOT", Some(&spool));
    environment.set("APFSACCESS_RECOVERY_ROOT", Some(&recovery));
    Ok(record)
}

pub fn read(root: &str, image: &str, offset: &str) -> Result<Record> {
    validate_store_root(root)?;
    let locator = source_identity(image, offset, false)?[..64].to_string();
    read_bound_record(root, image, &locator)
}

fn read_bound_record(root: &str, image: &str, locator: &str) -> Result<Record> {
    validate_store_root(root)?;
    let path = path_for(root, locator);
    if !apfs_win::dotnet::file_exists(&path) {
        return Err(Error::io(OWNERSHIP_MISSING));
    }
    apfs_win::paths::validate_local_file(&path)?;
    let full = apfs_win::dotnet::get_full_path(&path)?;
    let length = match win::attribute_data(&full) {
        Ok(Some(data)) => data.length,
        Ok(None) => return Err(Error::from_win32_path(2, &full)),
        Err(code) => return Err(Error::from_win32_path(code, &full)),
    };
    if length > 256 * 1024 {
        return Err(Error::io(FRAME_TOO_LARGE));
    }
    let record = decode_frame(&win::read_all_bytes(&path)?)?;
    let bindings = record
        .launch_bindings
        .as_ref()
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperation, NULL_REFERENCE))?;
    let digest_ok = |digest: Option<&str>| {
        digest.is_some_and(|d| d.len() == 64 && d.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)))
    };
    if record.locator.as_deref() != Some(locator)
        || !same_opt(record.image.as_deref(), image)
        || !same_opt(record.journal_root.as_deref(), root)
        || bindings.len() > 100
        || record.fresh_copy
            && (!digest_ok(record.original_digest.as_deref()) || !volume_topology::local_path(record.copied_from.as_deref()))
    {
        return Err(Error::io(BINDING_CHANGED));
    }
    for required in [&record.journal_root, &record.spool_root, &record.recovery_root] {
        if required.as_deref().is_none_or(str::is_empty) {
            return Err(Error::argument(crate::native_apfs_volume_management::JOURNAL_ROOT_SYNTAX));
        }
    }
    roots(&[record.journal_root(), record.spool_root(), record.recovery_root()])?;
    Ok(record)
}

/// `Save(record)`: frame to `path.{guid}.tmp` (write-through, flushed), `MoveFileExW(REPLACE |
/// WRITE_THROUGH)`, and a byte-exact readback.
fn save(record: &Record) -> Result<()> {
    let path = path_for(record.journal_root(), record.locator());
    let bytes = frame_bytes(record)?;
    let temporary = format!("{path}.{}.tmp", apfs_win::sentinels::new_guid_n());
    {
        let mut output = win::create_new(&temporary, 0, win::FILE_FLAG_WRITE_THROUGH)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
    }
    let from = format!(r"\\?\{}", apfs_win::dotnet::get_full_path(&temporary)?);
    let to = format!(r"\\?\{}", apfs_win::dotnet::get_full_path(&path)?);
    win::move_file_ex(&from, &to, win::MOVEFILE_REPLACE_EXISTING | win::MOVEFILE_WRITE_THROUGH).map_err(Error::win32)?;
    if win::read_all_bytes(&path)? != bytes {
        return Err(Error::io(DURABLE_READBACK_FAILED));
    }
    Ok(())
}

/// `RetainedLaunch`: preserves the original file identity without requesting data access that
/// would conflict with FsHost's exclusive writer. Reuse checks this handle, including renamed or
/// delete-pending sources, rather than reopening data.
pub struct RetainedLaunch {
    identity_handle: Mutex<Option<OwnedHandle>>,
    identity: String,
    offset: String,
    record: Record,
}

impl std::fmt::Debug for RetainedLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedLaunch").field("record", &self.record).field("offset", &self.offset).finish_non_exhaustive()
    }
}

impl RetainedLaunch {
    /// `new RetainedLaunch(record, offset)`: `CreateFileW(\\?\ + full image, 0, read|write,
    /// OPEN_EXISTING)` and the identity binding to the record's locator.
    pub fn new(record: Record, offset: &str) -> Result<Self> {
        let full = apfs_win::dotnet::get_full_path(record.image())?;
        let handle = win::create_file_raw(&format!(r"\\?\{full}"), 0, 3, 0).map_err(Error::win32)?;
        let identity = source_identity_handle(handle.as_handle(), record.image(), offset, false)?;
        if identity[..64] != *record.locator() {
            return Err(Error::io(LAUNCH_SOURCE_CHANGED));
        }
        Ok(Self { identity_handle: Mutex::new(Some(handle)), identity, offset: offset.to_string(), record })
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    pub fn require_registration(
        &self,
        registration: &OrdinaryManagementImageRegistration,
        root: &str,
        spool: &str,
        recovery: &str,
    ) -> Result<()> {
        roots(&[root, spool, recovery])?;
        let record = &self.record;
        if self.offset != "0"
            || !record.fresh_copy
            || !same(record.image(), &registration.destination_image)
            || !same_opt(record.copied_from.as_deref(), &registration.source_image)
            || !same(record.journal_root(), root)
            || !same(record.spool_root(), spool)
            || !same(record.recovery_root(), recovery)
        {
            return Err(Error::io(RETAINED_REGISTRATION_CHANGED));
        }
        self.require_binding()
    }

    /// `RequireBinding()`: the retained handle still names a live, non-deleted file with the same
    /// identity, and the persisted record is unchanged.
    pub fn require_binding(&self) -> Result<()> {
        {
            let guard = self.identity_handle.lock().unwrap_or_else(|p| p.into_inner());
            let Some(handle) = guard.as_ref() else {
                return Err(Error::io(RETAINED_SOURCE_CHANGED));
            };
            match apfs_win::files::file_standard_info(handle.as_handle()) {
                Ok(standard) if standard.delete_pending == 0 && standard.directory == 0 => {}
                _ => return Err(Error::io(RETAINED_SOURCE_CHANGED)),
            }
            match source_identity_handle(handle.as_handle(), self.record.image(), &self.offset, false) {
                Ok(identity) if identity == self.identity => {}
                Ok(_) => return Err(Error::io(RETAINED_SOURCE_CHANGED)),
                Err(error) if error.is_argument_exception() => {
                    return Err(Error::io(RETAINED_SOURCE_CHANGED).with_source(error))
                }
                Err(error) => return Err(error),
            }
        }
        let persisted = read_bound_record(self.record.journal_root(), self.record.image(), self.record.locator())?;
        if serialize_record(&persisted)? != serialize_record(&self.record)? {
            return Err(Error::io(RETAINED_BINDING_CHANGED));
        }
        Ok(())
    }

    /// `Dispose()`: closes the identity handle; later checks fail closed.
    pub fn dispose(&self) {
        self.identity_handle.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

#[cfg(test)]
mod tests;
