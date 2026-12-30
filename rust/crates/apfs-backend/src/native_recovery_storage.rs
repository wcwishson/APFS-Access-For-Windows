//! The identity of a volume's recovery files: 42 bytes of namespace material (partition,
//! container, object id), its hash, the witness that records the material once, and the paths
//! of the journal. FsHost and earlier versions use the same bytes and names.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, OwnedHandle};

use apfs_model::net::Guid;
use apfs_model::topology;
use apfs_win::dotnet::{
    combine, combine_all, directory_exists, file_exists, get_full_path,
    FILE_ATTRIBUTE_DEVICE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
};

use crate::error::{Error, ErrorKind, Result, NULL_REFERENCE};
use crate::native_apfs_volume_management::{source_identity_handle, validate_store_root};
use crate::win;

pub const IDENTITY_PREFIX: &str = "apfs-recovery-v1-";
pub const STORAGE_KEY_PREFIX: &str = "apfs_recovery_v1_";
pub const MATERIAL_LENGTH: usize = 42;

pub const NAMESPACE_WITNESS_INVALID: &str = "VolumeManagementNamespaceWitnessInvalid";
pub const NAMESPACE_PARTITION_UNPROVED: &str = "VolumeManagementNamespacePartitionUnproved";
pub const NAMESPACE_MATERIAL_UNPROVED: &str = "VolumeManagementNamespaceMaterialUnproved";
pub const NAMESPACE_IDENTITY_MISMATCH: &str = "VolumeManagementNamespaceRecoveryIdentityMismatch";
pub const NAMESPACE_WITNESS_WRITE_FAILED: &str = "VolumeManagementNamespaceWitnessWriteFailed";
pub const NAMESPACE_DIRECTORY_FLUSH_FAILED: &str = "VolumeManagementNamespaceDirectoryFlushFailed";
pub const NAMESPACE_WITNESS_CONFLICT: &str = "VolumeManagementNamespaceWitnessConflict";
pub const NAMESPACE_DIRECTORY_INVALID: &str = "VolumeManagementNamespaceDirectoryInvalid";
pub const NAMESPACE_WITNESS_UNAVAILABLE: &str = "VolumeManagementNamespaceWitnessUnavailable";
pub const NAMESPACE_WITNESS_HASH_MISMATCH: &str = "VolumeManagementNamespaceWitnessHashMismatch";
pub const CANONICAL_RECOVERY_IDENTITY_REQUIRED: &str = "VolumeManagementCanonicalRecoveryIdentityRequired";

const FILE_SHARE_READ: u32 = 1;
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
const MOVEFILE_WRITE_THROUGH: u32 = 8;
const ERROR_FILE_EXISTS: u32 = 80;
const ERROR_ALREADY_EXISTS: u32 = 183;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NamespaceIdentity {
    pub partition_guid: Guid,
    pub container_uuid: String,
    pub oid: u64,
}

fn io(message: impl Into<String>) -> Error {
    Error::io(message)
}

fn null_reference() -> Error {
    Error::new(ErrorKind::InvalidOperation, NULL_REFERENCE)
}

/// `BuildNamespaceMaterial(partition, container, oid, allowPartitionless)`: 42 bytes, or `None`
/// when the components cannot form namespace material.
pub fn build_namespace_material(
    partition: Option<Guid>,
    container: Option<&str>,
    oid: Option<u64>,
    allow_partitionless: bool,
) -> Option<[u8; MATERIAL_LENGTH]> {
    let physical = partition.is_some_and(|p| !p.is_empty());
    let container = container?;
    if (!physical && !allow_partitionless)
        || container.len() != 32
        || !container.bytes().all(|b| b.is_ascii_hexdigit())
        || container.bytes().all(|b| b == b'0')
    {
        return None;
    }
    let oid = oid.filter(|&o| o != 0)?;
    let mut bytes = [0u8; MATERIAL_LENGTH];
    bytes[0] = u8::from(physical);
    if physical {
        bytes[1..17].copy_from_slice(&partition?.to_bytes_le());
    }
    let container_bytes = apfs_model::net::from_hex(container)?;
    bytes[17..33].copy_from_slice(&container_bytes);
    bytes[33] = 1;
    bytes[34..42].copy_from_slice(&oid.to_le_bytes());
    Some(bytes)
}

/// `NamespaceRecoveryIdentity(material)`: `apfs-recovery-v1-` + unpadded base64url(SHA-256).
pub fn namespace_recovery_identity(material: &[u8]) -> Result<String> {
    decode_namespace(material)?;
    let encoded = base64_standard(&apfs_model::net::sha256(material));
    let url = encoded.trim_end_matches('=').replace('+', "-").replace('/', "_");
    Ok(format!("{IDENTITY_PREFIX}{url}"))
}

pub fn decode_namespace(bytes: &[u8]) -> Result<NamespaceIdentity> {
    if bytes.len() != MATERIAL_LENGTH || bytes[0] > 1 || bytes[33] != 1 {
        return Err(io(NAMESPACE_WITNESS_INVALID));
    }
    let mut partition = [0u8; 16];
    partition.copy_from_slice(&bytes[1..17]);
    let partition = Guid::from_bytes_le(partition);
    let container = apfs_model::net::hex_lower(&bytes[17..33]);
    let mut oid = [0u8; 8];
    oid.copy_from_slice(&bytes[34..42]);
    let oid = u64::from_le_bytes(oid);
    if (bytes[0] == 0) != partition.is_empty() || container.bytes().all(|b| b == b'0') || oid == 0 {
        return Err(io(NAMESPACE_WITNESS_INVALID));
    }
    Ok(NamespaceIdentity { partition_guid: partition, container_uuid: container, oid })
}

pub(crate) fn base64_standard(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `NamespaceWitnessPath(root, recoveryIdentity)`: `root\spool-namespace-<hash>.vks1`.
pub fn namespace_witness_path(root: &str, recovery_identity: &str) -> Result<String> {
    build_recovery_storage_key(recovery_identity)?;
    Ok(combine(root, &format!("spool-namespace-{}.vks1", &recovery_identity[IDENTITY_PREFIX.len()..])))
}

/// `BuildVerifiedNamespaceMaterial(partitionId, container, oid, recoveryIdentity,
/// allowPartitionless)`.
pub fn build_verified_namespace_material(
    partition_id: Option<&str>,
    container: Option<&str>,
    oid: Option<u64>,
    recovery_identity: Option<&str>,
    allow_partitionless: bool,
) -> Result<[u8; MATERIAL_LENGTH]> {
    let mut partition = None;
    if let Some(id) = partition_id.filter(|id| !id.is_empty()) {
        match topology::try_parse_partition_id(Some(id)) {
            Some(parsed) if !parsed.is_empty() => partition = Some(parsed),
            _ => return Err(io(NAMESPACE_PARTITION_UNPROVED)),
        }
    }
    let bytes = build_namespace_material(partition, container, oid, allow_partitionless)
        .ok_or_else(|| io(NAMESPACE_MATERIAL_UNPROVED))?;
    if Some(namespace_recovery_identity(&bytes)?.as_str()) != recovery_identity {
        return Err(io(NAMESPACE_IDENTITY_MISMATCH));
    }
    Ok(bytes)
}

/// `EnsureNamespaceWitness(root, partitionId, container, oid, recoveryIdentity,
/// allowPartitionless)`: publishes the immutable witness once (an absent final only) and proves
/// the persisted bytes equal the material.
pub fn ensure_namespace_witness(
    root: &str,
    partition_id: Option<&str>,
    container: Option<&str>,
    oid: Option<u64>,
    recovery_identity: Option<&str>,
    allow_partitionless: bool,
) -> Result<()> {
    let bytes = build_verified_namespace_material(partition_id, container, oid, recovery_identity, allow_partitionless)?;
    // The identity equals the material's identity, so it is present.
    let recovery_identity = recovery_identity.ok_or_else(null_reference)?;
    validate_store_root(root)?;
    let directory = open_namespace_directory(root, true)?;
    let path = namespace_witness_path(root, recovery_identity)?;
    // A torn/conflicting final is evidence. Only an absent final permits publication.
    if !path_exists(&path) {
        let temporary = format!("{path}.tmp-{}", Guid::new_v4().to_n());
        {
            let full = get_full_path(&temporary)?;
            let mut output = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_WRITE_THROUGH)
                .open(&full)
                .map_err(|e| win::io_error_for_path(e, &full))?;
            output.write_all(&bytes)?;
            output.sync_all()?;
            source_identity_handle(output.as_handle(), &temporary, "0", false)?;
            output.seek(SeekFrom::Start(0))?;
            let mut readback = [0u8; MATERIAL_LENGTH];
            read_exactly(&mut output, &mut readback)?;
            if output.metadata()?.len() != MATERIAL_LENGTH as u64 || readback != bytes {
                return Err(io(NAMESPACE_WITNESS_WRITE_FAILED));
            }
        }
        let from = format!(r"\\?\{}", get_full_path(&temporary)?);
        let to = format!(r"\\?\{}", get_full_path(&path)?);
        if let Err(error) = win::move_file_ex(&from, &to, MOVEFILE_WRITE_THROUGH) {
            if error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS {
                return Err(Error::win32(error));
            }
            // Preserve the temporary if another publisher won; it grants no authority.
        }
    }
    win::flush_file_buffers(&directory).map_err(|code| Error::win32_with(code, NAMESPACE_DIRECTORY_FLUSH_FAILED))?;
    if read_namespace_witness(root, recovery_identity)? != bytes {
        return Err(io(NAMESPACE_WITNESS_CONFLICT));
    }
    Ok(())
}

/// `Path.Exists(path)`: a file or a directory.
fn path_exists(path: &str) -> bool {
    file_exists(path) || directory_exists(path)
}

fn read_exactly(file: &mut File, buffer: &mut [u8]) -> Result<()> {
    file.read_exact(buffer).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            Error::new(ErrorKind::EndOfStream, "Unable to read beyond the end of the stream.")
        } else {
            Error::from(error)
        }
    })
}

/// `OpenNamespaceDirectory(root, write)`: the exact local directory handle (backup semantics,
/// reparse points not followed).
fn open_namespace_directory(root: &str, write: bool) -> Result<OwnedHandle> {
    validate_store_root(root)?;
    let path = format!(r"\\?\{}", get_full_path(root)?);
    let access = if write { 0x4000_0080 } else { 0x80 };
    let handle = win::create_file_raw(&path, access, 3, 0x0220_0000).map_err(Error::win32)?;
    apfs_win::paths::validate_identity(handle.as_handle(), root)?;
    match apfs_win::files::file_information(handle.as_handle()) {
        Ok(info)
            if info.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)
                == FILE_ATTRIBUTE_DIRECTORY =>
        {
            Ok(handle)
        }
        _ => Err(io(NAMESPACE_DIRECTORY_INVALID)),
    }
}

/// The published witness, checked against its name.
fn read_namespace_witness(root: &str, identity: &str) -> Result<[u8; MATERIAL_LENGTH]> {
    let path = namespace_witness_path(root, identity)?;
    if let Err(error) = apfs_win::paths::validate_local_file(&path) {
        let error = Error::from(error);
        if error.is_argument_exception() {
            return Err(io(NAMESPACE_WITNESS_UNAVAILABLE).with_source(error));
        }
        return Err(error);
    }
    let mut file = win::open_read(&path, FILE_SHARE_READ)?;
    if file.metadata()?.len() != MATERIAL_LENGTH as u64 {
        return Err(io(NAMESPACE_WITNESS_INVALID));
    }
    source_identity_handle(file.as_handle(), &path, "0", false)?;
    let mut bytes = [0u8; MATERIAL_LENGTH];
    read_exactly(&mut file, &mut bytes)?;
    if namespace_recovery_identity(&bytes)? != identity {
        return Err(io(NAMESPACE_WITNESS_HASH_MISMATCH));
    }
    Ok(bytes)
}

/// `BuildRecoveryStorageKey(identity)`: `apfs_recovery_v1_<hash>` for an exact canonical
/// identity (FsHost uses the identity from the production manifest without hashing again).
pub fn build_recovery_storage_key(identity: &str) -> Result<String> {
    let valid = identity.starts_with(IDENTITY_PREFIX)
        && apfs_model::net::utf16_len(identity) == 60
        && identity[IDENTITY_PREFIX.len()..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && identity.chars().last().is_some_and(|c| "AEIMQUYcgkosw048".contains(c));
    if !valid {
        return Err(Error::invalid_data(CANONICAL_RECOVERY_IDENTITY_REQUIRED));
    }
    Ok(format!("{STORAGE_KEY_PREFIX}{}", &identity[IDENTITY_PREFIX.len()..]))
}

/// `CanonicalWal(spool, identity)`: `spool\apfs_recovery_v1_<hash>\write-ahead.wal`.
pub fn canonical_wal(spool: &str, identity: &str) -> Result<String> {
    Ok(combine_all(&[spool, &build_recovery_storage_key(identity)?, "write-ahead.wal"]))
}

#[cfg(test)]
mod tests;
