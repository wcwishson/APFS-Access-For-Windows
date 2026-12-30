//! GPT partitions and APFS container superblocks read straight off a device or
//! image file. Observer discovery uses these only for mount-path affordances (device offsets,
//! partition GUIDs, GPT names); sizing and identity come from the observer snapshot.
//!
//! Deviations from 1.0.7, all failing closed instead of throwing out of discovery: an overflowing
//! partition-table or partition offset, or a short partition-table read, skips that table (or
//! entry) where 1.0.7 threw `OverflowException` / `ArgumentOutOfRangeException`.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use apfs_model::net::Guid;

use crate::state::{ApfsContainerHeader, DiscoveryFingerprint, GptPartitionInfo, IgnoreCaseKey, LegacyDiscoveredVolume};

pub const DEFAULT_MAIN_VOLUME_NAME: &str = "Main";
/// `7C3457EF-0000-11AA-AA11-00306543ECAC` in on-disk (mixed-endian) byte order.
pub const APFS_PARTITION_TYPE: [u8; 16] =
    [0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC];
const PROBE_SECTOR_SIZES: [u64; 2] = [512, 4096];
const MAX_GPT_ENTRIES_TO_READ: u32 = 1024;
const NXSB_MAGIC: u32 = 0x4253_584E;
/// .NET ticks at the FILETIME epoch (1601-01-01).
const FILETIME_EPOCH_TICKS: i64 = 504_911_232_000_000_000;

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8 bytes"))
}

/// `IsRawPhysicalDevicePath(path)` / `IsRawPhysicalDevice(deviceId)`.
pub fn is_raw_physical_device_path(path: &str) -> bool {
    !path.trim().is_empty()
        && (apfs_win::ordinal::starts_with_ignore_case(path, r"\\.\PhysicalDrive")
            || apfs_win::ordinal::starts_with_ignore_case(path, r"\\?\PhysicalDrive"))
}

/// `Path.GetFileName(path)`.
pub fn file_name(path: &str) -> &str {
    path.rfind(['/', '\\']).map_or(path, |slash| &path[slash + 1..])
}

pub fn build_native_volume_path(device_id: &str, volume_name: &str) -> String {
    format!(r"{device_id}\ApfsAccess_Volumes\{volume_name}")
}

/// `CreateVolumeId(deviceId, volumeName)`: the legacy `device|name` volume id.
pub fn create_volume_id(device_id: &str, volume_name: &str) -> String {
    format!("{device_id}|{volume_name}")
}

pub fn build_device_display_name(device_id: &str) -> String {
    if !is_raw_physical_device_path(device_id) {
        let name = file_name(device_id);
        return if name.trim().is_empty() { format!("APFS Image ({device_id})") } else { format!("APFS Image ({name})") };
    }
    apfs_win::drives::try_get_physical_drive_display_name(device_id)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("APFS Device ({device_id})"))
}

/// `TryGetDiscoveryFingerprint(deviceId)`: the drive layout hash for a raw device, otherwise the
/// image file's length and last-write time (.NET ticks).
pub fn try_get_discovery_fingerprint(device_id: &str) -> Option<DiscoveryFingerprint> {
    use std::os::windows::fs::MetadataExt;
    if device_id.trim().is_empty() {
        return None;
    }
    if is_raw_physical_device_path(device_id) {
        let layout = apfs_win::drives::try_get_physical_drive_layout_fingerprint(device_id)?;
        return Some(DiscoveryFingerprint { kind: layout.kind.into(), value: layout.value });
    }
    let full = std::path::absolute(device_id).ok()?;
    let metadata = std::fs::metadata(full).ok().filter(|m| m.is_file())?;
    let ticks = i64::try_from(metadata.last_write_time()).ok()?.checked_add(FILETIME_EPOCH_TICKS)?;
    Some(DiscoveryFingerprint { kind: "file".into(), value: format!("{}:{ticks}", metadata.len()) })
}

/// `TryReadBytes(path, offset, length)`: up to `length` bytes; a short read that returned
/// something is kept (1.0.7 resized the buffer), nothing read or an I/O error is `None`.
pub fn try_read_bytes(path: &str, offset: u64, length: usize) -> Option<Vec<u8>> {
    if path.trim().is_empty() || length == 0 || offset > i64::MAX as u64 {
        return None;
    }
    // std opens with FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, as 1.0.7 does.
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buffer = vec![0u8; length];
    let mut total = 0;
    while total < length {
        match file.read(&mut buffer[total..]) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(_) => return None,
        }
    }
    if total == 0 {
        return None;
    }
    buffer.truncate(total);
    Some(buffer)
}

/// `ComputeCrc32(bytes)` (IEEE, reflected).
pub fn compute_crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &value in bytes {
        crc ^= u32::from(value);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// `ComputeApfsObjectChecksum(bytes)`: the APFS Fletcher-64 over 32-bit words (1.0.7 `ulong`
/// arithmetic wraps).
pub fn compute_apfs_object_checksum(bytes: &[u8]) -> u64 {
    const MODULUS: u64 = u32::MAX as u64;
    let (mut sum1, mut sum2) = (0u64, 0u64);
    for word in bytes.as_chunks::<4>().0 {
        sum1 = sum1.wrapping_add(u64::from(u32::from_le_bytes(*word)));
        sum2 = sum2.wrapping_add(sum1);
    }
    let low = MODULUS - (sum1.wrapping_add(sum2) % MODULUS);
    let high = MODULUS - (sum1.wrapping_add(low) % MODULUS);
    (high << 32) | low
}

pub fn has_valid_apfs_object_checksum(block: &[u8]) -> bool {
    if block.len() < 12 || !(block.len() - 8).is_multiple_of(4) {
        return false;
    }
    let stored = u64_at(block, 0);
    stored != 0 && stored != u64::MAX && compute_apfs_object_checksum(&block[8..]) == stored
}

pub fn has_valid_gpt_header_checksum(header: &[u8]) -> bool {
    let size = u32_at(header, 12) as usize;
    if size < 92 || size > header.len() {
        return false;
    }
    let stored = u32_at(header, 16);
    if stored == 0 {
        return false;
    }
    let mut copy = header[..size].to_vec();
    copy[16..20].fill(0);
    compute_crc32(&copy) == stored
}

pub fn try_parse_apfs_container_header(block: &[u8]) -> Option<ApfsContainerHeader> {
    if block.len() < 0xA8 {
        return None;
    }
    let magic = u32_at(block, 0x20);
    let block_size = u32_at(block, 0x24);
    let total_blocks = u64_at(block, 0x28);
    let checkpoint_xid = u64_at(block, 0x10);
    let volume_root_block = u64_at(block, 0xA0);
    let uuid = &block[0x48..0x58];
    let container_uuid = uuid.iter().any(|&b| b != 0).then(|| uuid.iter().map(|b| format!("{b:02X}")).collect());
    let first_volume_object_id = (block.len() >= 0xC0).then(|| u64_at(block, 0xB8)).filter(|&oid| oid != 0);
    if magic != NXSB_MAGIC || block_size == 0 || block_size > (1 << 20) || total_blocks == 0 || volume_root_block == 0 {
        return None;
    }
    Some(ApfsContainerHeader {
        block_size,
        total_blocks,
        checkpoint_xid,
        volume_root_block,
        container_uuid,
        first_volume_object_id,
        identity_metadata_trusted: block.len() == block_size as usize && has_valid_apfs_object_checksum(block),
    })
}

/// `TryReadApfsContainerBlock(deviceId, offset)`: 4 KiB first, re-read at the header's block size.
fn try_read_apfs_container_block(device_id: &str, offset: u64) -> Option<(ApfsContainerHeader, Vec<u8>)> {
    let block = try_read_bytes(device_id, offset, 4096)?;
    let header = try_parse_apfs_container_header(&block)?;
    if header.block_size as usize == block.len() {
        return Some((header, block));
    }
    let block = try_read_bytes(device_id, offset, header.block_size as usize)?;
    let header = try_parse_apfs_container_header(&block)?;
    Some((header, block))
}

/// `TryReadApfsContainerHeader(deviceId, offset)`: block zero, or the next block when it is the
/// same container at a later checkpoint.
pub fn try_read_apfs_container_header(device_id: &str, offset: u64) -> Option<ApfsContainerHeader> {
    let (mut primary, primary_block) = try_read_apfs_container_block(device_id, offset)?;
    let mut selected = primary.clone();
    let Some(next) = offset.checked_add(u64::from(primary.block_size)) else { return Some(selected) };
    if let Some((mut secondary, secondary_block)) = try_read_apfs_container_block(device_id, next) {
        if secondary.block_size == primary.block_size
            && secondary.total_blocks == primary.total_blocks
            && secondary.volume_root_block == primary.volume_root_block
        {
            if has_legacy_checkpoint_writer_checksum_signature(&primary, &primary_block, &secondary, &secondary_block) {
                primary.identity_metadata_trusted = true;
                secondary.identity_metadata_trusted = true;
                selected = primary.clone();
            }
            if ((secondary.identity_metadata_trusted && !primary.identity_metadata_trusted)
                || secondary.container_uuid == primary.container_uuid)
                && secondary.checkpoint_xid > primary.checkpoint_xid
            {
                selected = secondary;
            }
        }
    }
    Some(selected)
}

/// `HasLegacyCheckpointWriterChecksumSignature`: two consecutive superblocks from the old
/// checkpoint writer (no checksums) that differ only in their xid, by exactly one.
fn has_legacy_checkpoint_writer_checksum_signature(
    primary: &ApfsContainerHeader,
    primary_block: &[u8],
    secondary: &ApfsContainerHeader,
    secondary_block: &[u8],
) -> bool {
    let uuid_matches = primary.container_uuid.as_deref().is_some_and(|uuid| !uuid.trim().is_empty())
        && primary.container_uuid == secondary.container_uuid;
    if primary.identity_metadata_trusted
        || secondary.identity_metadata_trusted
        || primary.checkpoint_xid == 0
        || secondary.checkpoint_xid == 0
        || !uuid_matches
        || primary.first_volume_object_id.is_none_or(|oid| oid == 0)
        || primary.first_volume_object_id != secondary.first_volume_object_id
        || primary_block.len() != secondary_block.len()
        || primary_block.len() != primary.block_size as usize
    {
        return false;
    }
    let lower = primary.checkpoint_xid.min(secondary.checkpoint_xid);
    let higher = primary.checkpoint_xid.max(secondary.checkpoint_xid);
    if lower == u64::MAX || higher != lower + 1 {
        return false;
    }
    primary_block.iter().zip(secondary_block).enumerate().all(|(index, (a, b))| (0x10..0x18).contains(&index) || a == b)
}

/// `TryReadGptPartitions(deviceId)`: the first valid GPT at 512- or 4096-byte sectors.
pub fn try_read_gpt_partitions(device_id: &str) -> Option<Vec<GptPartitionInfo>> {
    for sector in PROBE_SECTOR_SIZES {
        let Some(header) = try_read_bytes(device_id, sector, sector as usize) else { continue };
        if header.len() < 92 || &header[..8] != b"EFI PART" {
            continue;
        }
        let header_checksum_valid = has_valid_gpt_header_checksum(&header);
        let entry_count = u32_at(&header, 80);
        let entry_size = u32_at(&header, 84) as usize;
        if entry_count == 0 || !(128..=4096).contains(&entry_size) {
            continue;
        }
        let capped = entry_count.min(MAX_GPT_ENTRIES_TO_READ) as usize;
        let entries_length = capped * entry_size;
        let Some(entries_offset) = u64_at(&header, 72).checked_mul(sector) else { continue };
        let Some(entries) = try_read_bytes(device_id, entries_offset, entries_length) else { continue };
        if entries.len() < entries_length {
            continue;
        }
        let entries_checksum_valid = entry_count <= MAX_GPT_ENTRIES_TO_READ && {
            let stored = u32_at(&header, 88);
            stored != 0 && compute_crc32(&entries) == stored
        };
        let identity_metadata_trusted = header_checksum_valid && entries_checksum_valid;
        let mut partitions = Vec::new();
        for (index, entry) in entries.chunks_exact(entry_size).enumerate() {
            if entry[..16].iter().all(|&b| b == 0) {
                continue;
            }
            let start_lba = u64_at(entry, 32);
            let end_lba = u64_at(entry, 40);
            if start_lba == 0 || end_lba < start_lba {
                continue;
            }
            let Some(start_offset_bytes) = start_lba.checked_mul(sector) else { continue };
            let units: Vec<u16> = entry[56..128].as_chunks::<2>().0.iter().map(|u| u16::from_le_bytes(*u)).collect();
            let partition_name = String::from_utf16_lossy(&units).trim_end_matches(['\0', ' ']).to_string();
            partitions.push(GptPartitionInfo {
                partition_number: index as i32 + 1,
                partition_type_guid: Guid::from_bytes_le(entry[..16].try_into().expect("16 bytes")),
                partition_unique_guid: Guid::from_bytes_le(entry[16..32].try_into().expect("16 bytes")),
                identity_metadata_trusted,
                start_offset_bytes,
                partition_name,
            });
        }
        return Some(partitions);
    }
    None
}

pub fn normalize_discovered_volume_name(raw_name: &str, allow_default_main: bool, partition_number: i32) -> String {
    let sanitized = raw_name.replace('|', "_");
    let sanitized = sanitized.trim();
    if !sanitized.is_empty() {
        return sanitized.to_string();
    }
    if allow_default_main {
        DEFAULT_MAIN_VOLUME_NAME.to_string()
    } else {
        format!("Partition{partition_number}")
    }
}

/// `DiscoverLegacyVolumes(deviceId)`: a container at offset zero, or every GPT partition of the
/// APFS type that holds a readable container superblock.
pub fn discover_legacy_volumes(device_id: &str) -> Vec<LegacyDiscoveredVolume> {
    if let Some(header) = try_read_apfs_container_header(device_id, 0) {
        return vec![LegacyDiscoveredVolume {
            volume_name: DEFAULT_MAIN_VOLUME_NAME.into(),
            device_offset_bytes: 0,
            partition_unique_guid: None,
            container_header: header,
            allow_partitionless_identity: !is_raw_physical_device_path(device_id),
        }];
    }
    let Some(partitions) = try_read_gpt_partitions(device_id) else { return Vec::new() };
    let apfs_type = Guid::from_bytes_le(APFS_PARTITION_TYPE);
    let apfs: Vec<(GptPartitionInfo, ApfsContainerHeader)> = partitions
        .into_iter()
        .filter(|p| p.partition_type_guid == apfs_type)
        .filter_map(|p| try_read_apfs_container_header(device_id, p.start_offset_bytes).map(|header| (p, header)))
        .collect();
    let single = apfs.len() == 1;
    let mut used = HashSet::new();
    apfs.into_iter()
        .map(|(partition, container_header)| {
            let base = normalize_discovered_volume_name(&partition.partition_name, single, partition.partition_number);
            let mut volume_name = base.clone();
            let mut suffix = 2;
            while !used.insert(IgnoreCaseKey::from(volume_name.as_str())) {
                volume_name = format!("{base}_{suffix}");
                suffix += 1;
            }
            LegacyDiscoveredVolume {
                volume_name,
                device_offset_bytes: partition.start_offset_bytes,
                partition_unique_guid: partition.identity_metadata_trusted.then_some(partition.partition_unique_guid),
                container_header,
                allow_partitionless_identity: false,
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::TempDir;

    /// A container superblock block (`size` bytes) with a valid object checksum.
    pub(crate) fn nxsb(size: usize, xid: u64, uuid: [u8; 16], first_oid: u64) -> Vec<u8> {
        let mut block = vec![0u8; size];
        block[0x10..0x18].copy_from_slice(&xid.to_le_bytes());
        block[0x20..0x24].copy_from_slice(&NXSB_MAGIC.to_le_bytes());
        block[0x24..0x28].copy_from_slice(&(size as u32).to_le_bytes());
        block[0x28..0x30].copy_from_slice(&1024u64.to_le_bytes());
        block[0x48..0x58].copy_from_slice(&uuid);
        block[0xA0..0xA8].copy_from_slice(&7u64.to_le_bytes());
        block[0xB8..0xC0].copy_from_slice(&first_oid.to_le_bytes());
        let checksum = compute_apfs_object_checksum(&block[8..]);
        block[..8].copy_from_slice(&checksum.to_le_bytes());
        block
    }

    /// A 512-byte-sector GPT image with one partition per `(type, name, start_lba)`.
    pub(crate) fn gpt_image(partitions: &[([u8; 16], &str, u64)], size: usize) -> Vec<u8> {
        let mut image = vec![0u8; size];
        let mut entries = vec![0u8; 128 * 128];
        for (index, (kind, name, start)) in partitions.iter().enumerate() {
            let entry = &mut entries[index * 128..(index + 1) * 128];
            entry[..16].copy_from_slice(kind);
            entry[16] = index as u8 + 1;
            entry[32..40].copy_from_slice(&start.to_le_bytes());
            entry[40..48].copy_from_slice(&(start + 100).to_le_bytes());
            for (i, unit) in name.encode_utf16().enumerate() {
                entry[56 + 2 * i..58 + 2 * i].copy_from_slice(&unit.to_le_bytes());
            }
        }
        let mut header = vec![0u8; 92];
        header[..8].copy_from_slice(b"EFI PART");
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&128u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        header[88..92].copy_from_slice(&compute_crc32(&entries).to_le_bytes());
        let crc = compute_crc32(&header);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        image[512..604].copy_from_slice(&header);
        image[1024..1024 + entries.len()].copy_from_slice(&entries);
        image
    }

    #[test]
    fn checksums_match_the_reference_values() {
        assert_eq!(compute_crc32(b"123456789"), 0xCBF4_3926);
        let block = nxsb(4096, 5, [1; 16], 1026);
        assert!(has_valid_apfs_object_checksum(&block));
        let mut broken = block.clone();
        broken[100] ^= 1;
        assert!(!has_valid_apfs_object_checksum(&broken));
    }

    #[test]
    fn a_container_at_offset_zero_is_one_main_volume_with_its_identity() {
        let dir = TempDir::new("layout-direct");
        let path = dir.join("direct.img");
        let mut image = nxsb(4096, 5, [0xAB; 16], 1026);
        image.extend(vec![0u8; 4096]);
        std::fs::write(&path, &image).unwrap();
        let volumes = discover_legacy_volumes(&path);
        assert_eq!(volumes.len(), 1);
        let volume = &volumes[0];
        assert_eq!((volume.volume_name.as_str(), volume.device_offset_bytes), ("Main", 0));
        assert!(volume.allow_partitionless_identity && volume.container_header.identity_metadata_trusted);
        assert_eq!(volume.container_header.container_uuid.as_deref(), Some("ABABABABABABABABABABABABABABABAB"));
        assert_eq!(volume.container_header.first_volume_object_id, Some(1026));
    }

    #[test]
    fn the_newer_of_two_matching_superblocks_is_selected() {
        let dir = TempDir::new("layout-secondary");
        let path = dir.join("two.img");
        let mut image = nxsb(4096, 5, [0x11; 16], 1026);
        image.extend(nxsb(4096, 9, [0x11; 16], 1026));
        std::fs::write(&path, &image).unwrap();
        assert_eq!(try_read_apfs_container_header(&path, 0).unwrap().checkpoint_xid, 9);
    }

    #[test]
    fn gpt_apfs_partitions_get_trusted_guids_offsets_and_unique_names() {
        let dir = TempDir::new("layout-gpt");
        let path = dir.join("gpt.img");
        let other = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];
        let mut image = gpt_image(&[(other, "EFI", 40), (APFS_PARTITION_TYPE, "Data", 64), (APFS_PARTITION_TYPE, "data", 80)], 64 * 1024);
        for lba in [64usize, 80] {
            image[lba * 512..lba * 512 + 4096].copy_from_slice(&nxsb(4096, 3, [lba as u8; 16], 1024));
        }
        std::fs::write(&path, &image).unwrap();
        let partitions = try_read_gpt_partitions(&path).unwrap();
        assert_eq!(partitions.len(), 3);
        assert!(partitions.iter().all(|p| p.identity_metadata_trusted));
        let volumes = discover_legacy_volumes(&path);
        let names: Vec<_> = volumes.iter().map(|v| (v.volume_name.as_str(), v.device_offset_bytes)).collect();
        assert_eq!(names, [("Data", 64 * 512), ("data_2", 80 * 512)]);
        assert_eq!(volumes[0].partition_unique_guid, Some(partitions[1].partition_unique_guid));
        assert!(!volumes[0].allow_partitionless_identity);
    }

    #[test]
    fn a_corrupt_partition_table_keeps_offsets_but_drops_trusted_guids() {
        let dir = TempDir::new("layout-gpt-bad");
        let path = dir.join("gpt.img");
        let mut image = gpt_image(&[(APFS_PARTITION_TYPE, "", 64)], 64 * 1024);
        image[64 * 512..64 * 512 + 4096].copy_from_slice(&nxsb(4096, 3, [9; 16], 1024));
        image[512 + 16] ^= 0xFF;
        std::fs::write(&path, &image).unwrap();
        let volumes = discover_legacy_volumes(&path);
        assert_eq!(volumes.len(), 1);
        assert_eq!((volumes[0].volume_name.as_str(), volumes[0].partition_unique_guid), ("Main", None));
    }

    #[test]
    fn names_and_paths_follow_the_csharp_spelling() {
        assert_eq!(normalize_discovered_volume_name(" a|b ", false, 3), "a_b");
        assert_eq!(normalize_discovered_volume_name("  ", false, 3), "Partition3");
        assert_eq!(build_native_volume_path(r"D:\x.img", "Main"), r"D:\x.img\ApfsAccess_Volumes\Main");
        assert_eq!(create_volume_id(r"D:\x.img", "Main"), r"D:\x.img|Main");
        assert_eq!(build_device_display_name(r"D:\dir\x.img"), "APFS Image (x.img)");
        assert!(is_raw_physical_device_path(r"\\?\physicaldrive3") && !is_raw_physical_device_path(r"D:\x.img"));
    }

    #[test]
    fn an_image_fingerprint_tracks_length_and_write_time() {
        let dir = TempDir::new("layout-fingerprint");
        let path = dir.join("f.img");
        std::fs::write(&path, [0u8; 10]).unwrap();
        let first = try_get_discovery_fingerprint(&path).unwrap();
        assert_eq!(first.kind, "file");
        assert!(first.value.starts_with("10:"));
        std::fs::write(&path, [0u8; 11]).unwrap();
        assert_ne!(try_get_discovery_fingerprint(&path).unwrap(), first);
        assert!(try_get_discovery_fingerprint(&dir.join("missing.img")).is_none());
        assert!(try_get_discovery_fingerprint(dir.path()).is_none());
    }
}
