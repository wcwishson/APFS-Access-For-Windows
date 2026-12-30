//! What Windows knows about the disks of this PC: which there are, how they are divided and which
//! ones Windows or this program run from. Everything here asks Windows; no disk is opened for
//! reading or writing, so a drive that is in use is not disturbed.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};
use windows_sys::Win32::System::ProcessStatus::{K32EnumPageFilesW, ENUM_PAGE_FILE_INFORMATION};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::drives::{
    format_physical_drive_path, logical_drive_mask, read_descriptor_string, setup_api_disks,
    StoragePropertyQuery, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY,
    SHARE_READ_WRITE_DELETE,
};
use crate::files::{create_file, OPEN_EXISTING};
use crate::wide::{to_wide_nul, until_nul};

const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
const DRIVE_REMOTE: u32 = 4;
/// The connections drive management accepts; see `LocalDiskBus` in the engine.
const LOCAL_BUSES: [u32; 11] = [1, 3, 4, 7, 8, 10, 11, 12, 13, 17, 19];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Partition {
    pub start: u64,
    pub size: u64,
    /// In words, such as "APFS" or "Windows".
    pub kind: String,
    /// The drive letter and label Windows shows for it, or its name in the partition table.
    pub name: String,
}

/// One disk. The identity is spelled the way the engine's programs compare it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Disk {
    pub device: String,
    pub instance: String,
    pub vendor: String,
    pub product: String,
    pub serial: String,
    pub bus: u32,
    pub size: u64,
    /// The end of the space partitions may use.
    pub usable_end: u64,
    /// How the disk is divided, as people call it; empty when it is not.
    pub map: String,
    pub partitions: Vec<Partition>,
}

impl Disk {
    pub fn name(&self) -> String {
        let name = format!("{} {}", self.vendor, self.product).trim().to_string();
        if name.is_empty() { "Unnamed drive".into() } else { name }
    }

    pub fn connection(&self) -> &'static str {
        match self.bus {
            1 | 10 => "SCSI",
            3 | 11 => "SATA",
            4 => "FireWire",
            7 => "USB",
            8 => "RAID",
            12 | 13 => "SD card",
            17 => "NVMe",
            19 => "UFS",
            _ => "Virtual",
        }
    }

    pub fn is_external(&self) -> bool {
        [4, 7, 12, 13].contains(&self.bus)
    }

    pub fn is_local(&self) -> bool {
        LOCAL_BUSES.contains(&self.bus)
    }
}

/// The disks that must never be changed, by number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostDisks {
    pub windows: Vec<u32>,
    pub page_files: Vec<u32>,
    pub program: Vec<u32>,
}

/// Runs a query that needs no access to the device itself.
fn query(path: &str, code: u32, input: Option<&StoragePropertyQuery>, capacity: usize) -> Option<Vec<u8>> {
    let handle = create_file(path, 0, SHARE_READ_WRITE_DELETE, OPEN_EXISTING, 0).ok()?;
    let mut buffer = vec![0u8; capacity];
    let mut returned = 0u32;
    let given = input.map_or(std::ptr::null(), |input| std::ptr::from_ref(input).cast::<c_void>());
    let length = input.map_or(0, |_| std::mem::size_of::<StoragePropertyQuery>()) as u32;
    // SAFETY: the handle is live; input and output are valid for the lengths passed.
    let ok = unsafe {
        let output = buffer.as_mut_ptr().cast();
        DeviceIoControl(handle.as_raw_handle(), code, given, length, output, capacity as u32, &mut returned, std::ptr::null_mut())
    };
    buffer.truncate(returned as usize);
    (ok != 0).then_some(buffer)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// Vendor, product, serial number and connection from a `STORAGE_DEVICE_DESCRIPTOR`.
fn read_descriptor(bytes: &[u8], disk: &mut Disk) -> Option<()> {
    let text = |field| read_descriptor_string(bytes, field).unwrap_or_default().trim_matches(' ').to_string();
    disk.bus = u32_at(bytes, 28)?;
    (disk.vendor, disk.product, disk.serial) = (text(12), text(16), text(24));
    Some(())
}

/// The partitions and the usable end of a `DRIVE_LAYOUT_INFORMATION_EX`, each partition with its
/// number.
fn read_layout(bytes: &[u8], disk: &mut Disk) -> Option<Vec<u32>> {
    const GPT: u32 = 1;
    let style = u32_at(bytes, 0)?;
    disk.usable_end = if style == GPT { u64_at(bytes, 24)?.checked_add(u64_at(bytes, 32)?)? } else { disk.size };
    disk.map = ["Master Boot Record", "GUID Partition Map"].get(style as usize).copied().unwrap_or_default().into();
    let mut found = Vec::new();
    for index in 0..u32_at(bytes, 4)? as usize {
        let entry = bytes.get(48 + index * 144..)?.get(..144)?;
        let (kind, name) = if style == GPT {
            let units: Vec<u16> = entry[72..].as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
            (gpt_kind(&entry[32..48]), String::from_utf16_lossy(until_nul(&units)))
        } else {
            (mbr_kind(entry[32]), String::new())
        };
        let (start, size) = (u64_at(entry, 8)?, u64_at(entry, 16)?);
        if size != 0 && !kind.is_empty() {
            found.push((u32_at(entry, 24)?, Partition { start, size, kind: kind.into(), name }));
        }
    }
    found.sort_by_key(|(_, partition)| partition.start);
    let (numbers, partitions) = found.into_iter().unzip();
    disk.partitions = partitions;
    Some(numbers)
}

fn gpt_kind(id: &[u8]) -> &'static str {
    match u32::from_le_bytes([id[0], id[1], id[2], id[3]]) {
        0x7C34_57EF => "APFS",
        0xEBD0_A0A2 => "Windows",
        0xC12A_7328 => "EFI",
        0xE3C9_E316 => "Reserved",
        0xDE94_BBA4 => "Windows recovery",
        0x4846_5300 => "Mac OS Extended",
        0x0FC6_3DAF => "Linux",
        _ => "Other",
    }
}

fn mbr_kind(id: u8) -> &'static str {
    match id {
        0 => "",
        1 | 4 | 6 | 7 | 0x0B | 0x0C | 0x0E => "Windows",
        0x83 => "Linux",
        0xAF => "Mac OS Extended",
        _ => "Other",
    }
}

/// Every disk of this PC. One that does not answer is left out: nothing can be offered for it.
pub fn list() -> Vec<Disk> {
    let letters = lettered_volumes();
    let mut disks = Vec::new();
    for (number, instance) in setup_api_disks() {
        let device = format_physical_drive_path(number);
        let mut disk = Disk { device: device.clone(), instance, ..Disk::default() };
        let mut read = || -> Option<()> {
            let ask = StoragePropertyQuery { property_id: 0, query_type: 0, additional_parameters: 0 };
            read_descriptor(&query(&device, IOCTL_STORAGE_QUERY_PROPERTY, Some(&ask), 4096)?, &mut disk)?;
            disk.size = u64_at(&query(&device, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, 512)?, 24)?;
            disk.usable_end = disk.size;
            // A brand-new disk has no partition table; that is not an error.
            let layout = query(&device, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, None, 48 + 144 * 128)?;
            for (number_on_disk, partition) in read_layout(&layout, &mut disk)?.into_iter().zip(&mut disk.partitions) {
                let shown = letters.iter().find(|(on, part, _)| (*on, *part) == (number as u32, number_on_disk));
                if let Some((_, _, name)) = shown {
                    partition.name = name.clone();
                }
            }
            Some(())
        };
        if read().is_some() || disk.size > 0 {
            disks.push(disk);
        }
    }
    disks.sort_by_key(|disk| disk.device.len());
    disks
}

/// Disk number, partition number and "E: Label" of every volume with a drive letter.
fn lettered_volumes() -> Vec<(u32, u32, String)> {
    let mask = logical_drive_mask();
    let letters = (0..26u8).filter(|bit| mask & (1 << bit) != 0).map(|bit| char::from(b'A' + bit));
    let found = letters.filter_map(|letter| {
        let answer = query(&format!(r"\\.\{letter}:"), IOCTL_STORAGE_GET_DEVICE_NUMBER, None, 12)?;
        let mut label = [0u16; 64];
        let root = to_wide_nul(&format!(r"{letter}:\"));
        let nothing = std::ptr::null_mut;
        // SAFETY: the root is NUL-terminated and `label` is writable for the length passed.
        unsafe { GetVolumeInformationW(root.as_ptr(), label.as_mut_ptr(), 64, nothing(), nothing(), nothing(), std::ptr::null_mut(), 0) };
        let label = String::from_utf16_lossy(until_nul(&label));
        (u32_at(&answer, 0)? == 7).then_some(())?;
        Some((u32_at(&answer, 4)?, u32_at(&answer, 8)?, format!("{letter}: {label}").trim_end().to_string()))
    });
    found.collect()
}

/// The volume a path starts with, as Windows can open it; `None` for anything that is not local.
fn volume_device(path: &str) -> Option<String> {
    let starts = |prefix: &str| path.get(..prefix.len()).is_some_and(|start| start.eq_ignore_ascii_case(prefix));
    if starts(r"\Device\") {
        let name = path[8..].split('\\').next().filter(|name| !name.is_empty())?;
        return Some(format!(r"\\?\GLOBALROOT\Device\{name}"));
    }
    let path = path.strip_prefix(r"\??\").unwrap_or(path);
    let bytes = path.as_bytes();
    let is_local = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes.len() == 2 || bytes[2] == b'\\');
    is_local.then(|| format!(r"\\.\{}", &path[..2]))
}

fn disks_of(path: &str) -> Option<Vec<u32>> {
    let answer = query(&volume_device(path)?, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, 8 + 24 * 128)?;
    let count = u32_at(&answer, 0)? as usize;
    (count > 0).then_some(())?;
    (0..count).map(|index| u32_at(&answer, 8 + index * 24)).collect()
}

unsafe extern "system" fn add_page_file(context: *mut c_void, _: *mut ENUM_PAGE_FILE_INFORMATION, name: *const u16) -> i32 {
    // SAFETY: `context` is the list handed to K32EnumPageFilesW below; `name` is NUL-terminated.
    let (found, name) = unsafe {
        let length = (0..).take_while(|at| *name.add(*at) != 0).count();
        (&mut *context.cast::<Option<Vec<u32>>>(), String::from_utf16_lossy(std::slice::from_raw_parts(name, length)))
    };
    match (found.as_mut(), disks_of(&name)) {
        (Some(found), Some(disks)) => found.extend(disks),
        _ => *found = None,
    }
    1
}

/// `None` when any answer is missing: then every disk counts as one Windows runs from.
pub fn host_disks() -> Option<HostDisks> {
    let mut text = vec![0u16; 32768];
    // SAFETY: `text` is writable for the length passed.
    let length = unsafe { GetSystemWindowsDirectoryW(text.as_mut_ptr(), text.len() as u32) } as usize;
    let mut windows = disks_of(&String::from_utf16_lossy(text.get(..length).filter(|t| !t.is_empty())?))?;
    // The partition the firmware started Windows from can be on another disk.
    let (key, value) = (to_wide_nul(r"SYSTEM\Setup"), to_wide_nul("SystemPartition"));
    let mut bytes = (text.len() * 2) as u32;
    // SAFETY: both names are NUL-terminated and `text` is writable for `bytes`.
    let read = unsafe {
        let buffer = text.as_mut_ptr().cast();
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buffer, &mut bytes)
    };
    (read == ERROR_SUCCESS).then_some(())?;
    windows.extend(disks_of(&String::from_utf16_lossy(until_nul(&text)))?);

    let mut page_files: Option<Vec<u32>> = Some(Vec::new());
    // SAFETY: the callback runs before the call returns and gets exactly this list.
    let listed = unsafe { K32EnumPageFilesW(Some(add_page_file), std::ptr::from_mut(&mut page_files).cast()) };
    let page_files = page_files.filter(|_| listed != 0)?;

    let program = std::env::current_exe().ok()?.to_string_lossy().into_owned();
    let program = program.strip_prefix(r"\\?\").filter(|rest| volume_device(rest).is_some()).unwrap_or(&program);
    let root = to_wide_nul(program.get(..3)?);
    // SAFETY: the root is NUL-terminated.
    let is_remote = program.starts_with(r"\\") || unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOTE;
    let program = if is_remote { Vec::new() } else { disks_of(program)? };
    Some(HostDisks { windows, page_files, program })
}

/// Why this disk is never changed, in words; `None` when it may be.
pub fn protection(disk: &Disk, host: Option<&HostDisks>) -> Option<&'static str> {
    let Some(host) = host else {
        return Some("APFS Access could not find out which disk Windows runs from, so it changes none.");
    };
    // Only the number names a disk in these lists; a disk without one is not trusted.
    let Some(number) = crate::drives::try_parse_physical_drive_number(Some(&disk.device)) else {
        return Some("Windows gives no number for this disk, so it is left alone.");
    };
    let is_in = |disks: &[u32]| disks.contains(&(number as u32));
    if is_in(&host.windows) {
        Some("Windows runs from this disk, so it cannot be changed here.")
    } else if is_in(&host.page_files) {
        Some("Windows keeps a page file on this disk, so it cannot be changed here.")
    } else if is_in(&host.program) {
        Some("APFS Access itself runs from this disk, so it cannot be changed here.")
    } else if !disk.is_local() {
        Some("Only drives connected directly to this PC can be changed, not network, virtual or pooled disks.")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(style: u32, usable: (u64, u64), entries: &[(u64, u64, u32, [u8; 4], &str)]) -> Vec<u8> {
        let mut bytes = vec![0u8; 48 + entries.len() * 144];
        bytes[..4].copy_from_slice(&style.to_le_bytes());
        bytes[4..8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        bytes[24..32].copy_from_slice(&usable.0.to_le_bytes());
        bytes[32..40].copy_from_slice(&usable.1.to_le_bytes());
        for (entry, (start, size, number, kind, name)) in bytes[48..].chunks_mut(144).zip(entries) {
            entry[8..16].copy_from_slice(&start.to_le_bytes());
            entry[16..24].copy_from_slice(&size.to_le_bytes());
            entry[24..28].copy_from_slice(&number.to_le_bytes());
            entry[32..36].copy_from_slice(kind);
            for (at, unit) in name.encode_utf16().enumerate() {
                entry[72 + at * 2..74 + at * 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
        bytes
    }

    #[test]
    fn a_partition_table_is_read_in_the_order_of_the_disk() {
        let mut disk = Disk { size: 1000, ..Disk::default() };
        let apfs = [0xEF, 0x57, 0x34, 0x7C];
        let bytes = layout(1, (34, 900), &[(500, 100, 2, apfs, "Mac"), (34, 200, 1, [0x28, 0x73, 0x2A, 0xC1], "")]);
        assert_eq!(read_layout(&bytes, &mut disk), Some(vec![1, 2]));
        assert_eq!(disk.usable_end, 934);
        assert_eq!(disk.partitions[1], Partition { start: 500, size: 100, kind: "APFS".into(), name: "Mac".into() });
        assert_eq!(disk.partitions[0].kind, "EFI");
        // An old partition table lists four entries, used or not.
        let old = layout(0, (0, 0), &[(1, 10, 1, [7, 0, 0, 0], ""), (0, 0, 0, [0; 4], "")]);
        assert_eq!(read_layout(&old, &mut disk), Some(vec![1]));
        assert_eq!((disk.usable_end, disk.partitions[0].kind.as_str()), (1000, "Windows"));
        assert_eq!(read_layout(&bytes[..100], &mut disk), None, "a cut-off answer");
    }

    #[test]
    fn a_descriptor_gives_the_identity() {
        let mut bytes = vec![0u8; 40];
        bytes[28..32].copy_from_slice(&7u32.to_le_bytes());
        for (field, text) in [(12, " Samsung "), (16, "Portable T7"), (24, "S123456")] {
            let at = bytes.len() as u32;
            bytes[field..field + 4].copy_from_slice(&at.to_le_bytes());
            bytes.extend(text.bytes().chain([0]));
        }
        let mut disk = Disk::default();
        read_descriptor(&bytes, &mut disk).unwrap();
        assert_eq!((disk.name().as_str(), disk.serial.as_str(), disk.connection()), ("Samsung Portable T7", "S123456", "USB"));
        assert_eq!(Disk::default().name(), "Unnamed drive");
    }

    #[test]
    fn volumes_are_named_the_way_the_engine_does() {
        for (path, device) in [
            (r"C:\Windows", Some(r"\\.\C:")),
            (r"\??\D:\pagefile.sys", Some(r"\\.\D:")),
            (r"\Device\HarddiskVolume3\pagefile.sys", Some(r"\\?\GLOBALROOT\Device\HarddiskVolume3")),
            (r"\Device\", None),
            (r"\\server\share\app.exe", None),
            ("C:relative", None),
            ("", None),
        ] {
            assert_eq!(volume_device(path).as_deref(), device, "{path}");
        }
    }

    #[test]
    fn a_disk_is_only_free_when_everything_is_known() {
        let disk = |number: u32, bus| Disk { device: format!(r"\\.\PhysicalDrive{number}"), bus, ..Disk::default() };
        let host = HostDisks { windows: vec![0], page_files: vec![1], program: vec![2] };
        assert!(protection(&disk(3, 7), None).unwrap().contains("could not find out"));
        for (number, word) in [(0, "Windows runs"), (1, "page file"), (2, "itself")] {
            assert!(protection(&disk(number, 17), Some(&host)).unwrap().contains(word));
        }
        assert!(protection(&disk(3, 14), Some(&host)).unwrap().contains("directly"));
        assert!(protection(&Disk { device: "disk".into(), bus: 7, ..Disk::default() }, Some(&host)).is_some());
        assert_eq!(protection(&disk(3, 7), Some(&host)), None);
    }
}
