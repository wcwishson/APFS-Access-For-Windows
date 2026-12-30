//! A volume of a drive from finding it to pulling it out, on an image file that carries the name of
//! a drive which does not exist. Never opens a real drive. Ignored by default; needs the variables
//! `APFSACCESS_LIVE_TOOLS` and `APFSACCESS_LIVE_ROOT` of `tests/live_service.rs`, and K: free.

use super::*;
use apfs_backend::native_apfs_backend::{BackendSeams, NativeApfsBackend};
use apfs_ipc::selected_target;
use apfs_model::credential::SupervisedCredential;
use apfs_model::options::ServiceHostOptions;

const PASSWORD: &str = "a password only this test uses";

/// Writes the stored encrypted image: offset, length and bytes of everything in it that is not zero.
fn unpack_encrypted(target: &Path) {
    use std::os::windows::fs::FileExt;
    let runs = "../../../src-native/ApfsAccess.ApfsRwEngine/tests/fixtures/encrypted-64mb.runs";
    let runs = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(runs)).unwrap();
    let image = std::fs::File::create(target).unwrap();
    image.set_len(64 << 20).unwrap();
    let mut rest = runs.as_slice();
    while let Some((head, more)) = rest.split_at_checked(12) {
        let offset = u64::from_le_bytes(head[..8].try_into().unwrap());
        let (bytes, next) = more.split_at(u32::from_le_bytes(head[8..].try_into().unwrap()) as usize);
        assert_eq!(image.seek_write(bytes, offset).unwrap(), bytes.len());
        rest = next;
    }
}

/// A drive with one APFS partition that starts at `start` and holds the container `inside`.
fn write_drive(target: &Path, start: usize, inside: &[u8]) {
    const SECTOR: usize = 512;
    let mut bytes = vec![0x5A; start + inside.len() + 40 * SECTOR];
    bytes[..34 * SECTOR].fill(0);
    let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
    put(start, inside);
    let entries = 2 * SECTOR;
    put(entries, &[0xEF, 0x57, 0x34, 0x7C, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43, 0xEC, 0xAC]);
    put(entries + 16, &[7; 16]);
    put(entries + 32, &((start / SECTOR) as u64).to_le_bytes());
    put(entries + 40, &(((start + inside.len()) / SECTOR - 1) as u64).to_le_bytes());
    let end = (bytes.len() / SECTOR - 1) as u64;
    let checksum = layout::compute_crc32(&bytes[entries..entries + 128 * 128]);
    let mut header = [0u8; 92];
    header[..16].copy_from_slice(b"EFI PART\0\0\x01\0\x5C\0\0\0");
    for (at, value) in [(24, 1), (32, end), (40, 34), (48, end - 33), (72, 2)] {
        header[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    header[56..72].fill(9);
    for (at, value) in [(80, 128), (84, 128), (88, checksum)] {
        header[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let checksum = layout::compute_crc32(&header);
    header[16..20].copy_from_slice(&checksum.to_le_bytes());
    bytes[SECTOR..SECTOR + 92].copy_from_slice(&header);
    std::fs::write(target, bytes).unwrap();
}

/// Gives a file the name of a drive that does not exist, so that it is opened like one.
struct NamedDrive(Vec<u16>);

impl NamedDrive {
    const DEVICE: &str = r"\\.\PhysicalDrive97";

    fn new(file: &Path) -> NamedDrive {
        use windows_sys::Win32::Storage::FileSystem::{DefineDosDeviceW, QueryDosDeviceW, DDD_RAW_TARGET_PATH};
        let wide = |text: String| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (name, target) = (wide("PhysicalDrive97".into()), wide(format!(r"\??\{}", file.display())));
        let mut found = [0u16; 512];
        assert_eq!(unsafe { QueryDosDeviceW(name.as_ptr(), found.as_mut_ptr(), 512) }, 0, "there is a drive with this number");
        assert_ne!(unsafe { DefineDosDeviceW(DDD_RAW_TARGET_PATH, name.as_ptr(), target.as_ptr()) }, 0);
        NamedDrive(name)
    }
}

impl Drop for NamedDrive {
    fn drop(&mut self) {
        use windows_sys::Win32::Storage::FileSystem::{DefineDosDeviceW, DDD_REMOVE_DEFINITION};
        unsafe { DefineDosDeviceW(DDD_REMOVE_DEFINITION, self.0.as_ptr(), std::ptr::null()) };
    }
}

fn password(text: &str) -> SupervisedCredentialSet {
    let secret: Vec<u16> = text.encode_utf16().collect();
    SupervisedCredentialSet::own(SupervisedCredential::from_secret_utf16(&secret).unwrap(), None)
}

/// The drive as the app lists it. Windows knows no such drive, so its file is looked at instead.
fn connected(file: &Path) -> Vec<DeviceInventory> {
    let file = file.to_string_lossy().into_owned();
    let options = ServiceHostOptions {
        native_device_candidates: vec![file.clone()],
        native_auto_discover_physical_drives: false,
        ..ServiceHostOptions::default()
    };
    let seen = NativeApfsBackend::with_seams(options, BackendSeams::default()).unwrap().probe_inventory(true, &CancelToken::none()).unwrap();
    let name = |text: &str| serde_json::to_string(text).unwrap();
    serde_json::from_str(&serde_json::to_string(&seen).unwrap().replace(&name(&file), &name(NamedDrive::DEVICE))).unwrap()
}

#[test]
#[ignore = "needs WinFsp and a native build"]
fn a_volume_of_a_drive_is_only_read() {
    let tools = PathBuf::from(std::env::var_os("APFSACCESS_LIVE_TOOLS").expect("the native programs"));
    let root = PathBuf::from(std::env::var_os("APFSACCESS_LIVE_ROOT").expect("a folder")).join(format!("drive-{}", std::process::id()));
    let packaged = std::env::current_exe().unwrap().with_file_name("native");
    std::fs::create_dir_all(&packaged).unwrap();
    for tool in ["ApfsObserver.exe", "ApfsEncryptedReadTool.exe"] {
        std::fs::copy(tools.join(tool), packaged.join(tool)).unwrap();
    }
    std::fs::create_dir_all(&root).unwrap();
    assert!(!Path::new("K:\\").exists(), "K: is in use");
    let images = Images::new(Settings {
        mount_program: Some(tools.join("ApfsAccess.FsHost.exe").to_string_lossy().into_owned()),
        journals: Some(root.join("j").to_string_lossy().into_owned()),
        may_write: true,
        start_limit: Duration::from_secs(60),
        stop_limit: Duration::from_secs(20),
    });
    let none = CancelToken::none();
    let find = |source: &str| find_volumes(source, &none).unwrap().remove(0);

    // Some files first, while it is still an image.
    let (image, file) = (root.join("a.img"), root.join("drive.img"));
    unpack_encrypted(&image);
    let content: Vec<u8> = (0..5_000_001u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let profile = find(&image.to_string_lossy()).writable().unwrap().profile;
    images.register(&profile, &[]).unwrap();
    images.unlock(&profile, 'K', &mut password(PASSWORD), &none).unwrap();
    std::fs::write("K:\\large.bin", &content).unwrap();
    std::fs::create_dir("K:\\folder").unwrap();
    std::fs::write("K:\\folder\\small.txt", "in a folder").unwrap();
    let closed = images.stop("K:\\").unwrap();
    assert!(closed.success, "{closed:?}");

    // A partition need not start at a multiple of 4096.
    write_drive(&file, 2049 * 512, &std::fs::read(&image).unwrap());
    let before = std::fs::read(&file).unwrap();
    let plain = connected(&file);
    let drive = NamedDrive::new(&file);
    let profile = find(NamedDrive::DEVICE).profile;
    let volume = &plain[0].volumes[0];
    assert!(volume.is_encrypted && volume.device_id == NamedDrive::DEVICE, "{volume:#?}");
    assert_eq!((profile.store_offset, profile.volume_id().unwrap()), (2049 * 512, volume.volume_id.clone()));
    assert!(profile.is_valid() && !Profile { writable: true, ..profile.clone() }.is_valid());
    assert!(find(NamedDrive::DEVICE).writable().is_err());

    assert!(images.register(&profile, &[]).is_err(), "it is not connected");
    images.register(&profile, &plain).unwrap();
    let seen = || {
        let mut devices = plain.clone();
        images.show_in(&mut devices);
        assert!(devices.len() == 1 && devices[0].volumes.len() == 1);
        assert!(selected_target::matches(&devices, &selected_target::for_image(&profile)).unwrap());
        devices[0].volumes[0].encryption_state
    };
    let uuid = Some(profile.container_uuid.as_str());
    assert!(seen() == Some(State::Locked) && !images.reads_drive(uuid));
    let wrong = images.unlock(&profile, 'K', &mut password("not-the-invented-password"), &none).unwrap_err();
    assert_eq!(wrong.to_string(), "The password is not right.");
    images.unlock(&profile, 'K', &mut password(PASSWORD), &none).unwrap();
    images.set_state(&profile, State::Unlocked);
    assert!(seen() == Some(State::Unlocked) && images.reads_drive(uuid));
    assert_eq!(look_at_mount("K:\\"), Ok(Some(false)));
    let clock = Instant::now();
    assert!(std::fs::read("K:\\large.bin").unwrap() == content);
    println!("5 MB read in {:?}", clock.elapsed());
    assert_eq!(std::fs::read_to_string("K:\\folder\\small.txt").unwrap(), "in a folder");
    assert!(std::fs::write("K:\\refused.txt", "x").is_err() && std::fs::remove_file("K:\\large.bin").is_err());
    assert!(images.register(&profile, &plain).is_err(), "it is open");
    let closed = images.stop("K:\\").unwrap();
    assert!(closed.success && look_at_mount("K:\\") == Ok(None) && !images.reads_drive(uuid), "{closed:?}");

    // Pulled out while it is open, it closes without a complaint and opens again when it is back.
    images.unlock(&profile, 'K', &mut password(PASSWORD), &none).unwrap();
    drop(drive);
    let closed = images.stop("K:\\").unwrap();
    assert!(closed.success && look_at_mount("K:\\") == Ok(None), "{closed:?}");
    assert!(images.unlock(&profile, 'K', &mut password(PASSWORD), &none).is_err());
    let drive = NamedDrive::new(&file);
    images.register(&find(NamedDrive::DEVICE).profile, &plain).unwrap();
    images.unlock(&profile, 'K', &mut password(PASSWORD), &none).unwrap();
    assert!(std::fs::read("K:\\large.bin").unwrap() == content);
    assert!(images.stop("K:\\").unwrap().success);
    drop(drive);
    assert!(std::fs::read(&file).unwrap() == before, "the drive was written to");
    std::fs::remove_dir_all(&root).unwrap();
}
