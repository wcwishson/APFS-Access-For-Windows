//! The real thing on an image file: find the volume, mount it through the real FsHost, copy
//! files in, eject, mount again and compare. Never touches a physical drive.
//!
//! Needs WinFsp and a native build, so it is ignored by default:
//! `APFSACCESS_LIVE_TOOLS` (folder with ApfsAccess.FsHost and ApfsObserver),
//! `APFSACCESS_LIVE_IMAGE` and `APFSACCESS_LIVE_IMAGE_TWO` (APFS images with one and two volumes;
//! private copies are used), `APFSACCESS_LIVE_ROOT` (a
//! scratch folder), then
//! `cargo test -p apfs-backend --test live_mount -- --ignored --nocapture`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Once};
use std::time::Instant;

use apfs_backend::cancel::CancelToken;
use apfs_backend::native_apfs_backend::{BackendSeams, NativeApfsBackend};
use apfs_model::models::{MountAccessMode, MountRequest, MountResult, VolumeInfo};
use apfs_model::options::ServiceHostOptions;

fn setting(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

fn shipped_options() -> ServiceHostOptions {
    let settings = Path::new(env!("CARGO_MANIFEST_DIR")).join("../apfs-service/appsettings.json");
    let document: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(settings).unwrap()).unwrap();
    serde_json::from_value(document["Service"].clone()).unwrap()
}

fn content(index: usize) -> Vec<u8> {
    (0..16 * 1024 + index).map(|i| ((i * 31 + index * 7) % 251) as u8).collect()
}

fn write_files(folder: &Path, files: std::ops::Range<usize>) {
    let clock = Instant::now();
    std::fs::create_dir(folder).unwrap();
    for index in files.clone() {
        std::fs::write(folder.join(format!("file {index}.bin")), content(index)).unwrap();
    }
    println!("wrote {} files in {:?}", files.len(), clock.elapsed());
}

fn compare_files(folder: &Path, files: std::ops::Range<usize>) {
    for index in files {
        assert_eq!(std::fs::read(folder.join(format!("file {index}.bin"))).unwrap(), content(index), "file {index}");
    }
}

/// The app's backend on a private copy of one image. Live tests run one after another.
struct Live {
    backend: Arc<NativeApfsBackend>,
    volumes: Vec<VolumeInfo>,
    image: String,
    root: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

impl Live {
    fn open(image_setting: &str) -> Self {
        static TURN: Mutex<()> = Mutex::new(());
        static PREPARE: Once = Once::new();
        let turn = TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let base = setting("APFSACCESS_LIVE_ROOT").join(format!("live-{}", std::process::id()));
        PREPARE.call_once(|| {
            for (name, folder) in [
                ("TEMP", "tmp"),
                ("TMP", "tmp"),
                ("APFSACCESS_SPOOL_ROOT", "spool"),
                ("APFSACCESS_RUNTIME_ROOT", "runtime"),
                ("APFSACCESS_RECOVERY_ROOT", "recovery"),
            ] {
                let path = base.join(folder);
                std::fs::create_dir_all(&path).unwrap();
                // SAFETY: every test of this process waits here before it starts anything.
                unsafe { std::env::set_var(name, path) };
            }
            // Only tools packaged with the program are trusted to allow writing, as in the app.
            let packaged = std::env::current_exe().unwrap().with_file_name("native");
            std::fs::create_dir_all(&packaged).unwrap();
            std::fs::copy(setting("APFSACCESS_LIVE_TOOLS").join("ApfsObserver.exe"), packaged.join("ApfsObserver.exe")).unwrap();
        });
        let root = base.join(image_setting);
        let journals = root.join("journals").to_string_lossy().into_owned();
        std::fs::create_dir_all(&journals).unwrap();
        let image = root.join("live.img").to_string_lossy().into_owned();
        std::fs::copy(setting(image_setting), &image).unwrap();

        let host = setting("APFSACCESS_LIVE_TOOLS").join("ApfsAccess.FsHost.exe");
        let options = ServiceHostOptions {
            native_fs_host_path: Some(host.to_string_lossy().into_owned()),
            native_device_candidates: vec![image.clone()],
            native_auto_discover_physical_drives: false,
            native_write_allow_raw_physical_devices: false,
            management_journal_root: Some(journals),
            ..shipped_options()
        };
        let backend = NativeApfsBackend::with_seams(options, BackendSeams::default()).unwrap();
        let clock = Instant::now();
        let volumes = backend.probe_device(&image, &CancelToken::none()).unwrap().unwrap().volumes;
        println!("found {} volume(s) in {:?}", volumes.len(), clock.elapsed());
        Live { backend, volumes, image, root, _turn: turn }
    }

    fn request(&self, volume: usize, drive_letter: char) -> MountRequest {
        assert!(!Path::new(&format!("{drive_letter}:\\")).exists(), "drive {drive_letter}: is in use");
        let volume_id = self.volumes[volume].volume_id.clone();
        MountRequest { volume_id, drive_letter, access_mode: MountAccessMode::ReadWrite }
    }

    fn try_mount(&self, request: &MountRequest) -> MountResult {
        self.backend.mount(request, &CancelToken::none()).unwrap()
    }

    fn mount(&self, request: &MountRequest) -> MountResult {
        let clock = Instant::now();
        let result = self.try_mount(request);
        println!("mount {}: {:?}: {:?} {:?}", request.drive_letter, clock.elapsed(), result.diagnostic_code, result.error);
        assert!(result.success && result.write_enabled && result.mount_ready && !result.recovery_active, "{result:#?}");
        result
    }

    fn eject(&self, drive_letter: char) {
        let clock = Instant::now();
        let result = self.backend.unmount(&drive_letter.to_string(), &CancelToken::none()).unwrap();
        println!("eject {drive_letter}: {:?}: {:?}", clock.elapsed(), result.error);
        assert!(result.success && result.pending_durability_cleared, "{result:#?}");
        assert!(!Path::new(&format!("{drive_letter}:\\")).exists());
    }

    fn mounted_drives(&self) -> Vec<String> {
        let states = self.backend.mount_states(&CancelToken::none()).unwrap();
        for state in &states {
            assert!(state.mount_ready && state.access_mode == MountAccessMode::ReadWrite && !state.recovery_active, "{state:#?}");
            assert!(state.host_process_creation_time_file_time_utc > 0 && state.runtime_watermarks_known == Some(true), "{state:#?}");
        }
        let mut drives: Vec<_> = states.into_iter().map(|state| state.mount_point).collect();
        drives.sort();
        drives
    }

    fn close(self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
#[ignore = "needs WinFsp, a native build and an APFS image"]
fn finds_mounts_writes_ejects_and_remounts_an_image() {
    let live = Live::open("APFSACCESS_LIVE_IMAGE");
    let request = live.request(0, 'R');
    let folder = Path::new("R:\\Rust live test");

    live.mount(&request);
    assert_eq!(live.mounted_drives(), ["R:\\"]);
    let busy = live.try_mount(&request);
    assert_eq!(busy.diagnostic_code.as_deref(), Some("VolumeAlreadyInGroup"), "{busy:#?}");
    write_files(folder, 0..40);
    live.eject('R');
    assert!(live.mounted_drives().is_empty());

    live.mount(&request);
    compare_files(folder, 0..40);
    live.eject('R');

    let unknown = MountRequest { volume_id: format!("{}|No such volume", live.image), ..request };
    assert_eq!(live.try_mount(&unknown).diagnostic_code.as_deref(), Some("UnknownVolume"));
    live.close();
}

/// Two volumes of one container are served by one process: the second joins it while the first
/// is in use, each can be ejected alone, and both keep their own files.
#[test]
#[ignore = "needs WinFsp, a native build and an APFS image"]
fn two_volumes_of_one_container_share_an_owner() {
    let live = Live::open("APFSACCESS_LIVE_IMAGE_TWO");
    assert_eq!(live.volumes.len(), 2);
    let (first, second) = (live.request(0, 'R'), live.request(1, 'S'));
    let folders = [Path::new("R:\\First"), Path::new("S:\\Second")];

    let owner = live.mount(&first).host_process_id;
    write_files(folders[0], 0..10);
    let taken = live.try_mount(&MountRequest { drive_letter: 'R', ..second.clone() });
    assert_eq!(taken.diagnostic_code.as_deref(), Some("MountPointBusy"), "{taken:#?}");
    assert_eq!(live.mounted_drives(), ["R:\\"]);
    assert_eq!(live.mount(&second).host_process_id, owner);
    assert_eq!(live.mounted_drives(), ["R:\\", "S:\\"]);
    write_files(folders[1], 10..20);
    compare_files(folders[0], 0..10);

    live.eject('R');
    assert_eq!(live.mounted_drives(), ["S:\\"]);
    compare_files(folders[1], 10..20);
    live.mount(&first);
    compare_files(folders[0], 0..10);
    live.eject('S');
    live.eject('R');
    assert!(live.mounted_drives().is_empty());

    let both = live.backend.mount_volumes(&[first, second], &CancelToken::none()).unwrap();
    assert!(both.iter().all(|result| result.success && result.write_enabled), "{both:#?}");
    compare_files(folders[0], 0..10);
    compare_files(folders[1], 10..20);
    live.eject('R');
    live.eject('S');
    live.close();
}
