//! The service as clients see it, on private copies of image files: it mounts by itself, answers
//! the pipe, carries out commands and quits. Never touches a physical drive or the installed app:
//! the pipe name, the folders and the settings are private.
//!
//! Ignored by default; needs the same variables as `apfs-backend/tests/live_mount.rs` and also
//! `ApfsEncryptedReadTool.exe`, `DriveVolumes.exe` and `ApfsAccess.ApfsImageKeyManagementTool.exe` in the tools folder, then
//! `cargo test -p apfs-service --test live_service -- --ignored --nocapture --test-threads 1`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use apfs_ipc::cancel::NeverCancelled;
use apfs_ipc::peer::PipePeer;
use apfs_ipc::pipe::NamedPipeMessageClient;
use apfs_ipc::codec::{self, PipeEnvelope};
use apfs_ipc::drives::DrivesRequest;
use apfs_ipc::constants::{commands, message_types, modes, schema};
use apfs_ipc::messages::{
    AckPayload, ApfsControlTarget, ControlOperationRequestPayload, DriveLetterPreferenceRequestPayload, InventoryPayload,
    OperationResultPayload, OperationResultQueryPayload, StatusChangedPayload,
};
use apfs_ipc::selected_target;
use apfs_json::NetDateTime as DateTime;
use apfs_backend::CancelToken;
use apfs_model::credential::{SupervisedCredential, SupervisedCredentialSet};
use apfs_model::encrypted::{EncryptedImageProfile, EncryptedVolumeState};
use apfs_model::net::Guid;
use apfs_service::{config, Service, Setup};

fn setting(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

struct Live {
    root: PathBuf,
    program: PathBuf,
    pipe: String,
    image: String,
    _turn: MutexGuard<'static, ()>,
}

impl Live {
    fn prepare(image: &str) -> Live {
        static TURN: Mutex<()> = Mutex::new(());
        // A test that failed leaves its service running, which holds the same volume.
        let turn = TURN.lock().expect("an earlier test failed");
        let base = setting("APFSACCESS_LIVE_ROOT").join(format!("service-{}", std::process::id())).join(image);
        std::fs::create_dir_all(base.join("recovery")).unwrap();
        std::env::set_var("APFSACCESS_RECOVERY_ROOT", base.join("recovery"));
        // The images carry the same identities, so each test has recovery files of its own.
        std::env::remove_var("APFSACCESS_SPOOL_ROOT");
        config::prepare_environment(&base.join("shared")).unwrap();
        // Only tools packaged with the program are trusted to allow writing, as in the app.
        let packaged = std::env::current_exe().unwrap().with_file_name("native");
        std::fs::create_dir_all(&packaged).unwrap();
        for tool in ["ApfsObserver.exe", "DriveCheck.exe", "DriveVolumes.exe", "ApfsEncryptedReadTool.exe"] {
            std::fs::copy(setting("APFSACCESS_LIVE_TOOLS").join(tool), packaged.join(tool)).unwrap();
        }
        let root = base.join("app");
        let program = root.join("program");
        std::fs::create_dir_all(&program).unwrap();
        let source = root.join("live.img");
        std::fs::copy(setting(image), &source).unwrap();
        let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("appsettings.json");
        let mut settings: serde_json::Value = serde_json::from_slice(&std::fs::read(shipped).unwrap()).unwrap();
        for (name, value) in [
            ("NativeFsHostPath", serde_json::json!(setting("APFSACCESS_LIVE_TOOLS").join("ApfsAccess.FsHost.exe"))),
            ("NativeDeviceCandidates", serde_json::json!([source])),
            ("NativeAutoDiscoverPhysicalDrives", false.into()),
            ("NativeWriteAllowRawPhysicalDevices", false.into()),
            ("MountLetterPool", serde_json::json!(["R", "S"])),
            ("PollSeconds", 1.into()),
        ] {
            settings["Service"][name] = value;
        }
        std::fs::write(program.join("appsettings.json"), settings.to_string()).unwrap();
        let pipe = format!("ApfsAccess.LiveTest.{}", Guid::new_v4().to_n());
        Live { program, pipe, image: source.to_string_lossy().into_owned(), root, _turn: turn }
    }

    /// Changes one setting for the next start.
    fn set(&self, name: &str, value: serde_json::Value) {
        let file = self.program.join("appsettings.json");
        let mut settings: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        settings["Service"][name] = value;
        std::fs::write(file, settings.to_string()).unwrap();
    }

    fn start(&self) -> Arc<Service> {
        for letter in ["R:\\", "S:\\"] {
            assert!(!Path::new(letter).exists(), "drive {letter} is in use");
        }
        let root = self.root.join("runtime");
        std::fs::create_dir_all(&root).unwrap();
        let setup = Setup { program: self.program.clone(), root, pipe_name: self.pipe.clone(), arguments: Vec::new(), pretended_drives: None };
        Service::start(setup).unwrap()
    }

    fn client(&self) -> Client {
        let peer = NamedPipeMessageClient::connect(&self.pipe, 5000, &NeverCancelled).unwrap();
        let greeting = peer.read_message(&NeverCancelled).unwrap().unwrap();
        // The service drops a client that does not read for five seconds, so this one always reads.
        let (peer, (sender, inbox)) = (Arc::new(peer), std::sync::mpsc::channel());
        let reader = peer.clone();
        std::thread::spawn(move || {
            while let Ok(Some(message)) = reader.read_message(&NeverCancelled) {
                let _ = sender.send(message);
            }
        });
        Client(peer, codec::try_get_payload(&greeting).unwrap(), inbox)
    }

    fn close(self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

struct Client(Arc<PipePeer>, StatusChangedPayload, std::sync::mpsc::Receiver<PipeEnvelope>);

impl Drop for Client {
    fn drop(&mut self) {
        self.0.dispose();
    }
}

impl Client {
    fn send<T: serde::Serialize>(&self, kind: &str, payload: &T, id: &str, version: i32) {
        self.0.send(&codec::create(kind, Some(payload), Some(id), version).unwrap(), &NeverCancelled).unwrap();
    }

    fn read_until(&self, wanted: impl Fn(&PipeEnvelope) -> bool) -> PipeEnvelope {
        loop {
            let message = self.2.recv_timeout(Duration::from_secs(60)).expect("no message, or the service closed the connection");
            if wanted(&message) {
                return message;
            }
        }
    }

    fn status(&self, wanted: impl Fn(&StatusChangedPayload) -> bool) -> StatusChangedPayload {
        if wanted(&self.1) {
            return self.1.clone();
        }
        let read = |m: &PipeEnvelope| codec::try_get_payload::<StatusChangedPayload>(m);
        let found = self.read_until(|m| m.message_type == message_types::STATUS_CHANGED && read(m).is_some_and(|s| wanted(&s)));
        read(&found).unwrap()
    }

    fn inventory(&self) -> InventoryPayload {
        self.send(message_types::INVENTORY_REQUESTED, &serde_json::json!({}), "inventory", schema::SCHEMA1);
        codec::try_get_payload(&self.read_until(|m| m.message_type == message_types::INVENTORY)).unwrap()
    }

    /// The exact targets of all volumes, sorted by name.
    fn targets(&self) -> Vec<ApfsControlTarget> {
        let inventory = self.inventory();
        let device = &inventory.devices[0];
        let mut volumes: Vec<_> = device.volumes.iter().collect();
        volumes.sort_by_key(|v| v.volume_name.clone());
        volumes.into_iter().map(|v| selected_target::create(device, v).unwrap()).collect()
    }

    fn run(&self, request: ControlOperationRequestPayload) -> OperationResultPayload {
        let clock = Instant::now();
        let id = request.operation_id.clone();
        let command = request.command.clone();
        self.send(message_types::CONTROL_OPERATION_REQUEST, &request, &id, schema::SCHEMA2);
        let answer = self.read_until(|m| m.message_type == message_types::OPERATION_RESULT && m.request_id.as_deref() == Some(&id));
        let verdict = codec::validate(&answer);
        assert!(verdict.is_valid, "{:?}", verdict.diagnostic);
        let result: OperationResultPayload = codec::try_get_payload(&answer).unwrap();
        let text = result.diagnostic.as_deref().unwrap_or_default();
        println!("{command}: {:?}: {} {:?} {text}", clock.elapsed(), result.code, result.final_status);
        result
    }

    fn operate(&self, command: &str, target: Option<&ApfsControlTarget>, mode: Option<&str>) -> OperationResultPayload {
        self.run(request(command, target, mode))
    }
}

/// Runs an operation inside the process, the way the window does, and checks its report as a
/// client would.
fn inside(service: &Arc<Service>, request: ControlOperationRequestPayload, passwords: &[&str]) -> OperationResultPayload {
    let clock = Instant::now();
    let id = request.operation_id.clone();
    let mut passwords = passwords.iter().map(|text| SupervisedCredential::from_secret_utf16(&text.encode_utf16().collect::<Vec<_>>()).unwrap());
    let result = match passwords.next() {
        Some(first) => service.submit_with(request, SupervisedCredentialSet::own(first, passwords.next())),
        None => service.submit(request),
    };
    let verdict = codec::validate(&codec::create(message_types::OPERATION_RESULT, Some(&result), Some(&id), schema::SCHEMA2).unwrap());
    assert!(verdict.is_valid, "{:?} {result:#?}", verdict.diagnostic);
    println!("{}: {:?}: {} {:?} {:?}", result.command, clock.elapsed(), result.code, result.final_status, result.diagnostic);
    result
}

fn wait_until_gone(service: Arc<Service>) {
    let service = { let gone = Arc::downgrade(&service); drop(service); gone };
    while service.strong_count() > 0 {
        std::thread::sleep(Duration::from_millis(20));
    }
}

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

fn files_below(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap().map(|e| e.unwrap().path()) {
        if entry.is_dir() { files_below(&entry, found) } else { found.push(entry) }
    }
}

#[test]
#[ignore = "needs WinFsp and a native build"]
fn an_encrypted_image_is_unlocked_changed_and_locked() {
    const FIRST: &str = "a password only this test uses";
    const SECOND: &str = "another invented password";
    const WRONG: &str = "not-the-invented-password";
    let stored = setting("APFSACCESS_LIVE_ROOT").join(format!("encrypted-{}.img", std::process::id()));
    unpack_encrypted(&stored);
    std::env::set_var("APFSACCESS_LIVE_IMAGE_ENCRYPTED", &stored);
    let live = Live::prepare("APFSACCESS_LIVE_IMAGE_ENCRYPTED");
    live.set("NativeDeviceCandidates", serde_json::json!([]));
    // A long path is no reason to refuse changes.
    let journals = live.root.join("a-folder-with-a-rather-long-name-".repeat(3));
    std::fs::create_dir_all(&journals).unwrap();
    live.set("ManagementJournalRoot", serde_json::json!(journals));

    let service = live.start();
    let client = live.client();
    let locked = |client: &Client| client.inventory().devices[0].volumes[0].clone();
    let find = |service: &Arc<Service>| {
        let mut found = service.encrypted_volumes(&live.image, &CancelToken::none()).unwrap();
        assert_eq!(found.len(), 1);
        found.remove(0)
    };
    let register = |client: &Client, profile: &EncryptedImageProfile| client.operate(commands::REGISTER_IMAGE, Some(&selected_target::for_image(profile)), None);
    let wait = || std::thread::sleep(Duration::from_secs(5));
    let refused = |result: OperationResultPayload, text: &str| {
        assert!(!result.success && result.diagnostic.as_deref().is_some_and(|d| d.contains(text)), "{result:#?}");
    };

    // Only listed for reading, it can still be opened for changes instead.
    succeeded(&register(&client, &find(&service).profile));
    let target = client.targets().remove(0);
    refused(inside(&service, request(commands::CHANGE_PASSWORD, Some(&target), None), &[FIRST, SECOND]), "for reading only");
    let writable = find(&service).writable().unwrap().profile;
    succeeded(&register(&client, &writable));

    // It is now in the list, locked, and does not mount by itself.
    assert_eq!(locked(&client).encryption_state, Some(EncryptedVolumeState::Locked));
    let target = client.targets().remove(0);
    assert_eq!(target.registered_image, Some(writable.clone()));
    refused(inside(&service, request(commands::UNLOCK, Some(&target), None), &[WRONG]), "password is not right");
    assert_eq!(locked(&client).encryption_state, Some(EncryptedVolumeState::Failed));
    refused(inside(&service, request(commands::UNLOCK, Some(&target), None), &[FIRST]), "Wait five seconds");
    wait();

    let unlock = |target: &ApfsControlTarget, password: &str| {
        let result = inside(&service, request(commands::UNLOCK, Some(target), None), &[password]);
        succeeded(&result);
        assert_eq!(result.effective_mode.as_deref(), Some(modes::READ_WRITE));
        PathBuf::from(service.engine.mounts(&CancelToken::none()).unwrap()[0].mount_point.clone())
    };
    let mount = unlock(&target, FIRST);
    std::fs::write(mount.join("secret.txt"), "written while unlocked").unwrap();
    std::fs::create_dir(mount.join("folder")).unwrap();
    assert_eq!(locked(&client).encryption_state, Some(EncryptedVolumeState::Unlocked));
    // Another program waits in a folder of the image, and so has it open.
    let mut other = std::process::Command::new("cmd.exe");
    let mut other = other.args(["/d", "/c", "set /p x="]).current_dir(mount.join("folder")).stdin(std::process::Stdio::piped()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    let used = service.volumes_in_use(|_| true);
    assert!(used.len() == 1 && used[0].contains("is in use by cmd"), "{used:?}");
    other.kill().unwrap();
    other.wait().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(service.volumes_in_use(|_| true).is_empty());
    let target = client.targets().remove(0);
    refused(inside(&service, request(commands::CHANGE_PASSWORD, Some(&target), None), &[FIRST, SECOND]), "unlocked already");
    assert!(!register(&client, &writable).success);
    succeeded(&client.operate(commands::LOCK, Some(&target), None));
    assert!(!mount.exists());
    assert_eq!(locked(&client).encryption_state, Some(EncryptedVolumeState::Locked));
    let target = client.targets().remove(0);
    assert!(target.registered_image.as_ref().unwrap().checkpoint_xid > writable.checkpoint_xid);
    let again = client.operate(commands::LOCK, Some(&target), None);
    assert_eq!((again.success, again.code.as_str()), (true, "already-achieved"));

    // From here on only the second password opens it.
    wait();
    refused(inside(&service, request(commands::CHANGE_PASSWORD, Some(&target), None), &[WRONG, SECOND]), "password is not right");
    wait();
    succeeded(&inside(&service, request(commands::CHANGE_PASSWORD, Some(&target), None), &[FIRST, SECOND]));
    assert_eq!(locked(&client).encryption_state, Some(EncryptedVolumeState::Locked));
    let target = client.targets().remove(0);
    refused(inside(&service, request(commands::UNLOCK, Some(&target), None), &[FIRST]), "password is not right");
    wait();

    // Quitting locks as well.
    let mount = unlock(&target, SECOND);
    assert_eq!(std::fs::read_to_string(mount.join("secret.txt")).unwrap(), "written while unlocked");
    std::fs::write(mount.join("second.txt"), "2").unwrap();
    succeeded(&client.operate(commands::QUIT, None, None));
    assert!(!mount.exists());
    drop(client);
    wait_until_gone(service);

    // Registered for reading only, it gets a drive letter and nothing on it can change.
    let service = live.start();
    let client = live.client();
    assert!(client.inventory().devices.is_empty());
    succeeded(&register(&client, &find(&service).profile));
    let target = client.targets().remove(0);
    let unlocked = inside(&service, request(commands::UNLOCK, Some(&target), None), &[SECOND]);
    succeeded(&unlocked);
    assert_eq!(unlocked.final_status.as_deref(), Some("unlocked-read-only"));
    let status = client.status(|s| !s.mount_points.is_empty());
    assert_eq!(status.mount_points, ["R:\\"]);
    assert_eq!(std::fs::read_to_string("R:\\secret.txt").unwrap(), "written while unlocked");
    assert_eq!(std::fs::read_to_string("R:\\second.txt").unwrap(), "2");
    assert!(std::fs::write("R:\\refused.txt", "x").is_err());
    succeeded(&client.operate(commands::LOCK, Some(&target), None));
    assert!(!Path::new("R:\\").exists());
    service.quit().unwrap();
    drop(client);
    wait_until_gone(service);

    // No password reached a file.
    let mut files = Vec::new();
    files_below(&live.root, &mut files);
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        for secret in [FIRST, SECOND, WRONG] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()), "{}", file.display());
        }
    }
    live.close();
    std::fs::remove_file(stored).unwrap();
}

fn request(command: &str, target: Option<&ApfsControlTarget>, mode: Option<&str>) -> ControlOperationRequestPayload {
    let expires = Some(DateTime::utc_now().add_minutes(2));
    ControlOperationRequestPayload::new(Guid::new_v4().to_d(), command, target.cloned(), mode.map(str::to_string), expires)
}

fn succeeded(result: &OperationResultPayload) {
    assert!(result.success, "{result:#?}");
}

#[test]
#[ignore = "needs WinFsp, a native build and an APFS image"]
fn one_volume_from_start_to_quit() {
    let live = Live::prepare("APFSACCESS_LIVE_IMAGE");
    let clock = Instant::now();
    let service = live.start();
    let client = live.client();
    let status = client.status(|s| !s.mount_points.is_empty());
    println!("mounted by itself after {:?}", clock.elapsed());
    assert_eq!(status.mount_points, ["R:\\"]);
    assert!(status.write_enabled, "{status:#?}");
    std::fs::write("R:\\hello.txt", "from the service").unwrap();

    let target = client.targets().remove(0);
    succeeded(&client.operate(commands::FIX, Some(&target), None));
    assert_eq!(std::fs::read_to_string("R:\\hello.txt").unwrap(), "from the service");
    let target = client.targets().remove(0);

    // An ejected volume stays away until it is asked for.
    succeeded(&client.operate(commands::EJECT, Some(&target), None));
    assert!(!Path::new("R:\\").exists());
    std::thread::sleep(Duration::from_secs(3));
    assert!(!Path::new("R:\\").exists());
    assert_eq!(client.operate(commands::EJECT, Some(&target), None).code, "already-achieved");

    // The next mount uses the letter chosen for the volume.
    let target = client.targets().remove(0);
    let preference = DriveLetterPreferenceRequestPayload {
        device_id: target.device_id.clone(),
        volume_id: target.volume_id.clone(),
        volume_uuid: target.volume_uuid.clone().unwrap(),
        letter: "S".into(),
        target: Some(target.clone()),
    };
    client.send(message_types::DRIVE_LETTER_PREFERENCE_REQUESTED, &preference, "letter", schema::SCHEMA1);
    let ack: AckPayload = codec::try_get_payload(&client.read_until(|m| m.message_type == message_types::ACK)).unwrap();
    assert!(ack.success, "{:?} {}", ack.message, ack.code);
    let mounted = client.operate(commands::MOUNT, Some(&target), Some(modes::READ_WRITE));
    succeeded(&mounted);
    assert_eq!(mounted.effective_mode.as_deref(), Some(modes::READ_WRITE));
    assert_eq!(std::fs::read_to_string("S:\\hello.txt").unwrap(), "from the service");
    let read_only = client.operate(commands::MOUNT, Some(&target), Some(modes::READ_ONLY));
    succeeded(&read_only);
    assert!(std::fs::write("S:\\refused.txt", "x").is_err());
    let fixed = client.operate(commands::FIX, Some(&client.targets().remove(0)), None);
    succeeded(&fixed);
    std::fs::write("S:\\after fix.txt", "x").unwrap();

    // Nobody may act on something that was not observed.
    let mut stale = target.clone();
    stale.volume_uuid = Some(Guid::new_v4().to_d());
    assert!(!client.operate(commands::MOUNT, Some(&stale), Some(modes::READ_WRITE)).success);
    assert!(Path::new("S:\\").exists());

    let quit = client.operate(commands::QUIT, None, None);
    succeeded(&quit);
    assert!(quit.quit_marker_written);
    client.read_until(|m| m.message_type == message_types::SERVICE_STOPPING);
    assert!(!Path::new("S:\\").exists());
    // Both starts are in this one process: the first must have let go of the pipe name.
    let first = Arc::downgrade(&service);
    drop(service);
    while first.strong_count() > 0 {
        std::thread::sleep(Duration::from_millis(20));
    }

    // The next start still knows what happened, and mounts again.
    let service = live.start();
    let client = live.client();
    client.status(|s| s.mount_points == ["S:\\"]);
    let query = OperationResultQueryPayload { operation_id: mounted.operation_id.clone() };
    client.send(message_types::OPERATION_RESULT_QUERY, &query, &mounted.operation_id, schema::SCHEMA2);
    let known = client.read_until(|m| m.message_type == message_types::OPERATION_RESULT);
    assert_eq!(codec::try_get_payload::<OperationResultPayload>(&known).unwrap(), mounted);
    assert_eq!(std::fs::read_to_string("S:\\after fix.txt").unwrap(), "x");
    let report = service.shut_down();
    assert!(report.is_clean(), "{report:?}");
    assert!(!Path::new("S:\\").exists());
    live.close();
}

#[test]
#[ignore = "needs WinFsp, a native build and an APFS image"]
fn two_volumes_act_as_one_container() {
    let live = Live::prepare("APFSACCESS_LIVE_IMAGE_TWO");
    let service = live.start();
    let client = live.client();
    client.status(|s| s.mount_points == ["R:\\", "S:\\"]);
    let targets = client.targets();
    let device = ApfsControlTarget::new(live.image.clone(), "");
    let container = ApfsControlTarget { container_uuid: targets[0].container_uuid.clone(), ..device.clone() };

    // Ejecting one leaves the other alone.
    succeeded(&client.operate(commands::EJECT, Some(&targets[0]), None));
    assert_eq!(client.1.mount_points.len(), 0, "the greeting came before any mount");
    assert!(Path::new("R:\\").exists() != Path::new("S:\\").exists());
    succeeded(&client.operate(commands::CONTAINER_MOUNT, Some(&container), Some(modes::READ_WRITE)));
    assert!(Path::new("R:\\").exists() && Path::new("S:\\").exists());
    succeeded(&client.operate(commands::CONTAINER_UNMOUNT, Some(&container), None));
    assert!(!Path::new("R:\\").exists() && !Path::new("S:\\").exists());
    assert_eq!(client.operate(commands::CONTAINER_UNMOUNT, Some(&container), None).code, "already-achieved");

    // Windows knows the name of every volume, also of one that is mounted later than the first.
    succeeded(&client.operate(commands::CONTAINER_MOUNT, Some(&container), Some(modes::READ_WRITE)));
    let shown: String = ["R:", "S:"].iter().map(|d| {
        let answer = std::process::Command::new("cmd").args(["/c", "vol", d]).output().unwrap();
        String::from_utf8_lossy(&answer.stdout).into_owned()
    }).collect();
    for volume in &client.inventory().devices[0].volumes {
        assert!(shown.contains(&volume.volume_name), "{} is missing: {shown}", volume.volume_name);
    }
    succeeded(&client.operate(commands::CONTAINER_UNMOUNT, Some(&container), None));

    // A volume joins one that is only read, and gets write access after it was only read itself. The other one
    // is mounted anew for that, but not while a program has a file open there.
    let mount = |client: &Client, index: usize, mode: &str| client.operate(commands::MOUNT, Some(&client.targets()[index]), Some(mode));
    let can_write = |root: &str| std::fs::write(Path::new(root).join("joined.txt"), "x").is_ok();
    succeeded(&mount(&client, 0, modes::READ_WRITE));
    assert!(can_write("R:\\"));
    succeeded(&mount(&client, 0, modes::READ_ONLY));
    let open = std::process::Command::new("cmd").args(["/d", "/c", "set /p x="]).current_dir("R:\\").stdin(std::process::Stdio::piped()).spawn();
    let mut open = open.unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let refused = mount(&client, 1, modes::READ_WRITE);
    assert!(!refused.success && refused.diagnostic.as_deref().is_some_and(|d| d.contains("in use by cmd")), "{refused:#?}");
    open.kill().unwrap();
    open.wait().unwrap();
    succeeded(&mount(&client, 1, modes::READ_WRITE));
    assert!(!can_write("R:\\") && can_write("S:\\"));
    succeeded(&mount(&client, 1, modes::READ_ONLY));
    succeeded(&client.operate(commands::EJECT, Some(&client.targets()[1]), None));
    succeeded(&mount(&client, 1, modes::READ_WRITE));
    assert!(!can_write("R:\\") && can_write("S:\\"));
    succeeded(&client.operate(commands::CONTAINER_UNMOUNT, Some(&container), None));

    // A limit on one of the volumes.
    let limited = client.targets().into_iter().find(|t| t.volume_id == targets[0].volume_id).unwrap();
    let change = |request: DrivesRequest| {
        let answer = service.manage_drives(request);
        assert!(answer.success, "{}", answer.message);
    };
    let (drive, volume) = (live.image.clone(), limited.volume_id.clone());
    succeeded(&client.operate(commands::CONTAINER_MOUNT, Some(&container), Some(modes::READ_WRITE)));
    change(DrivesRequest::Limit { drive: drive.clone(), volume: volume.clone(), seen: 0, limit: 2 << 20 });
    for root in ["R:\\", "S:\\"] {
        std::fs::write(Path::new(root).join("note.txt"), vec![7u8; 1 << 20]).unwrap();
    }
    succeeded(&client.operate(commands::CONTAINER_UNMOUNT, Some(&container), None));

    // Renaming works on a volume that nothing uses.
    change(DrivesRequest::Rename { drive, volume, name: "Renamed".into() });
    let names: Vec<String> = client.inventory().devices[0].volumes.iter().map(|v| v.volume_name.clone()).collect();
    assert!(names.contains(&"Renamed".to_string()), "{names:?}");

    succeeded(&client.operate(commands::CONTAINER_MOUNT, Some(&container), Some(modes::READ_ONLY)));
    assert!(std::fs::write("R:\\refused.txt", "x").is_err());
    succeeded(&client.operate(commands::DEVICE_EJECT, Some(&device), None));
    assert_eq!(client.operate(commands::DEVICE_EJECT, Some(&device), None).code, "already-achieved");
    service.quit().unwrap();
    client.read_until(|m| m.message_type == message_types::SERVICE_STOPPING);
    live.close();
}
