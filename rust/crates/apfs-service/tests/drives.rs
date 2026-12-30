//! Drive management from end to end, without a drive: the disks are made up, and copies of this
//! very program stand in for the engine's programs and answer in every way they can.
//!
//! The parts about volumes also need the variables of `live_service.rs`; without them only the
//! rest runs. There the volumes come from a private copy of an image file.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfs_ipc::constants::commands;
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload};
use apfs_ipc::drives::{Container, Drive, DrivesAnswer, DrivesRequest, Job, NewVolume};
use apfs_service::{config, Service, Setup};
use serde_json::{json, Value};

const TOOLS: [&str; 3] = ["DriveErase", "DriveCheck", "DriveVolumes"];
const DISK: &str = r"\\.\PhysicalDrive99";
const MIB: u64 = 1 << 20;

// ------------------------------------------------------------------ the stand-in

/// The part to play is in `PLAY`, such as `DriveErase=broken`; every call is noted.
fn play(tool: &str) -> i32 {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| arguments.iter().any(|a| a == name);
    let value = |name: &str| arguments.iter().position(|a| a == name).map(|at| arguments[at + 1].clone()).unwrap_or_default();
    let step = if has("--confirm") { "apply" } else { "" };
    let calls = std::env::current_exe().unwrap().with_file_name("calls.txt");
    let before = std::fs::read_to_string(&calls).unwrap_or_default();
    std::fs::write(&calls, format!("{before}{tool} {}\n", arguments.join(" "))).unwrap();
    let plays = std::env::var("PLAY").unwrap_or_default();
    let part = plays.split(',').filter_map(|p| p.split_once('=')).find(|(name, _)| *name == format!("{tool}{step}") || *name == tool);
    let part = part.map(|(_, part)| part).unwrap_or("good");
    match part {
        "silent" => std::thread::sleep(Duration::from_secs(600)),
        "dies" => return 5,
        "broken" => {
            println!("{{\"success\":true, \u{fffd} not what was agreed");
            return 0;
        }
        _ => {}
    }
    let refused = part.strip_prefix("refuses ").map(|error| error.replace(';', ":"));
    let (code, answer) = match tool {
        "DriveErase" => {
            let partitions = json!([{"offsetBytes": "20480", "sizeBytes": (64 * MIB).to_string(), "type": "APFS", "name": ""}]);
            let mut answer = json!({"schemaVersion": 1, "success": refused.is_none(), "error": refused, "confirm": "f00d", "partitions": partitions});
            answer["containerBytes"] = json!((127 * MIB).to_string());
            if step == "apply" {
                answer["oldContentsGone"] = (refused.is_none() || part.contains("Write")).into();
                answer["windowsInformed"] = (part != "unnoticed").into();
            } else if part == "changed" {
                answer["partitions"] = json!([]);
            }
            (i32::from(refused.is_some()), answer)
        }
        "DriveVolumes" => {
            println!("{}", json!({"type": "progress", "done": 1, "total": 4}));
            let bytes = value("--resize").replace("max", &(127 * MIB).to_string());
            if has("--snapshots") {
                let rows = json!([{"xid": "17", "name": "Before the trip", "createTimeNs": "1700000000000000000"}]);
                println!("{}", json!({"type": "result", "success": refused.is_none(), "error": refused, "snapshots": rows}));
                return i32::from(refused.is_some());
            }
            let answer = json!({
                "type": "result", "success": refused.is_none(), "error": refused, "confirm": if step == "apply" { "" } else { "cafe" },
                "containerBytes": (64 * MIB).to_string(), "targetBytes": bytes, "smallestBytes": (9 * MIB).to_string(), "freeBytesBefore": "0", "freeBytesAfter": MIB.to_string(),
            });
            (i32::from(refused.is_some()), answer)
        }
        _ => {
            let closed = std::thread::spawn(|| std::io::stdin().read_to_end(&mut Vec::new()));
            println!("{}", json!({"type": "progress", "stage": "files", "volume": "Alpha", "done": 1, "total": 4}));
            loop {
                if part != "long" {
                    break;
                }
                if closed.is_finished() {
                    println!("{}", json!({"type": "result", "outcome": "incomplete", "success": false, "error": "Cancelled"}));
                    return 3;
                }
                println!("{}", json!({"type": "progress", "stage": "files", "volume": "Alpha", "done": 2, "total": 4}));
                std::thread::sleep(Duration::from_millis(100));
            }
            let found = part == "finds";
            let problems = json!([{"code": "FileUnreadable", "severity": "error", "volume": "Alpha", "path": "/a b.txt", "text": "This file is damaged."}]);
            let outcome = if refused.is_some() { "incomplete" } else if found { "problems" } else { "clean" };
            let code = if refused.is_some() { 3 } else { i32::from(found) };
            let checked = json!({"volumes": 2, "files": 10, "folders": 2});
            let (problems, count) = if found { (problems, 3) } else { (json!([]), 0) };
            (code, json!({"type": "result", "outcome": outcome, "success": refused.is_none(), "error": refused, "checked": checked, "problems": problems, "problemCount": count}))
        }
    };
    println!("{answer}");
    code
}

// ------------------------------------------------------------------ the tests

/// A private folder. The service changes the folder for temporary files, so that is asked once.
fn folder(name: &str) -> PathBuf {
    static BASE: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(std::env::temp_dir);
    BASE.join(format!("apfs-drives-{}-{name}", std::process::id()))
}

struct Stage {
    root: PathBuf,
    tools: PathBuf,
    service: Arc<Service>,
}

fn stage(name: &str, image: Option<&Path>, live_tools: Option<&Path>, disks: usize) -> Stage {
    let root = folder(name);
    let (tools, program) = (root.join("tools"), root.join("program"));
    [&tools, &program, &root.join("recovery")].into_iter().for_each(|folder| std::fs::create_dir_all(folder).unwrap());
    let me = std::env::current_exe().unwrap();
    for tool in TOOLS {
        std::fs::copy(&me, tools.join(format!("{tool}.exe"))).unwrap();
    }
    let disk = |content| json!({
        "device": DISK, "instance": "USB\\MADE&UP\\1", "vendor": "Made", "product": "Up", "serial": "123456", "bus": 7,
        "size": 128 * MIB, "usableEnd": 127 * MIB, "partitions": [{"start": if image.is_some() { 0 } else { 20480 }, "size": 64 * MIB, "kind": "APFS", "name": ""}],
        "content": content,
    });
    std::fs::write(root.join("drives.json"), json!({"tools": tools, "silence": if disks == 0 { 60 } else { 2 }, "disks": vec![disk(image); disks]}).to_string()).unwrap();
    std::env::set_var("APFSACCESS_RECOVERY_ROOT", root.join("recovery"));
    std::env::remove_var("APFSACCESS_SPOOL_ROOT");
    config::prepare_environment(&root.join("shared")).unwrap();
    let mut settings: Value = serde_json::from_str(include_str!("../appsettings.json")).unwrap();
    let service = settings["Service"].as_object_mut().unwrap();
    service.insert("NativeDeviceCandidates".into(), json!(image.into_iter().collect::<Vec<_>>()));
    service.insert("NativeAutoDiscoverPhysicalDrives".into(), false.into());
    service.insert("NativeWriteAllowRawPhysicalDevices".into(), false.into());
    service.insert("MountLetterPool".into(), json!(["R", "S"]));
    service.insert("PollSeconds".into(), 1.into());
    if let Some(live) = live_tools {
        service.insert("NativeFsHostPath".into(), json!(live.join("ApfsAccess.FsHost.exe")));
        let packaged = me.with_file_name("native");
        std::fs::create_dir_all(&packaged).unwrap();
        for tool in ["ApfsObserver.exe", "DriveVolumes.exe", "DriveCheck.exe"] {
            std::fs::copy(live.join(tool), packaged.join(tool)).unwrap();
        }
    }
    std::fs::write(program.join("appsettings.json"), settings.to_string()).unwrap();
    let service = start(&root);
    Stage { root, tools, service }
}

fn start(root: &Path) -> Arc<Service> {
    let runtime = root.join("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    let pipe_name = format!("ApfsAccess.DriveTest.{}", apfs_model::net::Guid::new_v4().to_n());
    let pretended_drives = Some(root.join("drives.json"));
    Service::start(Setup { program: root.join("program"), root: runtime, pipe_name, arguments: Vec::new(), pretended_drives }).unwrap()
}

impl Stage {
    fn drive(&self, id: &str) -> Drive {
        let drives = self.service.manage_drives(DrivesRequest::List).drives;
        drives.into_iter().find(|d| d.id == id).unwrap_or_else(|| panic!("{id} is not listed"))
    }

    fn ask(&self, part: &str, request: DrivesRequest) -> DrivesAnswer {
        std::env::set_var("PLAY", part);
        let _ = std::fs::remove_file(self.tools.join("calls.txt"));
        self.service.manage_drives(request)
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.tools.join("calls.txt")).unwrap_or_default()
    }

    fn wait(&self, id: &str) -> Job {
        let limit = Instant::now() + Duration::from_secs(60);
        loop {
            match self.drive(id).job {
                Some(job) if !job.is_running => return job,
                _ => assert!(Instant::now() < limit, "the work does not end"),
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Starts work, waits for its end and shows it.
    fn run(&self, part: &str, request: DrivesRequest) -> Job {
        let id = match &request {
            DrivesRequest::Erase { drive, .. } | DrivesRequest::Resize { drive, .. } | DrivesRequest::Check { drive, .. }
            | DrivesRequest::AddSnapshot { drive, .. } | DrivesRequest::DeleteSnapshot { drive, .. } | DrivesRequest::AddVolume { drive, .. } | DrivesRequest::DeleteVolume { drive, .. } => drive.clone(),
            _ => unreachable!(),
        };
        let answer = self.ask(part, request);
        assert!(answer.success, "{part}: {}", answer.message);
        let job = self.wait(&id);
        println!("  {part}: {} {}", if job.success { "done:" } else { "NOT done:" }, job.message);
        job
    }

    fn mounted_one(&self) {
        let until = Instant::now() + Duration::from_secs(60);
        while !Path::new("R:\\before.txt").exists() {
            assert!(Instant::now() < until, "the volume is not mounted");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn erase(&self, part: &str) -> Job {
        self.run(part, erase(&self.drive(DISK), "Made Up"))
    }

    fn resize(&self, part: &str, id: &str, size: impl Fn(&Container) -> u64) -> Job {
        let drive = self.drive(id);
        let shown = &drive.containers[0];
        self.run(part, DrivesRequest::Resize { drive: drive.id.clone(), stamp: drive.stamp.clone(), container: shown.uuid.clone(), size: size(shown) })
    }

    fn add(&self, id: &str, name: &str, case_sensitive: bool, limit: u64) -> Job {
        let drive = self.drive(id);
        let volume = NewVolume { name: name.into(), case_sensitive };
        self.run("", DrivesRequest::AddVolume { drive: drive.id, stamp: drive.stamp, container: drive.containers[0].uuid.clone(), volume, limit })
    }

    fn deletion(&self, id: &str, at: usize, name: &str) -> DrivesRequest {
        let drive = self.drive(id);
        DrivesRequest::DeleteVolume { drive: drive.id, stamp: drive.stamp, volume: drive.containers[0].volumes[at].id.clone(), name: name.into() }
    }

    fn mounted(&self) {
        let limit = Instant::now() + Duration::from_secs(60);
        while !(Path::new("R:\\").exists() && Path::new("S:\\").exists()) {
            assert!(Instant::now() < limit, "the volumes are not mounted");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn end(self) {
        assert!(self.service.shut_down().is_clean());
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

fn erase(drive: &Drive, name: &str) -> DrivesRequest {
    let volumes = vec![NewVolume { name: "New".into(), case_sensitive: false }, NewVolume { name: "Exact".into(), case_sensitive: true }];
    DrivesRequest::Erase { drive: drive.id.clone(), stamp: drive.stamp.clone(), name: name.into(), volumes }
}

fn erasing() {
    let stage = stage("erase", None, None, 1);
    let drive = stage.drive(DISK);
    assert_eq!((drive.name.as_str(), drive.connection.as_str(), drive.size), ("Made Up", "USB", 128 * MIB));
    assert!(drive.protection.is_none() && drive.containers.is_empty() && drive.partitions.len() == 1);

    let done = stage.erase("");
    assert!(done.success && done.message.contains("2 new volumes") && !done.message.contains("Unplug"));
    let calls = stage.calls();
    let first = calls.lines().next().unwrap();
    assert!(first.ends_with(r"--size 134217728 --volume New --case-sensitive-volume Exact"), "{first}");
    assert!(first.contains(r"--device \\.\PhysicalDrive99 --bus 7 --vendor Made --product Up --serial 123456 --instance USB\MADE&UP\1"), "{first}");
    assert_eq!(calls.lines().nth(1).unwrap(), format!("{first} --confirm f00d"));
    assert!(stage.erase("DriveErase=unnoticed").message.contains("plug it in again"));

    for (part, text) in [
        ("DriveErase=refuses DriveEraseVolumeInUse; a program is using it", "Another program is using"),
        ("DriveErase=changed", "The drive changed"),
        ("DriveErase=dies", "ended unexpectedly"),
        ("DriveErase=broken", "ended unexpectedly"),
        ("DriveErase=silent", "stopped answering"),
        ("DriveEraseapply=refuses DriveEraseConfirmationExpired", "nothing was done"),
        ("DriveEraseapply=refuses DriveEraseWriteFailed", "may be gone"),
        ("DriveEraseapply=silent", "may be gone"),
        ("DriveEraseapply=dies", "may be gone"),
    ] {
        let job = stage.erase(part);
        assert!(!job.success && job.message.contains(text), "{part}: {}", job.message);
        assert_eq!(part.contains("apply"), stage.calls().contains("--confirm"), "{part}");
    }

    // What the person asked for must be exactly this drive.
    let drive = stage.drive(DISK);
    let refused = |request| {
        let answer = stage.ask("", request);
        assert!(!answer.success && stage.calls().is_empty());
        answer.message
    };
    assert!(refused(erase(&drive, "Made up")).contains("does not match"));
    assert!(refused(erase(&Drive { stamp: "other".into(), ..drive.clone() }, "Made Up")).contains("changed"));
    assert!(refused(erase(&Drive { id: r"\\.\PhysicalDrive0".into(), ..drive.clone() }, "Made Up")).contains("no longer connected"));
    let nameless = DrivesRequest::Erase { drive: drive.id.clone(), stamp: drive.stamp.clone(), name: "Made Up".into(), volumes: Vec::new() };
    assert!(refused(nameless).contains("name"));
    assert!(!stage.run("", DrivesRequest::Check { drive: DISK.into(), files: false }).success, "there is no APFS to check");

    // One piece of work at a time, and no quitting meanwhile.
    assert!(stage.ask("DriveErase=silent", erase(&drive, "Made Up")).success);
    assert!(stage.service.manage_drives(erase(&drive, "Made Up")).message.contains("Wait"));
    assert!(stage.service.quit().unwrap_err().contains("still being worked on"));
    assert!(!stage.service.manage_drives(DrivesRequest::Cancel { drive: DISK.into() }).success, "erasing cannot be stopped");
    stage.wait(DISK);
    stage.service.manage_drives(DrivesRequest::Dismiss { drive: DISK.into() });
    assert!(stage.drive(DISK).job.is_none());
    stage.end();
}

/// The volumes of the made-up disk are really mounted from an image; only the programs that
/// change or check the disk are played.
fn volumes(live: &Path, image: &Path) {
    let copy = copy_of(image);
    let stage = stage("volumes", Some(&copy), Some(live), 1);
    stage.mounted();
    let drive = stage.drive(DISK);
    println!("  {:#?}", drive.containers);
    let shown = &drive.containers[0];
    assert!(shown.size == 16 * MIB && shown.whole == 127 * MIB && shown.free > 0 && shown.volumes.iter().all(|v| v.mount_point.is_some()));

    // Files in use stop everything before anything is ejected.
    let held = std::fs::File::create("R:\\open.txt").unwrap();
    let mut other = std::process::Command::new("cmd.exe").args(["/d", "/c", "set /p x= > R:\\other.txt"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
    while !Path::new("R:\\other.txt").exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let job = stage.run("", DrivesRequest::Check { drive: DISK.into(), files: true });
    println!("  with a program in it: {}", job.message);
    other.kill().unwrap();
    other.wait().unwrap();
    drop(held);
    assert!(!job.success && job.message.contains("in use by") && stage.calls().is_empty());

    let check = || DrivesRequest::Check { drive: DISK.into(), files: true };
    let job = stage.run("", check());
    assert!(job.success && job.message.contains("No problems found. 12 files and folders"));
    assert!(stage.calls().contains(r"DriveCheck --device \\.\PhysicalDrive99 --offset 0 --size 16777216 --files"));
    stage.mounted();
    let job = stage.run("DriveCheck=finds", check());
    assert!(job.success && job.findings[0].path == "/a b.txt" && job.findings[0].is_error && job.more == 2);
    for (part, text) in [
        ("DriveCheck=refuses DriveGone", "no longer connected"),
        ("DriveCheck=dies", "could not be finished"),
        ("DriveCheck=broken", "could not be finished"),
        ("DriveCheck=silent", "stopped answering"),
    ] {
        let job = stage.run(part, check());
        assert!(!job.success && job.message.contains(text), "{part}: {}", job.message);
        stage.mounted();
    }
    assert!(stage.ask("DriveCheck=long", check()).success);
    let limit = Instant::now() + Duration::from_secs(30);
    while !stage.drive(DISK).job.unwrap().percent.is_some_and(|p| p == 50) {
        assert!(Instant::now() < limit);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!Path::new("R:\\").exists(), "a volume is mounted during the check");
    assert!(stage.service.quit().is_err());
    assert!(stage.service.manage_drives(DrivesRequest::Cancel { drive: DISK.into() }).success);
    assert_eq!(stage.wait(DISK).message, "The check was stopped.");
    stage.mounted();

    let most = |c: &Container| c.whole;
    let job = stage.resize("", DISK, most);
    assert!(job.success && job.message.contains("127.0 MB"), "{}", job.message);
    let calls = stage.calls();
    println!("{calls}");
    let calls: Vec<&str> = calls.lines().collect();
    assert!(calls.len() == 2 && calls[0].contains(r"--device \\.\PhysicalDrive99 --bus 7") && calls[0].ends_with("--resize max"));
    assert!(calls[0].contains("--offset 0 --size 67108864 --container ") && calls[0].matches("--wal").count() == 2);
    assert_eq!(calls[1], format!("{} --confirm cafe", calls[0]));
    stage.mounted();
    let job = stage.resize("", DISK, |c| c.size - 4 * MIB + 5);
    assert!(job.success && stage.calls().contains("--resize 12582912"));
    for (part, text) in [
        ("DriveVolumes=refuses VolumePhysicalDiskReadOnly; x", "write protected"),
        ("DriveVolumes=refuses DriveVolumesTooSmall; the smallest size is 9 bytes.", "at least 9.0 MB"),
        ("DriveVolumes=refuses DriveVolumesZones; a Mac has set it up.", "A Mac has set it up."),
        ("DriveVolumes=broken", "ended unexpectedly"),
        ("DriveVolumes=silent", "stopped answering"),
        ("DriveVolumesapply=refuses DriveVolumesConfirmationExpired; x", "nothing was done"),
        ("DriveVolumesapply=silent", "stopped answering"),
        ("DriveVolumesapply=dies", "ended unexpectedly"),
    ] {
        let job = stage.resize(part, DISK, most);
        assert!(!job.success && job.message.contains(text), "{part}: {}", job.message);
        assert_eq!(part.contains("apply"), stage.calls().contains("--confirm"), "{part}");
        stage.mounted();
    }
    assert!(!stage.resize("", DISK, |c| c.most + 4096).success && stage.calls().is_empty(), "larger than there is room");

    assert!(stage.add(DISK, " Third ", true, 5 * MIB + 1).success);
    assert!(stage.calls().contains(" --add Third --quota 5242880 --case-sensitive --confirm cafe"), "{}", stage.calls());
    let name = stage.drive(DISK).containers[0].volumes[1].name.clone();
    assert!(!stage.ask("", stage.deletion(DISK, 1, "Not it")).success && stage.calls().is_empty());
    let job = stage.run("", stage.deletion(DISK, 1, &name));
    assert!(job.success && job.message.contains("1.0 MB") && stage.calls().contains(" --delete "));
    stage.mounted();

    let volume = stage.drive(DISK).containers[0].volumes[0].id.clone();
    let add = DrivesRequest::AddSnapshot { drive: DISK.into(), volume: volume.clone(), name: "Before the trip".into() };
    assert!(stage.run("", add).success && stage.calls().contains(" --snapshot-add Before the trip --volume "));
    let job = stage.run("", DrivesRequest::DeleteSnapshot { drive: DISK.into(), volume, number: "17".into() });
    assert!(job.success && stage.calls().contains(" --snapshot-delete 17 --volume ") && job.message.contains("1.0 MB"), "{}", job.message);
    stage.mounted();
    stage.end();
}

fn copy_of(image: &Path) -> PathBuf {
    let copy = folder("image").join("disk.img");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(image, &copy).unwrap();
    copy
}

/// An image file is changed by the real programs.
fn image(live: &Path, image: &Path) {
    let copy = copy_of(image);
    let id = copy.to_str().unwrap();
    let stage = stage("real", Some(&copy), Some(live), 0);
    stage.mounted();
    let shown = || stage.drive(id).containers.remove(0);
    let volume = |at: usize| shown().volumes.remove(at);
    std::fs::write("R:\\before.txt", "before").unwrap();
    let say = |answer: DrivesAnswer| {
        println!("  {} {}", if answer.success { "done:" } else { "NOT done:" }, answer.message);
        answer.success
    };
    let ask = |request| say(stage.service.manage_drives(request));
    let rename = |name: &str| DrivesRequest::Rename { drive: id.into(), volume: volume(0).id, name: name.into() };
    let limit = |seen, limit| DrivesRequest::Limit { drive: id.into(), volume: volume(0).id, seen, limit };

    assert!(ask(rename("Mounted name")) && volume(0).name == "Mounted name");
    assert!(!ask(rename("  ")) && !ask(rename("a/b")));
    assert!(ask(limit(0, 8 * MIB)) && volume(0).limit == 8 * MIB, "{:?}", volume(0));
    assert!(!ask(limit(0, 4 * MIB)) && !ask(limit(8 * MIB, 4096)) && ask(limit(8 * MIB, 8 * MIB)));
    assert!(ask(limit(8 * MIB, 0)) && volume(0).limit == 0);

    let check = |files| DrivesRequest::Check { drive: id.into(), files };
    assert!(stage.run("", check(true)).success);
    let resize = |size| stage.resize("", id, |_| size);
    assert!(!resize(MIB).success && !resize(1 << 60).success);
    assert!(shown().whole == 16 * MIB && resize(100 * MIB + 5).success);
    stage.mounted();
    assert!(shown().size == 100 * MIB && copy.metadata().unwrap().len() == 100 * MIB);
    assert_eq!(std::fs::read_to_string("R:\\before.txt").unwrap(), "before");
    std::fs::write("R:\\large.bin", vec![7u8; 40 << 20]).unwrap();
    assert!(stage.run("", check(true)).success);
    stage.mounted();
    assert!(std::fs::read("R:\\large.bin").unwrap() == vec![7u8; 40 << 20]);
    // Smaller again, a volume more, a volume less.
    let job = resize(90 * MIB);
    assert!(job.success && job.message.contains("90.0 MB"), "{}", job.message);
    assert!(!ask(limit(0, 91 * MIB)) && !stage.add(id, "Third", true, 91 * MIB).success);
    stage.mounted();
    assert!(copy.metadata().unwrap().len() == 90 * MIB && std::fs::read("R:\\large.bin").unwrap() == vec![7u8; 40 << 20]);
    let added = stage.add(id, "Third", true, 8 * MIB);
    if added.success {
        assert!(volume(2).name == "Third" && volume(2).limit == 8 * MIB && volume(2).is_case_sensitive);
        stage.mounted();
        assert!(stage.run("", stage.deletion(id, 2, "Third")).success);
    } else {
        assert!(added.message.contains("holds at most"), "{}", added.message);
    }
    assert!(stage.run("", stage.deletion(id, 1, &volume(1).name)).success && shown().volumes.len() == 1);
    assert!(!stage.run("", stage.deletion(id, 0, &volume(0).name)).success, "the last volume stays");
    let snapshots = || {
        let answer = stage.service.manage_drives(DrivesRequest::Snapshots { drive: id.into(), volume: volume(0).id });
        assert!(answer.success, "{}", answer.message);
        answer.snapshots
    };
    let take = |name: &str| DrivesRequest::AddSnapshot { drive: id.into(), volume: volume(0).id, name: name.into() };
    assert!(snapshots().is_empty() && stage.run("", take("First")).success && stage.run("", take("Zweite für später")).success);
    stage.mounted_one();
    std::fs::write("R:\\later.txt", "later").unwrap();
    let listed = snapshots();
    assert!(listed.len() == 2 && listed[1].name == "Zweite für später" && listed[1].created >= listed[0].created && listed[0].created > 1_700_000_000_000);
    assert!(stage.run("", check(true)).success);
    stage.mounted_one();
    let device = stage.service.inventory(&apfs_backend::CancelToken::none()).unwrap().remove(0);
    let target = ApfsControlTarget::new(device.device.device_id.clone(), "");
    let expires = Some(apfs_json::NetDateTime::utc_now().add_minutes(2));
    let eject = ControlOperationRequestPayload::new(apfs_model::net::Guid::new_v4().to_d(), commands::DEVICE_EJECT, Some(target), None, expires);
    let ejected = stage.service.submit(eject);
    assert!(ejected.success, "{:?} {}", ejected.diagnostic, ejected.code);
    assert_eq!(snapshots(), listed);
    for snapshot in listed {
        assert!(stage.run("", DrivesRequest::DeleteSnapshot { drive: id.into(), volume: volume(0).id, number: snapshot.number }).success);
    }
    assert!(snapshots().is_empty());
    assert!(ask(rename("Free name")) && volume(0).name == "Free name");
    assert!(ask(limit(0, 60 * MIB)) && volume(0).limit == 60 * MIB && !ask(limit(60 * MIB, 8 * MIB)) && ask(limit(60 * MIB, 0)) && volume(0).limit == 0);
    stage.end();
}

fn main() {
    let name = std::env::current_exe().unwrap().file_stem().unwrap().to_string_lossy().into_owned();
    if TOOLS.contains(&name.as_str()) {
        std::process::exit(play(&name));
    }
    println!("erasing");
    erasing();
    if let (Some(tools), Some(image)) = (std::env::var_os("APFSACCESS_LIVE_TOOLS"), std::env::var_os("APFSACCESS_LIVE_IMAGE_TWO")) {
        println!("volumes");
        volumes(Path::new(&tools), Path::new(&image));
        println!("image");
        self::image(Path::new(&tools), Path::new(&image));
        std::fs::remove_dir_all(folder("image")).unwrap();
    }
    println!("drives ok");
}
