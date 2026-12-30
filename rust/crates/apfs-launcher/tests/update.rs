//! The whole update against a server on this PC. Copies of this program play the launchers: the
//! last bytes of the file say which version it is and how it behaves.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use apfs_launcher::update::{self, Plan};
use apfs_model::net::{hex_lower, sha256};
use apfs_win::process;

const MARK: &str = "launcher:";

/// Serves `answers`: path, status line, extra header, content, and the announced length.
type Answers = Arc<Mutex<Vec<(String, String, Vec<u8>, usize)>>>;

fn serve(answers: Answers) -> String {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", server.local_addr().unwrap());
    std::thread::spawn(move || {
        for connection in server.incoming() {
            let mut connection = connection.unwrap();
            let mut lines = BufReader::new(connection.try_clone().unwrap()).lines().map_while(Result::ok);
            let path = lines.next().and_then(|line| line.split(' ').nth(1).map(String::from)).unwrap_or_default();
            while lines.next().is_some_and(|line| !line.is_empty()) {}
            let answers = answers.lock().unwrap();
            let missing = (String::new(), "404 Not Found\r\n".to_string(), Vec::new(), 0);
            let (_, head, content, length) = answers.iter().find(|a| a.0 == path).unwrap_or(&missing);
            let _ = write!(connection, "HTTP/1.1 {head}Content-Length: {length}\r\nConnection: close\r\n\r\n");
            let _ = connection.write_all(content);
        }
    });
    address
}

struct Case {
    folder: PathBuf,
    launcher: PathBuf,
    base: Vec<u8>,
}

impl Case {
    fn new(name: &str) -> Case {
        let folder = std::env::temp_dir().join(format!("apfs-update-{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let case = Case { launcher: folder.join("APFS Access.exe"), folder, base: fs::read(std::env::current_exe().unwrap()).unwrap() };
        fs::write(&case.launcher, case.program("old")).unwrap();
        fs::write(case.folder.join("app.exe"), case.program("old app")).unwrap();
        case
    }

    fn program(&self, behaviour: &str) -> Vec<u8> {
        [&self.base[..], MARK.as_bytes(), behaviour.as_bytes()].concat()
    }

    fn ready(&self) -> PathBuf {
        self.folder.join(".APFS Access.exe.update.ready")
    }

    fn plan(&self, content: &[u8], patience: u64) -> Plan {
        let own = process::current_process_id();
        let app = (own, process::observe_creation_time(own).unwrap() - 1);
        let sha256 = hex_lower(&sha256(content));
        Plan { launcher: self.launcher.clone(), program: self.folder.join("app.exe"), sha256, version: "1.0.9".into(), app, patience: Duration::from_secs(patience) }
    }

    /// What the started launchers wrote, one line each.
    fn starts(&self) -> String {
        std::thread::sleep(Duration::from_millis(500));
        fs::read_to_string(self.folder.join("starts")).unwrap_or_default().replace('\n', " ").trim().to_string()
    }

    fn is(&self, behaviour: &str) -> bool {
        fs::read(&self.launcher).unwrap().ends_with(format!("{MARK}{behaviour}").as_bytes())
    }

    fn end(self, expected: &[&str]) {
        let mut names: Vec<String> = fs::read_dir(&self.folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, expected);
        while fs::remove_dir_all(&self.folder).is_err() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// This program started as a launcher.
fn play(behaviour: &str) {
    let folder = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let is_update = update::is_running();
    let mut starts = fs::OpenOptions::new().create(true).append(true).open(folder.join("starts")).unwrap();
    writeln!(starts, "{behaviour}{}", if is_update { "+" } else { "" }).unwrap();
    match behaviour {
        "good" => {
            update::report("launched", "1.0.9").unwrap();
            update::report("ready", "1.0.9").unwrap();
            std::thread::sleep(Duration::from_millis(500));
        }
        "fails" => std::process::exit(1),
        "wrong" => assert!(update::report("ready", "1.0.10").is_err()),
        "hangs" => {
            update::report("launched", "1.0.9").unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
        _ => {}
    }
}

fn release(version: &str, url: &str, content: &[u8]) -> Vec<u8> {
    let digest = format!("sha256:{}", hex_lower(&sha256(content)));
    let asset = serde_json::json!({ "name": "APFS.Access.exe", "browser_download_url": url, "size": content.len(), "digest": digest });
    serde_json::json!({ "tag_name": version, "draft": false, "prerelease": false, "assets": [asset, { "name": "notes.txt" }] }).to_string().into_bytes()
}

fn finding_and_downloading() {
    let case = Case::new("download");
    let new = case.program("good");
    let answers = Answers::default();
    let server = serve(answers.clone());
    let page = format!("{server}/latest");
    let put = |path: &str, head: &str, content: Vec<u8>, length: usize| {
        let mut answers = answers.lock().unwrap();
        answers.retain(|a| a.0 != path);
        answers.push((path.into(), format!("{head}\r\n"), content, length));
    };
    let publish = |answer: Vec<u8>| put("/latest", "200 OK", answer.clone(), answer.len());
    let find = |current: &str| update::find(&page, current, &case.launcher);
    let asset = format!("{server}/moved");
    put("/moved", &format!("302 Found\r\nLocation: {server}/asset"), Vec::new(), 0);

    assert!(find("1.0.8").is_err(), "nothing is published");
    publish(release("v1.0.9", &asset, &new));
    assert!(find("1.0.10").unwrap().is_none(), "an older one is no update");
    assert_eq!(find("1.0.9").unwrap().unwrap().version, "1.0.9", "another build of this version");
    let found = find("1.0.8").unwrap().unwrap();
    for (from, to) in [("v1.0.9", "v1.0.09"), ("v1.0.9", "1.0.9"), ("\"draft\":false", "\"draft\":true"), ("sha256:", "sha1:"), ("APFS.Access.exe", "Other.exe")] {
        publish(String::from_utf8(release("v1.0.9", &asset, &new)).unwrap().replacen(from, to, 1).into_bytes());
        assert!(find("1.0.8").is_err(), "{to}");
    }

    let download = || update::download(&found, &case.launcher, &mut |percent| assert!(percent <= 100));
    let mut changed = new.clone();
    changed[1000] ^= 1;
    for (content, length) in [(changed, new.len()), (new[..new.len() / 2].to_vec(), new.len()), (new[..100].to_vec(), 100), (case.program("good2"), new.len() + 1)] {
        put("/asset", "200 OK", content, length);
        assert!(download().is_err());
        assert!(!case.ready().exists());
    }
    put("/asset", "200 OK", new.clone(), new.len());
    download().unwrap();
    assert_eq!(fs::read(case.ready()).unwrap(), new);
    answers.lock().unwrap().clear();
    download().unwrap();
    assert!(case.is("old"));

    let plan = case.plan(&new, 20);
    update::apply(&plan).unwrap();
    assert!(case.is("good"));
    assert_eq!(case.starts(), "good+");
    case.end(&["APFS Access.exe", "app.exe", "starts"]);
}

fn a_new_version_that_does_not_start_is_undone() {
    for (behaviour, patience) in [("crash", 2), ("wrong", 2), ("hangs", 3), ("fails", 60)] {
        let case = Case::new(behaviour);
        let new = case.program(behaviour);
        fs::write(case.ready(), &new).unwrap();
        assert!(update::apply(&case.plan(&new, patience)).is_err());
        assert!(case.is("old"));
        assert_eq!(case.starts(), format!("{behaviour}+ old app"));
        case.end(&["APFS Access.exe", "app.exe", "starts"]);
    }
}

fn nothing_changes_without_the_checked_file() {
    let case = Case::new("changed");
    let new = case.program("good");
    let plan = case.plan(&new, 1);
    assert!(update::apply(&plan).is_err(), "no download");
    fs::write(case.ready(), case.program("evil")).unwrap();
    assert!(update::apply(&plan).is_err(), "changed after the download");
    assert!(case.is("old"));
    assert_eq!(case.starts(), "old app old app");
    // The app that asked still runs.
    fs::write(case.ready(), &new).unwrap();
    let own = process::current_process_id();
    assert!(update::apply(&Plan { app: (own, process::observe_creation_time(own).unwrap()), ..plan }).is_err());
    assert!(case.is("old"));
    // Leftovers of an update that was cut off.
    fs::write(case.folder.join(".APFS.Access.update.1.backup"), "x").unwrap();
    update::clean(&case.launcher);
    case.end(&[".APFS Access.exe.update.ready", "APFS Access.exe", "app.exe", "starts"]);
}

/// A newer launcher from another folder takes the place of an older one.
fn a_newer_launcher_replaces_an_older_one() {
    for (behaviour, starts) in [("good", "good+"), ("fails", "fails+ old")] {
        let case = Case::new(&format!("over-{behaviour}"));
        let new = std::env::temp_dir().join(format!("apfs-update-new-{behaviour}-{}.exe", process::current_process_id()));
        fs::write(&new, case.program(behaviour)).unwrap();
        fs::write(case.ready(), "an unfinished update").unwrap();
        assert_eq!(update::install_over(&case.launcher, &new, "1.0.9").is_ok(), behaviour == "good");
        assert!(new.exists() && case.is(if behaviour == "good" { "good" } else { "old" }));
        assert_eq!(case.starts(), starts);
        fs::remove_file(new).unwrap();
        case.end(&["APFS Access.exe", "app.exe", "starts"]);
    }
}

/// The updater of an earlier release installs this one. Needs `APFSACCESS_OLD_UPDATER`.
fn an_earlier_release_can_update_to_this(updater: &Path) {
    for (behaviour, code) in [("good", 0), ("crash", 40)] {
        let case = Case::new(&format!("earlier-{behaviour}"));
        let (old, new) = (case.program("old"), case.program(behaviour));
        fs::write(case.ready(), &new).unwrap();
        let file = |end: &str| case.folder.join(format!(".APFS.Access.update.0123456789abcdef0123456789abcdef.{end}"));
        let manifest = serde_json::json!({
            "oldTrayProcessId": std::process::id(), "oldTrayStartTimeUtcTicks": 638_700_000_000_000_000u64,
            "launcherPath": case.launcher, "readyPath": case.ready(), "backupPath": file("backup"), "receiptPath": file("receipt.json"),
            "currentSha256": hex_lower(&sha256(&old)), "expectedSha256": hex_lower(&sha256(&new)),
            "expectedVersion": "1.0.9", "token": "AB".repeat(32),
        });
        fs::write(file("json"), manifest.to_string()).unwrap();
        let status = Command::new(updater).arg("--apply").arg(file("json")).status().unwrap();
        assert_eq!(status.code(), Some(code), "{behaviour}");
        assert!(case.is(if code == 0 { "good" } else { "old" }));
        println!("earlier updater, {behaviour}: {:?} {}", status.code(), case.starts());
        fs::remove_dir_all(&case.folder).unwrap();
    }
}

fn main() {
    let own = fs::read(std::env::current_exe().unwrap()).unwrap();
    let end = String::from_utf8_lossy(&own[own.len() - 32..]).into_owned();
    if let Some((_, behaviour)) = end.split_once(MARK) {
        return play(behaviour);
    }
    // Fail loudly rather than hang when a check fails on this thread.
    finding_and_downloading();
    println!("finding_and_downloading ok");
    a_new_version_that_does_not_start_is_undone();
    println!("a_new_version_that_does_not_start_is_undone ok");
    nothing_changes_without_the_checked_file();
    println!("nothing_changes_without_the_checked_file ok");
    a_newer_launcher_replaces_an_older_one();
    println!("a_newer_launcher_replaces_an_older_one ok");
    if let Some(updater) = std::env::var_os("APFSACCESS_OLD_UPDATER") {
        an_earlier_release_can_update_to_this(Path::new(&updater));
    }
}
