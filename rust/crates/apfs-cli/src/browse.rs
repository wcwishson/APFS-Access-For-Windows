//! snapshots browse: mounts one snapshot of a drive or an image file read-only under a new folder, until
//! Ctrl+C, a close command on standard input, or the end of `--copy-out`.

use crate::images::help_text;
use crate::object;
use crate::options::Options;
use crate::output::{new_operation_id, node, Outcome};
use crate::service::stop_token;
use apfs_backend::cancel::CancelToken;
use apfs_backend::error::{Error, ErrorKind, Result};
use apfs_backend::native_apfs_snapshot_reader as snapshot_reader;
use apfs_ipc::constants::codes;
use apfs_ipc::node::JsonNode;
use apfs_model::element::JsonElement;
use apfs_model::net::Guid;
use apfs_win::error::BoxError;
use apfs_win::dotnet::{open_handle, FILE_SHARE_READ, GENERIC_READ};
use apfs_win::launch::{HostLaunch, HostLauncher, HostStartInfo, StartupGate, Win32HostLauncher};
use apfs_win::ordinal::{equals_ignore_case, starts_with_ignore_case};
use apfs_win::paths::{validate_identity, validate_local_file, validate_local_path};
use apfs_win::tool_location::resolve_packaged_tool;
use apfs_win::{files, process};
use serde::Serialize;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};

const START: Duration = Duration::from_secs(30);
const STOP: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const REPARSE_POINT: u32 = 0x400;
const OPEN_DIRECTORY: u32 = 0x0200_0000;
const READ_ONLY_VOLUME: u32 = 0x80000;

pub fn run(args: &[String]) -> Outcome {
    if matches!(args, [one] if one == "help" || one == "--help") {
        let reply = object! {
            "schemaVersion" => 2, "command" => "snapshots-browse", "success" => true,
            "usage" => help_text("snapshots-browse", "usage"), "description" => help_text("snapshots-browse", "description"),
        };
        return Outcome::json_line(&reply, 0);
    }
    let id = new_operation_id();
    let mut session = Session::default();
    let mut error = session.browse(args, &id).err();
    if let Some(problem) = session.close() {
        // What went wrong first is the reason; `teardownProven` tells the rest.
        error = error.or(Some(Error::io(problem)));
    }
    let (exit, code) = match &error {
        None => (0, codes::OPERATION_SUCCEEDED),
        Some(e) if e.is_argument_exception() => (2, codes::INVALID_ARGUMENTS),
        Some(e) => match e.kind() {
            ErrorKind::FileNotFound | ErrorKind::Win32 => (3, codes::SERVICE_UNAVAILABLE),
            ErrorKind::Timeout | ErrorKind::OperationCanceled => (4, codes::TIMEOUT),
            _ => (5, codes::OPERATION_FAILED),
        },
    };
    let path = |name: &str| session.folder.as_ref().map(|f| text(&f.join(name)));
    let reply = object! {
        "schemaVersion" => 2, "command" => "snapshots-browse", "operationId" => id, "success" => exit == 0, "exitCode" => exit,
        "code" => code, "errorCode" => (exit != 0).then_some(code), "error" => error.as_ref().map(Error::message),
        "mountPoint" => session.folder.as_ref().filter(|_| session.is_created).and_then(|_| path("mount")),
        "sessionDirectory" => path(""), "mountedReadinessProven" => session.is_ready, "selection" => session.selection_node(),
        "copyOut" => session.copied, "teardownProven" => session.is_closed, "supervisorEvidence" => path("supervisor.json"),
    };
    let done = Outcome::json(&reply, exit);
    if session.is_created {
        if let Err(error) = std::fs::write(session.path("result.json"), done.stdout.trim_end()) {
            eprintln!("Cannot save browse result: {error}");
        }
    }
    done
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Copied {
    files: u32,
    directories: u32,
    bytes: u64,
}

#[derive(Default)]
struct Session {
    folder: Option<PathBuf>,
    is_created: bool,
    /// Keeps other programs from changing the image while its snapshot is open.
    _image: Option<OwnedHandle>,
    host: Option<HostLaunch>,
    selection: Option<Selection>,
    is_ready: bool,
    copied: Option<Copied>,
    /// The host process ended and nothing is mounted any more.
    is_closed: bool,
}

#[derive(Default)]
struct Selected {
    /// An image file or a whole drive, `\\.\PhysicalDrive2`.
    source: String,
    is_drive: bool,
    /// 32 hexadecimal digits.
    container: String,
    volume: String,
    xid: String,
    name: Option<String>,
    copy_out: Option<String>,
    session: Option<String>,
    close_on_stdin: bool,
}

/// The snapshot that is open.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Selection {
    image: String,
    container_uuid: String,
    volume_oid: String,
    snapshot_xid: String,
    name: String,
}

fn parse(args: &[String]) -> Result<Selected> {
    let usage = || Error::argument(help_text("snapshots-browse", "usage"));
    let names =
        ["--image", "--drive", "--container-id", "--volume-oid", "--snapshot-xid", "--snapshot-name", "--copy-out", "--session-dir"];
    let options = Options::scan_with(args, &names, &["--json", "--close-on-stdin"], false).map_err(|_| usage())?;
    let required = |name| options.owned(name).ok_or_else(usage);
    let is_drive = options.get("--drive").is_some();
    if is_drive == options.get("--image").is_some() {
        return Err(usage());
    }
    let source = required(if is_drive { "--drive" } else { "--image" })?;
    let container = required("--container-id")?;
    snapshot_reader::validate_scope(&container, &options.owned("--volume-oid").unwrap_or_default())?;
    let selected = Selected {
        source: if is_drive { format!(r"\\.\PhysicalDrive{source}") } else { source.clone() },
        is_drive,
        container: container.trim_start_matches("apfs-container:").to_string(),
        volume: required("--volume-oid")?,
        xid: options.owned("--snapshot-xid").unwrap_or_default(),
        name: options.owned("--snapshot-name"),
        copy_out: options.owned("--copy-out"),
        session: options.owned("--session-dir"),
        close_on_stdin: options.has("--close-on-stdin"),
    };
    if options.get("--snapshot-xid").is_some() == selected.name.is_some() {
        return Err(usage());
    }
    if !is_drive {
        validate_local_file(&source)?;
    } else if source.len() > 4 || !snapshot_reader::is_u64(Some(&source), true) {
        return Err(Error::argument("Use the number of the drive, for example --drive 2."));
    }
    match &selected.name {
        None if !snapshot_reader::is_u64(Some(&selected.xid), false) => {
            return Err(Error::argument("Use a canonical nonzero snapshot XID."));
        }
        Some(name) if name.is_empty() || name.encode_utf16().count() > 255 || name.chars().any(|c| c < ' ' || c == '\u{7f}') => {
            return Err(Error::argument("Use an exact snapshot name without control characters."));
        }
        _ => {}
    }
    for path in selected.copy_out.iter().chain(&selected.session) {
        validate_local_path(path)?;
    }
    Ok(selected)
}

/// Writes the token the waiting host needs to continue.
struct Gate {
    path: PathBuf,
    token: String,
}

impl StartupGate for Gate {
    fn authorize(&self) -> std::result::Result<(), BoxError> {
        let ready = self.path.with_extension("ready");
        std::fs::write(&ready, &self.token)?;
        Ok(std::fs::rename(ready, &self.path)?)
    }
}

impl Session {
    fn selection_node(&self) -> Option<JsonNode> {
        self.selection.as_ref().map(node)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.as_ref().map(|folder| folder.join(name)).unwrap_or_default()
    }

    fn browse(&mut self, args: &[String], id: &str) -> Result<()> {
        let selected = parse(args)?;
        let stop = stop_token();
        stop.check()?;
        let default = || text(&std::env::temp_dir().join("ApfsAccess").join("SnapshotBrowse").join(id));
        let folder = validate_local_path(&selected.session.clone().unwrap_or_else(default))?;
        self.folder = Some(PathBuf::from(&folder));
        if Path::new(&folder).exists() {
            return Err(Error::argument("The session directory must be new."));
        }
        if let Some(copy) = &selected.copy_out {
            if Path::new(copy).exists() || inside(copy, &folder) || inside(&folder, copy) {
                return Err(Error::argument("Copy-out needs a new directory outside the session directory."));
            }
        }
        let host = resolve_packaged_tool("ApfsAccess.FsHost.exe", None).ok_or_else(|| {
            Error::new(ErrorKind::FileNotFound, "Package ApfsAccess.FsHost.exe adjacent to the CLI or in its native directory.")
        })?;
        create_new_folder(&folder)?;
        self.is_created = true;
        self.start(&selected, &host, &stop)?;
        let closed = selected.close_on_stdin.then(watch_close_input);
        let is_closed = || match closed.as_ref().map(Receiver::try_recv) {
            Some(Ok(result)) => result.map(|()| true),
            Some(Err(TryRecvError::Disconnected)) => Ok(true),
            _ => Ok(false),
        };
        let open = self.wait_until_mounted(&selected, &stop, &is_closed)?;
        let note = format!("Snapshot {} ({}) is read-only", open.snapshot_xid, open.name);
        self.selection = Some(open);
        self.is_ready = true;
        let mount = text(&self.path("mount"));
        let ready = object! {
            "operationId" => id, "mountPoint" => mount, "selection" => self.selection_node(), "immutableSnapshot" => true,
            "mountedReadinessProven" => true, "copyOut" => selected.copy_out,
        };
        std::fs::write(self.path("ready.json"), Outcome::json(&ready, 0).stdout.trim_end()).map_err(io)?;
        eprintln!("{note} at {mount}");
        let host_ended = |during: &str| {
            Err(Error::io(format!("The snapshot host exited {during}.")))
        };
        if let Some(copy) = &selected.copy_out {
            let mut keep_going = || {
                stop.check()?;
                if is_closed()? {
                    return Err(Error::new(ErrorKind::OperationCanceled, "Snapshot copy was cancelled by its controlling app."));
                }
                if self.host_ended() { host_ended("during copy-out; the destination may be partial") } else { Ok(()) }
            };
            let copied = copy_out(Path::new(&mount), copy, &mut keep_going)?;
            self.copied = Some(copied);
            return Ok(());
        }
        eprintln!("Copy files from this directory. Press Ctrl+C to close the snapshot.");
        while !stop.is_cancelled() && !is_closed()? {
            if self.host_ended() {
                return host_ended("before the browse session was closed");
            }
            let _ = stop.sleep(POLL);
        }
        Ok(())
    }

    fn start(&mut self, selected: &Selected, host: &str, stop: &CancelToken) -> Result<()> {
        if !selected.is_drive {
            let image = open_handle(&selected.source, GENERIC_READ, FILE_SHARE_READ, 0)?;
            validate_identity(image.as_handle(), &selected.source)?;
            self._image = Some(image);
        }
        stop.check()?;
        let gate = Gate { path: self.path("startup.gate"), token: Guid::new_v4().to_n() + &Guid::new_v4().to_n() };
        std::fs::write(self.path("lifetime"), []).map_err(io)?;
        // The host waits on this gate until it is under this process's control.
        std::fs::write(&gate.path, "pending").map_err(io)?;
        let [mount, status, lifetime, gate_path] = ["mount", "status.json", "lifetime", "startup.gate"].map(|n| text(&self.path(n)));
        let mut arguments: Vec<String> = ["--device", &selected.source, "--container-id", &selected.container, "--volume-oid", &selected.volume]
            .map(str::to_string)
            .to_vec();
        let wanted = selected.name.as_ref().map_or(["--snapshot-xid", &selected.xid], |name| ["--snapshot-name", name]);
        let parent = process::current_process_id().to_string();
        let rest = [
            "--readonly", "--write-backend", "Disabled", "--mount", &mount, "--parent-pid", &parent, "--lifetime-file", &lifetime,
            "--startup-gate-file", &gate_path, "--startup-gate-token", &gate.token, "--status-file", &status,
        ];
        arguments.extend(wanted.iter().chain(&rest).map(|a| a.to_string()));
        let mut info = HostStartInfo::new(host);
        info.argument_list = arguments;
        info.working_directory = text(&self.path(""));
        info.create_no_window = true;
        self.host = Some(Win32HostLauncher::new().start(&info, &gate, None)?);
        Ok(())
    }

    fn host_ended(&self) -> bool {
        self.host.as_ref().is_none_or(|host| host.process.has_exited())
    }

    fn wait_until_mounted(&self, wanted: &Selected, stop: &CancelToken, is_closed: &dyn Fn() -> Result<bool>) -> Result<Selection> {
        let Some(host) = &self.host else { return Err(Error::io("The snapshot host did not start.")) };
        let end = Instant::now() + START;
        loop {
            stop.check()?;
            if is_closed()? {
                return Err(Error::new(ErrorKind::OperationCanceled, "Snapshot session closed before mounted readiness."));
            }
            if self.host_ended() {
                let detail = host.startup_stderr.as_ref().and_then(|s| s.last_line()).map(|line| format!(" {line}"));
                return Err(Error::io(format!("Snapshot host exited before mounted readiness.{}", detail.unwrap_or_default())));
            }
            let status = std::fs::read_to_string(self.path("status.json")).ok().and_then(|text| JsonElement::parse(&text).ok());
            let open = status.and_then(|s| wanted.open_in(&s, host.process.id() as i32));
            if let Some(open) = open.filter(|open| self.shows(open.serial())) {
                return Ok(open);
            }
            if Instant::now() >= end {
                return Err(Error::timeout("The exact immutable snapshot did not become mounted and ready."));
            }
            stop.sleep(POLL)?;
        }
    }

    /// The mount folder shows this snapshot as a read-only APFS volume.
    fn shows(&self, serial: u32) -> bool {
        const SHARE_ALL: u32 = 7;
        const OPEN_EXISTING: u32 = 3;
        let Ok(root) = files::create_file(&text(&self.path("mount")), 0x80, SHARE_ALL, OPEN_EXISTING, OPEN_DIRECTORY) else {
            return false;
        };
        files::volume_information(root.as_handle()).is_ok_and(|v| {
            v.file_system_name == "APFS" && v.file_system_flags & READ_ONLY_VOLUME != 0 && v.serial_number == serial
        })
    }

    /// Ends the host and proves nothing stays mounted. Returns what went wrong.
    fn close(&mut self) -> Option<String> {
        if !self.is_created {
            return None;
        }
        // The host unmounts and exits once this file is gone.
        let _ = std::fs::remove_file(self.path("lifetime"));
        let mut exit_code = None;
        if let Some(host) = &self.host {
            if !host.process.wait_for_exit(Some(STOP)) {
                if let Some(guardian) = &host.guardian {
                    guardian.try_terminate(1);
                }
                host.process.wait_for_exit(Some(Duration::from_secs(5)));
            }
            exit_code = host.process.exit_code();
        }
        let mount = self.path("mount");
        // Never removes a mounted or filled folder: only an empty one goes.
        let _ = std::fs::remove_dir(&mount);
        let is_absent = mount.symlink_metadata().is_err();
        let was_started = self.host.is_some();
        self.is_closed = was_started && is_absent && (exit_code == Some(0) || (!self.is_ready && exit_code.is_some()));
        if was_started {
            let host_pid = self.host.as_ref().map(|h| h.process.id());
            let facts = object! { "hostPid" => host_pid, "hostExitCode" => exit_code, "mountAbsent" => is_absent };
            let _ = std::fs::write(self.path("supervisor.json"), facts.to_json_string());
        }
        self._image = None;
        (was_started && !self.is_closed).then(|| "Snapshot teardown was not proven. supervisor.json in the session directory has details.".into())
    }
}

impl Selected {
    /// What the host shows, once its status says that it is this snapshot, ready and read-only.
    fn open_in(&self, status: &JsonElement, host_pid: i32) -> Option<Selection> {
        let get = |name: &str| status.get_property(name).ok();
        let is = |name: &str| get(name)?.get_boolean().ok()?.then_some(());
        let text = |name: &str| get(name)?.get_string().ok()?.map(str::to_string);
        (get("hostPid")?.get_i32().ok()? == host_pid).then_some(())?;
        ["mountReady", "immutableSnapshot", "explicitReadOnly"].iter().try_for_each(|name| is(name))?;
        let open = Selection {
            image: self.source.clone(),
            container_uuid: text("snapshotContainerId")?,
            volume_oid: get("snapshotVolumeOid")?.get_u64().ok()?.to_string(),
            snapshot_xid: text("snapshotXid")?,
            name: text("snapshotName")?,
        };
        let is_wanted = self.name.as_ref().map_or(open.snapshot_xid == self.xid, |name| *name == open.name);
        (is_wanted && open.container_uuid == self.container && open.volume_oid == self.volume).then_some(open)
    }
}

impl Selection {
    /// The serial number the host gives the volume of this snapshot.
    fn serial(&self) -> u32 {
        let text = format!("apfs-snapshot:{}:{}:{}", self.container_uuid, self.volume_oid, self.snapshot_xid);
        let step = |hash: u32, byte: u16| (hash ^ u32::from(byte)).wrapping_mul(16_777_619);
        text.encode_utf16().fold(2_166_136_261, |hash, unit| step(step(hash, unit & 255), unit >> 8)).max(1)
    }
}

fn text(path: &Path) -> String {
    path.to_string_lossy().trim_end_matches('\\').to_string()
}

fn io(error: std::io::Error) -> Error {
    Error::io(error.to_string())
}

fn inside(path: &str, folder: &str) -> bool {
    equals_ignore_case(path, folder) || starts_with_ignore_case(path, &format!(r"{}\", folder.trim_end_matches(['\\', '/'])))
}

/// Creates a folder that must not exist yet, below parents that may.
fn create_new_folder(path: &str) -> Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        std::fs::create_dir_all(parent).map_err(io)?;
    }
    validate_local_path(path)?;
    files::create_directory(path).map_err(Error::win32)
}

/// `close` and a line end, or the end of standard input, closes the session.
fn watch_close_input() -> Receiver<Result<()>> {
    let (sender, receiver) = channel();
    std::thread::spawn(move || {
        let mut line = Vec::new();
        for byte in std::io::stdin().lock().bytes() {
            match byte {
                Ok(b'\n') | Err(_) => break,
                Ok(byte) if line.len() < 8 => line.push(byte),
                Ok(_) => break,
            }
        }
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        let is_close = line.is_empty() || line == b"close";
        let message = "Snapshot close input must be 'close' followed by a newline or end of input.";
        let _ = sender.send(if is_close { Ok(()) } else { Err(Error::argument(message)) });
    });
    receiver
}

/// Copies the snapshot's files to a new folder. Links stop the copy: they could lead outside.
fn copy_out(mount: &Path, destination: &str, keep_going: &mut dyn FnMut() -> Result<()>) -> Result<Copied> {
    create_new_folder(destination)?;
    let mut done = Copied { files: 0, directories: 1, bytes: 0 };
    let mut pending = vec![(mount.to_path_buf(), PathBuf::from(destination))];
    let mut buffer = vec![0u8; 1024 * 1024];
    while let Some((source, target)) = pending.pop() {
        for entry in std::fs::read_dir(&source).map_err(io)? {
            keep_going()?;
            let entry = entry.map_err(io)?;
            let (from, to) = (entry.path(), target.join(entry.file_name()));
            let facts = from.symlink_metadata().map_err(io)?;
            if facts.file_attributes() & REPARSE_POINT != 0 {
                return Err(Error::io("Copy-out stopped at a link or reparse point; the destination is partial."));
            }
            if facts.is_dir() {
                files::create_directory(&text(&to)).map_err(Error::win32)?;
                done.directories += 1;
                pending.push((from, to));
                continue;
            }
            let mut input = std::fs::File::open(&from).map_err(io)?;
            let mut output = std::fs::File::create_new(&to).map_err(io)?;
            loop {
                let read = input.read(&mut buffer).map_err(io)?;
                if read == 0 {
                    break;
                }
                std::io::Write::write_all(&mut output, &buffer[..read]).map_err(io)?;
                done.bytes += read as u64;
                keep_going()?;
            }
            done.files += 1;
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTAINER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn wanted() -> Selected {
        Selected { source: r"\\.\PhysicalDrive2".into(), container: CONTAINER.into(), volume: "101".into(), xid: "11".into(), ..Selected::default() }
    }

    fn status(change: &str, to: &str) -> JsonElement {
        let text = format!(
            r#"{{"hostPid":7,"mountReady":true,"immutableSnapshot":true,"explicitReadOnly":true,"snapshotContainerId":"{CONTAINER}","snapshotVolumeOid":101,"snapshotXid":"11","snapshotName":"before"}}"#
        );
        assert!(text.contains(change));
        JsonElement::parse(&text.replace(change, to)).unwrap()
    }

    #[test]
    fn only_the_wanted_snapshot_counts_as_open() {
        let open = wanted().open_in(&status("7", "7"), 7).unwrap();
        assert_eq!((open.snapshot_xid.as_str(), open.name.as_str()), ("11", "before"));
        let by_name = |name: &str| Selected { name: Some(name.into()), xid: String::new(), ..wanted() };
        assert_eq!(by_name("before").open_in(&status("7", "7"), 7), Some(open));
        assert_eq!(by_name("after").open_in(&status("7", "7"), 7), None);
        assert_eq!(wanted().open_in(&status("7", "7"), 8), None);
        let wrong = [
            ("mountReady\":true", "mountReady\":false"),
            ("immutableSnapshot\":true", "immutableSnapshot\":false"),
            ("explicitReadOnly\":true", "explicitReadOnly\":1"),
            (CONTAINER, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            (":101", ":102"),
            ("\"11\"", "\"12\""),
            ("snapshotName", "other"),
        ];
        for (from, to) in wrong {
            assert_eq!(wanted().open_in(&status(from, to), 7), None, "{to}");
        }
    }

    #[test]
    fn one_source_and_one_snapshot() {
        let container = format!("apfs-container:{CONTAINER}");
        let args = |source: &[&str], snapshot: &[&str]| -> Vec<String> {
            source.iter().chain(&["--container-id", &container, "--volume-oid", "101"]).chain(snapshot).map(|a| a.to_string()).collect()
        };
        let good = parse(&args(&["--drive", "2"], &["--snapshot-xid", "11"])).unwrap();
        assert_eq!((good.source.as_str(), good.container.as_str(), good.xid.as_str()), (r"\\.\PhysicalDrive2", CONTAINER, "11"));
        for source in [&["--drive", "2x"][..], &["--drive", "02"], &["--drive", ""], &[], &["--drive", "2", "--image", r"C:\a.img"], &["--image", r"C:\none.img"]] {
            assert!(parse(&args(source, &["--snapshot-xid", "11"])).is_err(), "{source:?}");
        }
        for snapshot in [&["--snapshot-xid", "0"][..], &["--snapshot-xid", "+1"], &["--snapshot-name", "a\nb"], &[], &["--snapshot-xid", "1", "--snapshot-name", "a"]] {
            assert!(parse(&args(&["--drive", "2"], snapshot)).is_err(), "{snapshot:?}");
        }
    }
}
