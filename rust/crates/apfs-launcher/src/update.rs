//! Finds a newer release, downloads it beside the launcher, and puts it in the place of the
//! launcher. The launcher file is always either the old or the new one, never half of one: it is
//! replaced in one step, by a file whose content was checked and that nobody can change meanwhile.
//! The old one stays until the new version says that it runs.

use std::fs::{self, File, OpenOptions};
use std::io::{Error, Read, Result, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use apfs_model::net::{hex_lower, sha256};
use apfs_win::sentinels::new_guid_n;
use apfs_win::{http, process};
use serde_json::{json, Value};
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{FileRenameInfo, SetFileInformationByHandle, DELETE, FILE_RENAME_INFO, FILE_SHARE_READ};

use crate::winfsp::file_version;

pub const RELEASES: &str = "https://api.github.com/repos/wcwishson/APFS-Access-For-Windows/releases/latest";
const ASSET: &str = "APFS.Access.exe";
const LARGEST: u64 = 512 << 20;
/// How this program is told to replace the launcher; see [`Plan`].
pub const APPLY: &str = "--apply-update";

// The new version reports through these; releases since 1.0.7 agree on them.
const TOKEN: &str = "APFSACCESS_UPDATE_TOKEN";
const VERSION: &str = "APFSACCESS_UPDATE_EXPECTED_VERSION";
const RECEIPT: &str = "APFSACCESS_UPDATE_RECEIPT_PATH";
/// .NET counts time from the year 1, Windows from 1601.
const TICKS_1601: i64 = 504_911_232_000_000_000;

const PATIENCE: Duration = Duration::from_secs(90);
const LOOK: Duration = Duration::from_millis(100);

/// Whether this process belongs to a version that is being tried out.
pub fn is_running() -> bool {
    std::env::var_os(TOKEN).is_some()
}

pub type Version = (u32, u32, u32);

pub fn version(text: &str) -> Option<Version> {
    let mut parts = text.split('.').map(|part| part.parse::<u32>().ok().filter(|number| number.to_string() == part));
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    url: String,
    size: u64,
    sha256: String,
}

impl Release {
    /// Reads what GitHub says about a release.
    pub fn read(answer: &[u8]) -> Option<Release> {
        let release: Value = serde_json::from_slice(answer).ok()?;
        let name = release["tag_name"].as_str()?.strip_prefix('v')?;
        let mut assets = release["assets"].as_array()?.iter().filter(|asset| asset["name"] == ASSET);
        let (asset, None) = (assets.next()?, assets.next()) else { return None };
        let sha = asset["digest"].as_str()?.strip_prefix("sha256:")?;
        let size = asset["size"].as_u64().filter(|size| (1..=LARGEST).contains(size))?;
        let is_final = release["draft"] == false && release["prerelease"] == false;
        let is_complete = version(name).is_some() && sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
        (is_final && is_complete).then_some(Release {
            version: name.into(),
            url: asset["browser_download_url"].as_str()?.into(),
            size,
            sha256: sha.to_ascii_lowercase(),
        })
    }
}

/// The published release, if it is newer than `current` or another build of the same version.
pub fn find(releases: &str, current: &str, launcher: &Path) -> Result<Option<Release>> {
    let mut answer = Vec::new();
    http::get(releases, 1 << 20, &mut |bytes| {
        answer.extend_from_slice(bytes);
    })?;
    let release = Release::read(&answer).ok_or_else(|| Error::other("GitHub gave no usable release."))?;
    let (published, own) = (version(&release.version), version(current));
    let is_wanted = published > own || published == own && hex_lower(&sha256(&fs::read(launcher)?)) != release.sha256;
    Ok(is_wanted.then_some(release))
}

fn beside(launcher: &Path, name: &str) -> PathBuf {
    launcher.with_file_name(name)
}

/// Where the download waits. The name is the one earlier releases use.
fn ready_file(launcher: &Path) -> PathBuf {
    let name = launcher.file_name().unwrap_or_default().to_string_lossy();
    beside(launcher, &format!(".{name}.update.ready"))
}

/// Downloads a release and checks it. `progress` gets percent.
pub fn download(release: &Release, launcher: &Path, progress: &mut dyn FnMut(u64)) -> Result<()> {
    let ready = ready_file(launcher);
    if fs::read(&ready).is_ok_and(|content| hex_lower(&sha256(&content)) == release.sha256) {
        return Ok(());
    }
    let mut content = Vec::with_capacity(release.size as usize);
    http::get(&release.url, release.size, &mut |bytes| {
        content.extend_from_slice(bytes);
        progress(content.len() as u64 * 100 / release.size);
    })?;
    if content.len() as u64 != release.size || hex_lower(&sha256(&content)) != release.sha256 {
        return Err(Error::other("The downloaded update is not the published file. Nothing was changed."));
    }
    let loading = beside(launcher, &format!(".APFS.Access.update.{}.download", new_guid_n()));
    let written = write_new(&loading, &content).and_then(|()| fs::rename(&loading, &ready));
    if written.is_err() {
        let _ = fs::remove_file(&loading);
    }
    written
}

fn write_new(path: &Path, content: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(content)?;
    file.sync_all()
}

/// Leaves `new` where a download waits, for the running app of `launcher` to install.
pub fn hand_over(launcher: &Path, new: &Path) -> Result<()> {
    let ready = ready_file(launcher);
    let _ = fs::remove_file(&ready);
    write_new(&ready, &fs::read(new)?)
}

/// The newer version that waits beside `launcher`, wherever it came from.
pub fn handed_over(launcher: &Path, own: &str) -> Option<Release> {
    let ready = ready_file(launcher);
    let (a, b, c, _) = file_version(&ready)?;
    let content = fs::read(&ready).ok()?;
    let is_newer = Some((a.into(), b.into(), c.into())) > version(own);
    is_newer.then(|| Release { version: format!("{a}.{b}.{c}"), url: String::new(), size: content.len() as u64, sha256: hex_lower(&sha256(&content)) })
}

/// Puts `new`, the launcher of this version, in the place of `launcher`, an older one that does
/// not run, and starts it there. The old one comes back if that does not work.
pub fn install_over(launcher: &Path, new: &Path, version: &str) -> Result<()> {
    hand_over(launcher, new)?;
    let content = fs::read(new)?;
    let result = apply(&Plan {
        launcher: launcher.into(),
        program: launcher.into(),
        sha256: hex_lower(&sha256(&content)),
        version: version.into(),
        app: (0, 0),
        patience: PATIENCE,
    });
    let _ = fs::remove_file(ready_file(launcher));
    result
}

/// Deletes what an earlier update left beside the launcher.
pub fn clean(launcher: &Path) {
    let folder = launcher.parent().and_then(|folder| fs::read_dir(folder).ok());
    for entry in folder.into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(".APFS.Access.update.") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Starts the replacement in a process of its own, a copy of `program` that is not part of the
/// new version. This process must end soon; the replacement waits for that.
pub fn start(program: &Path, release: &Release, launcher: &Path) -> Result<()> {
    let own = process::current_process_id();
    let started = process::observe_creation_time(own).unwrap_or_default();
    Command::new(program)
        .arg(APPLY)
        .arg(launcher)
        .args([&release.sha256, &release.version, &own.to_string(), &started.to_string()])
        .spawn()
        .map(drop)
}

/// What the replacement is to do: the arguments after [`APPLY`].
pub struct Plan {
    pub launcher: PathBuf,
    /// The installed app, started again when the update fails. Unlike the launcher it is in a
    /// folder where only administrators can write, and it starts with their rights.
    pub program: PathBuf,
    pub sha256: String,
    pub version: String,
    /// The app that asked for it: process id and creation time.
    pub app: (u32, i64),
    /// How long the app may take to end, and the new version to start.
    pub patience: Duration,
}

impl Plan {
    pub fn read(arguments: &[String]) -> Option<Plan> {
        let [launcher, sha256, version, id, started] = arguments else { return None };
        let app = (id.parse().ok()?, started.parse().ok()?);
        let program = std::env::current_exe().ok()?;
        Some(Plan { launcher: launcher.into(), program, sha256: sha256.clone(), version: version.clone(), app, patience: PATIENCE })
    }
}

/// Whether a process still runs. One that has ended can be opened for as long as any other
/// program, such as a virus scanner, keeps it open.
pub fn runs((id, started): (u32, i64)) -> bool {
    let process = process::open_process(process::PROCESS_QUERY_LIMITED_INFORMATION | process::SYNCHRONIZE, id);
    process.is_some_and(|process| {
        process::process_creation_time(process.as_handle()) == Some(started) && process::try_has_exited(process.as_handle()) != Some(true)
    })
}

pub fn wait(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let clock = Instant::now();
    loop {
        if done() {
            return true;
        }
        if clock.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(LOOK);
    }
}

/// Opens a file so that nobody else can change, delete or rename it.
fn hold(path: &Path) -> Result<File> {
    OpenOptions::new().access_mode(GENERIC_READ | DELETE).share_mode(FILE_SHARE_READ).open(path)
}

/// Gives an open file the name `target` in one step, in place of the file that has it now.
fn put_in_place(file: &File, target: &Path) -> Result<()> {
    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let header = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = header + 2 * name.len() + 2;
    let mut buffer = vec![0u64; size.div_ceil(8).max(size_of::<FILE_RENAME_INFO>().div_ceil(8))];
    // SAFETY: the buffer is aligned and large enough for the structure and the name after it.
    let renamed = unsafe {
        let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*info).Anonymous.ReplaceIfExists = 1;
        (*info).FileNameLength = 2 * name.len() as u32;
        let start = buffer.as_mut_ptr().cast::<u8>().add(header).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), start, name.len());
        SetFileInformationByHandle(file.as_raw_handle(), FileRenameInfo, buffer.as_ptr().cast(), size as u32)
    };
    if renamed == 0 { Err(Error::last_os_error()) } else { Ok(()) }
}

/// Replaces the launcher and starts it. If the new version does not report within the time, the
/// old launcher comes back and the old app is started instead.
pub fn apply(plan: &Plan) -> Result<()> {
    let launcher = &plan.launcher;
    if !wait(plan.patience, || !runs(plan.app)) {
        return Err(Error::other("APFS Access did not end; the update was not installed."));
    }
    let id = new_guid_n();
    let backup = beside(launcher, &format!(".APFS.Access.update.{id}.backup"));
    let receipt = beside(launcher, &format!(".APFS.Access.update.{id}.receipt.json"));
    let result = match replace(plan, &backup).map(|new| try_out(plan, &receipt, new)) {
        Ok(Ok(true)) => Ok(()),
        Err(error) => {
            restart(&plan.program)?;
            Err(error)
        }
        Ok(tried) => {
            let back = || hold(&backup).and_then(|old| put_in_place(&old, launcher));
            if !wait(Duration::from_secs(10), || back().is_ok()) {
                return Err(Error::other(format!("The old version could not be put back. It is kept as {}.", backup.display())));
            }
            restart(&plan.program)?;
            Err(tried.err().unwrap_or_else(|| Error::other("The new version did not start; the old one was put back.")))
        }
    };
    let _ = fs::remove_file(receipt);
    let _ = fs::remove_file(backup);
    result
}

/// Puts the checked download in the place of the launcher, after a copy of the old one is safe.
/// The result keeps it from being changed before it is started.
fn replace(plan: &Plan, backup: &Path) -> Result<File> {
    let mut new = hold(&ready_file(&plan.launcher))?;
    let mut content = Vec::new();
    new.read_to_end(&mut content)?;
    if hex_lower(&sha256(&content)) != plan.sha256 {
        return Err(Error::other("The downloaded update was changed; it was not installed."));
    }
    write_new(backup, &fs::read(&plan.launcher)?)?;
    let mut problem = None;
    // A virus scanner may look at the old file for a moment.
    if wait(Duration::from_secs(10), || put_in_place(&new, &plan.launcher).map_err(|error| problem = Some(error)).is_ok()) {
        return Ok(new);
    }
    let _ = fs::remove_file(backup);
    Err(problem.unwrap_or_else(|| Error::other("The launcher could not be replaced.")))
}

/// Starts the new launcher and waits until its app reports. A new app that never becomes ready is ended.
fn try_out(plan: &Plan, receipt: &Path, checked: File) -> Result<bool> {
    let token = hex_lower(&sha256(format!("{}{}", new_guid_n(), new_guid_n()).as_bytes()));
    let mut started = Command::new(&plan.launcher).env(TOKEN, &token).env(VERSION, &plan.version).env(RECEIPT, receipt).spawn()?;
    drop(checked);
    let (mut app, mut is_ready) = (None, false);
    let mut looks_ready = || {
        let Some(report) = fs::read(receipt).ok().and_then(|text| serde_json::from_slice::<Value>(&text).ok()) else { return false };
        let is_ours = report["token"] == token.as_str() && report["expectedVersion"] == plan.version.as_str();
        let id = report["processId"].as_u64().and_then(|id| u32::try_from(id).ok());
        let time = report["processStartTimeUtcTicks"].as_i64().map(|ticks| ticks - TICKS_1601);
        app = id.zip(time).filter(|app| is_ours && runs(*app));
        app.is_some() && report["phase"] == "ready"
    };
    // A launcher that failed has said so and comes to nothing more.
    wait(plan.patience, || {
        is_ready = looks_ready();
        is_ready || started.try_wait().is_ok_and(|end| end.is_some_and(|status| !status.success()))
    });
    if !is_ready {
        let _ = started.kill();
        if let Some(app) = app {
            end(app);
        }
    }
    Ok(is_ready)
}

/// Ends a program at once.
pub fn end(app: (u32, i64)) {
    const TERMINATE: u32 = 1;
    let Some(running) = process::open_process(TERMINATE | process::SYNCHRONIZE | process::PROCESS_QUERY_LIMITED_INFORMATION, app.0) else { return };
    if process::process_creation_time(running.as_handle()) == Some(app.1) {
        // SAFETY: the handle is open and names the process that is meant.
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess(running.as_raw_handle(), 1) };
        process::wait_signaled(running.as_handle(), Some(Duration::from_secs(5)));
    }
}

fn restart(program: &Path) -> Result<()> {
    Command::new(program).env_remove(TOKEN).env_remove(VERSION).env_remove(RECEIPT).spawn().map(drop)
}

/// Tells the replacement how far this new version got: "launched", then "ready".
pub fn report(phase: &str, own_version: &str) -> Result<()> {
    let read = |name: &str| std::env::var(name).unwrap_or_default();
    let (token, expected, receipt) = (read(TOKEN), read(VERSION), PathBuf::from(read(RECEIPT)));
    if token.is_empty() {
        return Ok(());
    }
    if token.len() != 64 || expected != own_version || !receipt.is_absolute() {
        return Err(Error::other("This is not the expected version."));
    }
    let own = process::current_process_id();
    let started = process::observe_creation_time(own).unwrap_or_default() + TICKS_1601;
    let text = json!({ "token": token, "expectedVersion": expected, "phase": phase, "processId": own, "processStartTimeUtcTicks": started });
    let fresh = receipt.with_extension(format!("{}.tmp", new_guid_n()));
    fs::write(&fresh, text.to_string())?;
    fs::rename(&fresh, &receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_newer_version_is_handed_over() {
        let folder = std::env::temp_dir().join(format!("apfs-hand-over-{}", process::current_process_id()));
        fs::create_dir_all(&folder).unwrap();
        let launcher = folder.join("APFS Access.exe");
        assert_eq!(handed_over(&launcher, "2.0.0"), None);
        // Any program of Windows has a version.
        hand_over(&launcher, &apfs_win::admin::system_folder().join("cmd.exe")).unwrap();
        let newer = handed_over(&launcher, "2.0.0").unwrap();
        assert!(version(&newer.version) > version("2.0.0") && newer.sha256 == hex_lower(&sha256(&fs::read(ready_file(&launcher)).unwrap())));
        assert_eq!(handed_over(&launcher, "99.0.0"), None);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_process_that_ended_does_not_run_although_somebody_keeps_it_open() {
        let mut child = Command::new(apfs_win::admin::system_folder().join("cmd.exe")).args(["/c", "pause"]).stdin(std::process::Stdio::piped()).spawn().unwrap();
        let app = (child.id(), process::observe_creation_time(child.id()).unwrap());
        assert!(runs(app) && !runs((app.0, app.1 + 1)));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(process::observe_creation_time(app.0), Some(app.1), "this test keeps it open");
        assert!(!runs(app));
    }
}
