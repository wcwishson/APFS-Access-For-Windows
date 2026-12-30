//! Puts this version in the place of an older one, without a question. An app since 2.0 is given
//! the new version to install. An earlier one is ended by its own command line, which ejects the
//! drives safely. The launcher it came from is replaced as an update does it, so that links to
//! it, starting with Windows and the folder with its files go on as before.

use std::ffi::OsStr;
use std::fs;
use std::io::{Error, Result};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use apfs_win::instance::{InstanceLock, ShowRequests, INSTANCE_NAME, REPLACE_NAME};
use apfs_win::registry::{user_text, RUN_KEY, RUN_VALUE};
use apfs_win::process;

use crate::install;
use crate::update::{self, Version};
use crate::winfsp::file_version;

pub const APP: &str = "ApfsAccess.Tray.exe";
pub const COMMAND_LINE: &str = "ApfsAccess.Cli.exe";
/// The background service of releases before 2.0, and the program that serves a mounted drive.
const SERVICE: &str = "ApfsAccess.Service.exe";
const MOUNT: &str = "ApfsAccess.FsHost.exe";
/// Earlier releases unpacked the program into this folder beside the launcher.
const UNPACKED: &str = ".apfsaccess-portable";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn older_version(file: &Path, own: &str) -> Option<Version> {
    let (a, b, c, _) = file_version(file)?;
    let found = (a.into(), b.into(), c.into());
    (Some(found) < update::version(own)).then_some(found)
}

fn text((a, b, c): Version) -> String {
    if c == 0 { format!("{a}.{b}") } else { format!("{a}.{b}.{c}") }
}

/// An app of an older version that runs now.
pub struct Older {
    version: Version,
    program: PathBuf,
    /// Process id and creation time.
    app: (u32, i64),
}

impl Older {
    pub fn find(own: &str) -> Option<Older> {
        let running = process::programs_named(APP).into_iter();
        running.filter(|(id, _)| *id != process::current_process_id()).find_map(|(id, program)| {
            let app = (id, process::observe_creation_time(id)?);
            Some(Older { version: older_version(&program, own)?, program, app })
        })
    }

    /// Gives the running app this version to install, as if it had downloaded it: it warns when
    /// files are open and restarts by itself. `false`: it cannot do that.
    pub fn hand_over(&self, new: &Path) -> bool {
        let launcher = self.program.parent().and_then(install::origin).map(|(launcher, _)| launcher).filter(|launcher| launcher.is_file());
        launcher.is_some_and(|launcher| update::hand_over(&launcher, new).is_ok()) && ShowRequests::send(REPLACE_NAME)
    }

    /// Asks it to end. `false`: it goes on, because the person wanted that.
    pub fn close(&self) -> Result<bool> {
        let has_ended = || !update::runs(self.app) && InstanceLock::acquire(INSTANCE_NAME).is_some();
        if ShowRequests::send(REPLACE_NAME) {
            return Ok(update::wait(Duration::from_secs(120), has_ended));
        }
        // Releases before 2.0 only listen to their own command line.
        let arguments = ["quit", "--no-start-service", "--timeout-ms", "90000"];
        let quit = Command::new(self.program.with_file_name(COMMAND_LINE)).args(arguments).creation_flags(CREATE_NO_WINDOW).output()?;
        if update::wait(Duration::from_secs(if quit.status.success() { 15 } else { 1 }), has_ended) {
            return Ok(true);
        }
        // They stay after they had to lock a drive, although they have ejected it. Without a
        // program that serves a drive nothing is written any more, and what waits is on this PC.
        if self.parts(MOUNT).is_empty() {
            [APP, SERVICE].into_iter().flat_map(|name| self.parts(name)).for_each(update::end);
        }
        if update::wait(Duration::from_secs(5), has_ended) {
            return Ok(true);
        }
        let old = text(self.version);
        Err(Error::other(format!("APFS Access {old} is still busy and could not be closed. Quit it from its icon next to the clock, then start the new version again.")))
    }

    /// The running programs of this app with this name.
    fn parts(&self, name: &str) -> Vec<(u32, i64)> {
        let running = process::programs_named(name).into_iter().filter(|(_, file)| file.parent() == self.program.parent());
        running.filter_map(|(id, _)| Some((id, process::observe_creation_time(id)?))).collect()
    }
}

/// The launcher of an older version, which this one replaces: the one of the running app, the one
/// that was started last, or the one that starts with Windows.
pub fn older_launcher(launcher: &Path, root: &Path, running: Option<&Older>, own: &str) -> Option<PathBuf> {
    let last = install::origin(&root.join("payload-")).map(|(launcher, _)| launcher);
    let starting = user_text(RUN_KEY, RUN_VALUE).and_then(|line| program_of(&line));
    let beside = running.map(|older| beside(&older.program)).unwrap_or_default();
    choose(beside.into_iter().chain(last).chain(starting), launcher, own)
}

/// The program of a command line whose first part is in quotes, or which is only a path.
fn program_of(line: &str) -> Option<PathBuf> {
    let program = line.strip_prefix('"').map_or(Some(line), |rest| rest.split('"').next())?;
    Some(program.into())
}

fn choose(candidates: impl Iterator<Item = PathBuf>, launcher: &Path, own: &str) -> Option<PathBuf> {
    let is_same = |file: &Path| fs::canonicalize(file).ok() == fs::canonicalize(launcher).ok();
    candidates.filter(|file| is_launcher_name(file) && !is_same(file)).find(|file| older_version(file, own).is_some())
}

/// `APFS Access.exe`, `APFS.Access.exe` and `APFS.Access (1).exe`, but no program out of the ZIP.
fn is_launcher_name(file: &Path) -> bool {
    let name = file.file_name().and_then(OsStr::to_str).unwrap_or_default().to_ascii_lowercase();
    name.starts_with("apfs") && !name.starts_with("apfsaccess.") && name.ends_with(".exe")
}

/// The files beside the folder an earlier release unpacked its program into.
fn beside(program: &Path) -> Vec<PathBuf> {
    let unpacked = program.ancestors().find(|folder| folder.file_name() == Some(OsStr::new(UNPACKED)));
    let files = unpacked.and_then(Path::parent).and_then(|folder| fs::read_dir(folder).ok());
    files.into_iter().flatten().flatten().map(|file| file.path()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_that_starts_with_windows_is_read() {
        for line in [r#""D:\My Apps\APFS Access.exe""#, r#""D:\My Apps\APFS Access.exe" --with-windows"#, r"D:\My Apps\APFS Access.exe"] {
            assert_eq!(program_of(line), Some(r"D:\My Apps\APFS Access.exe".into()), "{line}");
        }
    }

    #[test]
    fn only_an_older_launcher_is_replaced() {
        let folder = std::env::temp_dir().join(format!("apfs-takeover-{}", std::process::id()));
        let program = folder.join(UNPACKED).join("payload-1").join(APP);
        fs::create_dir_all(program.parent().unwrap()).unwrap();
        // Any program of Windows has a version.
        let real = apfs_win::admin::system_folder().join("cmd.exe");
        let put = |name: &str| {
            fs::copy(&real, folder.join(name)).unwrap();
            folder.join(name)
        };
        put("ApfsAccess.Cli.exe");
        put("other.exe");
        fs::write(folder.join("APFS notes.exe"), "no program").unwrap();
        let own = put("APFS Access.exe");
        let find = |version: &str| choose(beside(&program).into_iter(), &own, version);
        assert_eq!(find("99.0.0"), None, "nothing else is a launcher");
        let old = put("APFS.Access (1).exe");
        assert_eq!(find("99.0.0"), Some(old));
        assert_eq!(find("1.0.0"), None, "a newer one stays");
        assert!(beside(Path::new(r"C:\Program Files\APFS Access\payload-1\ApfsAccess.Tray.exe")).is_empty());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn versions_are_written_as_people_know_them() {
        assert_eq!([(2, 0, 0), (2, 0, 1), (1, 0, 7)].map(text), ["2.0", "2.0.1", "1.0.7"]);
    }
}
