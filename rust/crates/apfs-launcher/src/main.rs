//! `APFS Access.exe`: the one file people download. `--cli ...` passes everything after it to the
//! command line program; without options it starts the app. `--with-windows` says that Windows
//! starts it, not somebody who wants to see it.
#![windows_subsystem = "windows"]

use std::io::{Error, Result};
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::process::Command;

use apfs_launcher::takeover::{self, Older, APP, COMMAND_LINE};
use apfs_launcher::{install, update, winfsp};
use apfs_win::admin::{handed_over, is_administrator, start_as_administrator};
use apfs_win::instance::{ShowRequests, SHOW_NAME};
use apfs_win::registry::WITH_WINDOWS;
use apfs_win::{dialog, process};
use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};

static PACKAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/package.bin"));
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Only unpacks the program; a command line without administrator rights asks for it.
const UNPACK: &str = "--unpack";

fn declined() -> Error {
    Error::other("Administrator permission is required so APFS Access can read APFS USB drives and mount them in This PC.")
}

fn main() {
    // SAFETY: no pointers. Libraries loaded later come from Windows only, as the others do.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    let mut arguments = std::env::args().skip(1).peekable();
    let result = match arguments.peek().map(String::as_str) {
        Some(first) if first.eq_ignore_ascii_case("--cli") => {
            let code = command_line(arguments.skip(1).collect()).unwrap_or_else(|error| {
                eprintln!("APFS Access CLI startup failed: {error}");
                1
            });
            std::process::exit(code)
        }
        Some(UNPACK) => unpack().map(drop),
        _ => {
            let with_windows = arguments.next_if_eq(WITH_WINDOWS).is_some();
            while let (Some("--set"), Some(setting)) = (arguments.next().as_deref(), arguments.next()) {
                if let Some((name, value)) = handed_over(&setting) {
                    std::env::set_var(name, value);
                }
            }
            start(with_windows)
        }
    };
    if let Err(error) = result {
        dialog::message(&error.to_string());
        std::process::exit(1)
    }
}

/// Where the program is unpacked. Only administrators can write there.
fn root() -> Result<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os("APFSACCESS_TEST_INSTALL_ROOT") {
        return Ok(root.into());
    }
    let [programs, _] = apfs_model::win::program_files();
    if programs.is_empty() { Err(Error::other("The folder for programs is unknown.")) } else { Ok(Path::new(&programs).join("APFS Access")) }
}

fn unpack() -> Result<PathBuf> {
    let (root, launcher) = (root()?, std::env::current_exe()?);
    let program = install::install(PACKAGE, &root)?;
    let data = install::data_folder(&launcher)?;
    install::write_origin(&root, &launcher, &data)?;
    if !update::is_running() {
        // During an update the version before this one may still be needed.
        install::clean(&root, &program);
        install::clean(&data, &program);
    }
    Ok(program)
}

fn start(with_windows: bool) -> Result<()> {
    let given: &[&str] = if with_windows { &[WITH_WINDOWS] } else { &[] };
    let is_update = update::is_running();
    let older = if is_update { None } else { Older::find(VERSION) };
    // A second start only brings the running app to the front; that needs no rights.
    let is_there = || if with_windows { ShowRequests::is_heard(SHOW_NAME) } else { ShowRequests::send(SHOW_NAME) };
    if !is_update && older.is_none() && is_there() {
        return Ok(());
    }
    let launcher = std::env::current_exe()?;
    if !is_administrator() && !cfg!(debug_assertions) {
        return start_as_administrator(&launcher, given)?.map(drop).ok_or_else(declined);
    }
    prepare_winfsp()?;
    if !is_update {
        if older.as_ref().is_some_and(|older| older.hand_over(&launcher)) {
            return Ok(());
        }
        // Before the older app ends, as it knows best where it came from.
        let old_launcher = takeover::older_launcher(&launcher, &root()?, older.as_ref(), VERSION);
        if !older.map_or(Ok(true), |older| older.close())? {
            return Ok(());
        }
        if let Some(old) = old_launcher {
            return update::install_over(&old, &launcher, VERSION);
        }
    }
    let program = unpack()?;
    Command::new(program.join(APP))
        .args(given)
        .current_dir(&program)
        .env("APFSACCESS_LAUNCHER_PATH", &launcher)
        .env("APFSACCESS_PORTABLE_ROOT", install::data_folder(&launcher)?)
        .spawn()
        .map(drop)
}

fn prepare_winfsp() -> Result<()> {
    const RESTART: &str = "WinFsp was installed or updated after Windows started. Restart Windows once before APFS Access mounts a drive.";
    match winfsp::state() {
        winfsp::State::Ready => Ok(()),
        winfsp::State::NeedsRestart => Err(Error::other(RESTART)),
        winfsp::State::Missing => {
            if !dialog::ask("APFS Access needs WinFsp, a free driver that shows drives in Windows. Download and install it now?") {
                return Err(Error::other("APFS Access cannot run without WinFsp. You can also install it yourself: https://winfsp.dev/rel/"));
            }
            winfsp::install(&root()?.join("staging-winfsp"))?;
            match winfsp::state() {
                winfsp::State::Missing => Err(Error::other("WinFsp could not be installed. You can install it yourself: https://winfsp.dev/rel/")),
                _ => Err(Error::other(RESTART)),
            }
        }
    }
}

fn command_line(arguments: Vec<String>) -> Result<i32> {
    // SAFETY: no pointers; without a console of the caller this fails and output goes nowhere.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
    let root = root()?;
    let program = match install::installed(PACKAGE, &root)? {
        Some(program) => program,
        None if is_administrator() || cfg!(debug_assertions) => unpack()?,
        None => {
            let unpacking = start_as_administrator(&std::env::current_exe()?, &[UNPACK])?.ok_or_else(declined)?;
            process::wait_signaled(unpacking.as_handle(), None);
            install::installed(PACKAGE, &root)?.ok_or_else(|| Error::other("The program could not be unpacked."))?
        }
    };
    let status = Command::new(program.join(COMMAND_LINE)).args(arguments).status()?;
    Ok(status.code().unwrap_or(1))
}
