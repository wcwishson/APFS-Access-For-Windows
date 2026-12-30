//! Starts the app of this package in the background when no app answers.

use crate::output::exit;
use apfs_ipc::constants::codes;
use std::io::{Error, Result};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use windows_sys::Win32::Foundation::{SetHandleInformation, ERROR_ACCESS_DENIED, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW};

/// The settings of the environment that the app takes over from its caller.
const KEPT: [&str; 4] = ["APFSACCESS_PORTABLE_ROOT", "APFSACCESS_RUNTIME_ROOT", "APFSACCESS_SPOOL_ROOT", "APFSACCESS_RECOVERY_ROOT"];
/// Beginnings of names that would change how the app works.
const DROPPED: [&str; 4] = ["APFSACCESS_", "SERVICE__", "DOTNET_", "WEBVIEW2_"];

/// Why the app was not started: exit code, result code and message.
pub type Refusal = (i32, &'static str, String);

/// Starts the packaged app; nothing happens when this package has none.
pub fn start() -> std::result::Result<(), Refusal> {
    let own = std::env::current_exe().map(|path| path.to_string_lossy().into_owned()).unwrap_or_default();
    let places = apfs_ipc::auth::app_paths(&own).unwrap_or_default();
    let Some(app) = places.iter().map(PathBuf::from).find(|path| path.is_file()) else { return Ok(()) };
    // Asking for the permission here would put a question on the screen nobody may be looking at.
    if !apfs_win::admin::is_administrator() {
        let text = "APFS Access is not running, and starting it needs administrator permission. Open APFS Access, or add --elevate.";
        return Err((exit::ELEVATION, codes::ELEVATION_FAILED, text.into()));
    }
    launch(&app, &["--background"]).map_err(|error| match error.raw_os_error() {
        Some(code) if code == ERROR_ACCESS_DENIED as i32 => {
            (exit::ELEVATION, codes::ELEVATION_FAILED, "The APFS service could not be started with the current token.".into())
        }
        _ => (exit::SERVICE_UNAVAILABLE, codes::SERVICE_UNAVAILABLE, "The APFS service could not be started.".into()),
    })
}

/// Starts a program that goes on after this one ends and shares nothing with it: no console, no
/// output (whoever reads ours would wait for its end), and not the job of our caller.
fn launch(program: &Path, arguments: &[&str]) -> Result<()> {
    for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: takes any handle value; one that is not a handle only makes the call fail.
        unsafe { SetHandleInformation(GetStdHandle(stream), HANDLE_FLAG_INHERIT, 0) };
    }
    let spawn = |flags| {
        let mut command = Command::new(program);
        command.args(arguments).current_dir(program.parent().ok_or_else(|| Error::other("no folder"))?);
        for (name, _) in std::env::vars_os() {
            let upper = name.to_string_lossy().to_uppercase();
            if DROPPED.iter().any(|start| upper.starts_with(start)) && !KEPT.contains(&upper.as_str()) {
                command.env_remove(name);
            }
        }
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(flags).spawn()
    };
    match spawn(CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB) {
        // The job of our caller does not let anything out; the app then ends with that job.
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => spawn(CREATE_NO_WINDOW),
        started => started,
    }
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_gets_a_clean_environment_and_goes_on_alone() {
        let folder = std::env::temp_dir().join(format!("apfs-start-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let script = "set > seen.new & ren seen.new seen.txt";
        std::env::set_var("Service__NativeFsHostPath", r"C:\evil.exe");
        std::env::set_var("APFSACCESS_RUNTIME_ROOT", r"D:\kept");
        let program = folder.join("cmd.exe");
        std::fs::copy(std::env::var_os("ComSpec").unwrap(), &program).unwrap();
        launch(&program, &["/c", script]).unwrap();
        let seen = folder.join("seen.txt");
        for _ in 0..100 {
            if seen.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let text = std::fs::read_to_string(&seen).unwrap().to_lowercase();
        assert!(text.contains(r"apfsaccess_runtime_root=d:\kept") && text.contains("systemroot=") && !text.contains("evil"), "{text}");
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(folder);
    }
}
