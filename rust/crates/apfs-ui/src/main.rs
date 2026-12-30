//! APFS Access: the background service, the tray icon and the dashboard in one program.
//!
//! `--background` starts it without opening the dashboard, as the command line program does.
//! `--with-windows` is a start by Windows, which can be set to show only the tray icon.
//! `--behind` opens the dashboard behind all other windows and leaves the keyboard where it is, for
//! tests and rebuilds while somebody works on this PC.
//! `--set NAME=value` hands over the few settings of the environment that a start as administrator
//! would lose. `--private-instance <32 hex digits>` runs a copy for tests that shares nothing with
//! the installed one; it is refused with administrator rights, so it can never reach a real drive.
#![windows_subsystem = "windows"]
#![recursion_limit = "256"]

mod app;
mod caller;
mod desktop;
mod drives;
mod images;
mod report;
mod settings;
mod shell;
mod view;
mod words;

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use apfs_win::admin::{self, handed_over};
use apfs_win::dialog;
use apfs_win::instance::{InstanceLock, ShowRequests, INSTANCE_NAME, REPLACE_NAME, SHOW_NAME};
use apfs_win::registry::WITH_WINDOWS;
use apfs_launcher::install;
use apfs_launcher::takeover::Older;
use apfs_launcher::update::{self, Plan};
use apfs_service::{config, Service, Setup};
use settings::Store;
use shell::{HostCommand, HostConfig, TrayIcons};

const FAILED: i32 = 1;
const NEEDS_ADMINISTRATOR: i32 = 5;
const ALREADY_RUNNING: i32 = 17;
#[derive(Default)]
struct Arguments {
    background: bool,
    behind: bool,
    with_windows: bool,
    private: Option<String>,
    set: Vec<(String, String)>,
}

fn parse(arguments: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let mut parsed = Arguments::default();
    let mut rest = arguments;
    while let Some(argument) = rest.next() {
        match argument.as_str() {
            "--background" => parsed.background = true,
            "--behind" => parsed.behind = true,
            WITH_WINDOWS => parsed.with_windows = true,
            "--private-instance" => {
                let id = rest.next().filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
                parsed.private = Some(id.ok_or("--private-instance needs 32 hex digits.")?);
            }
            "--set" => {
                let setting = rest.next().unwrap_or_default();
                parsed.set.push(handed_over(&setting).ok_or("--set needs a known NAME=value.")?);
            }
            other => return Err(format!("Unknown option '{other}'.")),
        }
    }
    Ok(parsed)
}

/// Says why the program does not run: in a window, or on standard error for the command line.
fn end(quiet: bool, code: i32, text: &str) -> ! {
    eprintln!("{text}");
    if !quiet {
        dialog::message(text);
    }
    std::process::exit(code)
}

/// `--apply-update ...`: the short life of this program after the app ended for an update.
fn replace_launcher(arguments: &[String]) -> ! {
    let plan = Plan::read(arguments).unwrap_or_else(|| end(true, 2, "The update is not described completely."));
    match update::apply(&plan) {
        Ok(()) => std::process::exit(0),
        Err(error) => end(false, FAILED, &format!("The update was not installed. {error}")),
    }
}

fn main() {
    let given: Vec<String> = std::env::args().skip(1).collect();
    if given.first().is_some_and(|first| first == update::APPLY) {
        replace_launcher(&given[1..]);
    }
    let arguments = parse(given.into_iter()).unwrap_or_else(|error| end(true, 2, &error));
    let quiet = arguments.background || arguments.behind || arguments.private.is_some();
    let (instance, shows, pipe) = match &arguments.private {
        None => (INSTANCE_NAME.to_string(), SHOW_NAME.to_string(), apfs_ipc::constants::PIPE_NAME.to_string()),
        Some(id) => (format!(r"Local\APFSAccess.{id}"), format!(r"Local\APFSAccess.Show.{id}"), format!("ApfsAccess.Private.{id}")),
    };
    // A second start only brings the first one to the front; that needs no rights.
    let older = if quiet { None } else { Older::find(env!("CARGO_PKG_VERSION")) };
    let is_there = || if arguments.with_windows { ShowRequests::is_heard(&shows) } else { ShowRequests::send(&shows) };
    if !arguments.background && !arguments.behind && older.is_none() && is_there() {
        return;
    }
    let is_administrator = admin::is_administrator();
    if arguments.private.is_some() && is_administrator {
        end(true, 2, "--private-instance is not for administrators.");
    }
    if arguments.private.is_none() && !is_administrator {
        start_as_administrator(&arguments);
    }
    let program = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf)).unwrap_or_default();
    if let Some((launcher, data)) = install::origin(&program) {
        std::env::set_var("APFSACCESS_LAUNCHER_PATH", launcher);
        std::env::set_var("APFSACCESS_PORTABLE_ROOT", data);
    }
    for (name, value) in &arguments.set {
        std::env::set_var(name, value);
    }
    let _ = update::report("launched", env!("CARGO_PKG_VERSION"));
    let prepared = config::runtime_root(&program).and_then(|root| config::prepare_environment(&root).map(|()| root));
    let root: PathBuf = prepared.unwrap_or_else(|error| end(quiet, FAILED, &format!("APFS Access cannot use its folder. {error}")));
    let closed = || match older?.close() {
        Ok(true) => InstanceLock::acquire(&instance),
        Ok(false) => std::process::exit(0),
        Err(error) => end(quiet, ALREADY_RUNNING, &error.to_string()),
    };
    let Some(lock) = InstanceLock::acquire(&instance).or_else(closed) else {
        end(quiet, ALREADY_RUNNING, "APFS Access is already running, perhaps for somebody else who is signed in on this PC. Quit it there, then start it here.")
    };
    let store = if arguments.private.is_some() { Store::private(&root) } else { Store::of_user() };
    let settings = store.load();
    let web_data = root.join("webview2");
    // Only a private copy, which can never reach a real drive, takes a list of made-up ones.
    let pretended_drives = arguments.private.as_ref().and_then(|_| std::env::var_os("APFSACCESS_PRETENDED_DRIVES")).map(PathBuf::from);
    let service = Service::start(Setup { program, root, pipe_name: pipe, arguments: Vec::new(), pretended_drives })
        .unwrap_or_else(|error| end(quiet, FAILED, &format!("APFS Access could not start. {error}")));
    store.follow_program();
    let ending = service.clone();
    desktop::at_session_end(move || {
        ending.shut_down();
    });

    let icon = |id| tray_icon::Icon::from_resource(id, None).expect("the program contains its icons");
    let config = HostConfig {
        title: "APFS Access".into(),
        window_icon: tao::platform::windows::IconExtWindows::from_resource(1, None).ok(),
        tray_icons: TrayIcons { idle: icon(2), mounted_read_write: icon(3), mounted_read_only: icon(4), error: icon(5) },
        tray_tooltip: "APFS Access: starting".into(),
        web_data,
    };
    // Whoever starts it by hand wants to see it, and after an update the window shows that it worked.
    let is_hidden = arguments.background || (arguments.with_windows && settings.start_minimized && !update::is_running());
    let first = if arguments.behind { HostCommand::ShowBehind } else { HostCommand::Show };
    let app: Arc<OnceLock<Arc<app::App>>> = Arc::default();
    let started = app.clone();
    let start = move |handle: shell::HostHandle| {
        let app_of_window = app::App::start(service, handle.clone(), store);
        let _ = started.set(app_of_window.clone());
        let _ = update::report("ready", env!("CARGO_PKG_VERSION"));
        if !is_hidden {
            handle.send(first);
        }
        // A private copy keeps its place.
        if let Some(requests) = (shows == SHOW_NAME).then(|| ShowRequests::listen(REPLACE_NAME)).flatten() {
            let app = app_of_window;
            std::thread::spawn(move || while requests.wait() {
                app.make_way();
            });
        }
        if let Some(requests) = ShowRequests::listen(&shows) {
            std::thread::spawn(move || while requests.wait() && handle.send(HostCommand::Show) {});
        }
    };
    let _held = lock;
    shell::run(config, start, move |event, _| {
        if let Some(app) = app.get() {
            app.on_event(event);
        }
    })
}

/// Hands over to a copy with administrator rights. The command line program never causes a
/// question on the screen: it has to be started as administrator itself.
fn start_as_administrator(arguments: &Arguments) -> ! {
    const NEEDED: &str = "Administrator permission is required so APFS Access can read APFS USB drives and mount them in This PC.";
    if arguments.background {
        end(true, NEEDS_ADMINISTRATOR, NEEDED);
    }
    let kept = [(arguments.behind, "--behind"), (arguments.with_windows, WITH_WINDOWS)];
    let kept: Vec<&str> = kept.iter().filter(|(is_given, _)| *is_given).map(|(_, name)| *name).collect();
    match std::env::current_exe().and_then(|program| admin::start_as_administrator(&program, &kept)) {
        Ok(Some(_)) => std::process::exit(0),
        Ok(None) => end(false, NEEDS_ADMINISTRATOR, NEEDED),
        Err(error) => end(false, FAILED, &format!("{NEEDED}\n\n{error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(arguments: &[&str]) -> Result<Arguments, String> {
        parse(arguments.iter().map(|a| a.to_string()))
    }

    #[test]
    fn only_known_settings_are_handed_over() {
        let parsed = read(&["--background", "--set", "APFSACCESS_RUNTIME_ROOT=D:\\a b=c"]).unwrap();
        assert!(parsed.background && parsed.private.is_none());
        assert_eq!(parsed.set, [("APFSACCESS_RUNTIME_ROOT".to_string(), "D:\\a b=c".to_string())]);
        for refused in [&["--set", "PATH=C:\\evil"][..], &["--set"], &["--private-instance", "short"], &["Service:NativeFsHostPath=x"]] {
            assert!(read(refused).is_err(), "{refused:?}");
        }
    }
}
