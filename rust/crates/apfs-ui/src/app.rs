//! Connects the window and the tray to the service: draws every change and carries out what the
//! person at the PC asks for. Work runs on its own thread, one at a time; the window stays alive.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use apfs_backend::CancelToken;
use apfs_ipc::app::{AppAnswer, AppRequest};
use apfs_ipc::constants::{commands, modes};
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload, DriveLetterPreferenceRequestPayload, OperationResultPayload};
use apfs_ipc::selected_target;
use apfs_launcher::update::{self, Release};
use apfs_json::NetDateTime as DateTime;
use apfs_model::admission::same_uuid;
use apfs_model::capabilities::allows_mount;
use apfs_model::models::{DeviceInventory, MountAccessMode, MountedVolumeState, RuntimeState, VolumeInfo};
use apfs_model::net::Guid;
use apfs_model::encrypted::EncryptedImageProfile;
use apfs_service::status::Update;
use apfs_service::Service;
use serde_json::{json, Value};

use crate::caller::{self, Caller};
use crate::desktop;
use crate::drives::DriveQuestion;
use crate::images::{self, OpenSnapshot};
use crate::settings::{launcher, Store, ThemeMode};
use crate::shell::{HostCommand, HostEvent, HostHandle, TrayIconKind, TrayItem};
use crate::view::{self, State};
use crate::words;

const GITHUB: &str = "https://github.com/wcwishson/APFS-Access-For-Windows";
/// The longest an operation may take; the service allows no more.
const OPERATION_MINUTES: i64 = 5;
/// How often to look whether Windows changed between light and dark.
const THEME_CHECK: Duration = Duration::from_secs(5);

const LOOKING: &str = "Looking for an update…";

/// What the open dialog is about.
#[derive(Clone)]
pub(crate) enum Question {
    Letter(Subject),
    MountAgain(Subject),
    Drive(DriveQuestion),
    OpenImage(Vec<(String, EncryptedImageProfile)>),
    Unlock(Subject),
    /// Ejecting although programs have files open: the action as it was chosen.
    GoOnAnyway(Vec<String>),
    /// Copying exactly this text, which the dialog shows.
    Report(String),
}

/// The volume an action is about, as it was observed when the person chose it.
#[derive(Clone)]
pub(crate) struct Subject {
    pub(crate) target: ApfsControlTarget,
    pub(crate) name: String,
}

#[derive(Default)]
struct Drawn {
    page: String,
    tray: Option<(TrayIconKind, String)>,
    menu: Vec<TrayItem>,
}

pub struct App {
    pub(crate) service: Arc<Service>,
    handle: HostHandle,
    store: Store,
    pub(crate) state: Mutex<State>,
    question: Mutex<Option<(String, Question)>>,
    drawn: Mutex<Drawn>,
    /// The downloaded release that takes over when the service has ended.
    installing: Mutex<Option<Release>>,
    pub(crate) snapshot: Mutex<Option<OpenSnapshot>>,
}

/// Whether this copy runs from the folder of the ZIP package, where no single file can be replaced.
fn is_unpacked() -> bool {
    std::env::current_exe().is_ok_and(|own| own == launcher())
}

/// Where releases are published. A test build may ask a server on this PC instead.
fn releases() -> String {
    std::env::var("APFSACCESS_TEST_RELEASES").ok().filter(|_| cfg!(feature = "test-window")).unwrap_or_else(|| update::RELEASES.into())
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// What finished work has to say: a short note, or a problem to read.
pub(crate) type Finished = Result<String, String>;

impl App {
    pub fn start(service: Arc<Service>, handle: HostHandle, store: Store) -> Arc<App> {
        let settings = store.load();
        let state = State {
            status: service.engine.status.latest().1,
            starts_with_windows: store.starts_with_windows(),
            dark: settings.theme.is_dark(),
            language: words::set(settings.language),
            settings,
            busy: None,
            update: None,
            toast: if update::is_running() { (1, format!("APFS Access was updated to {}.", view::version(env!("CARGO_PKG_VERSION")))) } else { (0, String::new()) },
            dialog: None,
            is_open: false,
            drives: Vec::new(),
            sheet: None,
        };
        let app = Arc::new(App {
            service,
            handle,
            store,
            state: Mutex::new(state),
            question: Mutex::default(),
            drawn: Mutex::default(),
            installing: Mutex::default(),
            snapshot: Mutex::default(),
        });
        app.draw();
        let window = Arc::downgrade(&app);
        app.service.set_window(Box::new(move |request| match window.upgrade() {
            Some(app) => app.answer_command(request),
            None => AppAnswer::of(Err("APFS Access is closing.".into())),
        }));
        let watching = app.clone();
        std::thread::spawn(move || watching.watch());
        let drives = app.clone();
        std::thread::spawn(move || drives.watch_drives());
        let updating = app.clone();
        std::thread::spawn(move || updating.look_for_updates());
        app
    }

    /// Follows the service until it ends, whoever asked for that.
    fn watch(&self) {
        let mut seen = 0;
        loop {
            match self.service.engine.status.wait_after(seen, THEME_CHECK) {
                Update::Status(version, status) => {
                    seen = version;
                    let is_other = {
                        let before = &lock(&self.state).status;
                        before.mount_points != status.mount_points || view::devices(before).len() != view::devices(&status).len()
                    };
                    self.change(|state| state.status = *status);
                    if is_other {
                        self.service.drives_changed();
                    }
                }
                Update::None => {
                    let dark = lock(&self.state).settings.theme.is_dark();
                    self.change(|state| state.dark = dark);
                }
                Update::Stopping(_) => {
                    // An opened snapshot closes, and its folder goes with it.
                    lock(&self.snapshot).take();
                    if let Some(release) = lock(&self.installing).take() {
                        let started = std::env::current_exe().and_then(|program| update::start(&program, &release, &launcher()));
                        if let Err(error) = started {
                            apfs_win::dialog::message(&format!("{} {error}", words::say("The update was not installed.")));
                        }
                    }
                    self.handle.send(HostCommand::Quit);
                    return;
                }
            }
        }
    }

    /// Looks for a newer release now and then, without disturbing anybody.
    fn look_for_updates(&self) {
        const FIRST: Duration = Duration::from_secs(15);
        const LATER: Duration = Duration::from_secs(6 * 60 * 60);
        std::thread::sleep(FIRST);
        if is_unpacked() {
            return;
        }
        if !update::is_running() {
            update::clean(&launcher());
        }
        loop {
            // A download that was not installed yet is offered again after every start.
            let is_waiting = update::handed_over(&launcher(), env!("CARGO_PKG_VERSION")).is_some();
            if (is_waiting || self.store.is_update_check_due()) && self.fetch_update().is_ok() {
                let _ = self.store.update_was_checked();
            }
            std::thread::sleep(LATER);
        }
    }

    /// A newer version was started and wants the place of this one. With a launcher it is
    /// installed like a download; without one this copy only ends. Open files are asked about.
    pub fn make_way(self: &Arc<Self>) {
        let newer = update::handed_over(&launcher(), env!("CARGO_PKG_VERSION"));
        let wanted = if newer.is_some() { "install-update" } else { "quit" };
        if let Some(newer) = newer {
            self.change(|state| state.update = Some(newer));
        }
        caller::on_behalf(Caller::Tray, || self.act(&[wanted]));
    }

    /// Downloads a newer release if there is one, and offers it in the window and the menus.
    fn fetch_update(&self) -> Finished {
        let launcher = launcher();
        let text = |error: std::io::Error| error.to_string();
        let found = update::find(&releases(), env!("CARGO_PKG_VERSION"), &launcher).map_err(text)?;
        let is_same = |release: &update::Release| view::version(&release.version) == view::version(env!("CARGO_PKG_VERSION"));
        let Some(release) = found.filter(|release| !(is_unpacked() && is_same(release))) else {
            return Ok("APFS Access is up to date.".into());
        };
        if is_unpacked() {
            let version = view::version(&release.version);
            return Err(format!("APFS Access {version} is out. This copy comes from the ZIP package: download the new ZIP from the GitHub page."));
        }
        // Only the person's own request is shown; another operation keeps its text.
        let is_shown = lock(&self.state).busy.as_deref() == Some(LOOKING);
        let mut shown = 0;
        let mut progress = |percent| {
            if is_shown && percent != shown {
                shown = percent;
                self.change(|state| state.busy = Some(format!("Downloading update: {percent}%")));
            }
        };
        update::download(&release, &launcher, &mut progress).map_err(text)?;
        let note = format!("APFS Access {} is ready. Click \"{}\" to install it.", view::version(&release.version), view::RELAUNCH);
        self.change(|state| state.update = Some(release));
        Ok(note)
    }

    pub(crate) fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut lock(&self.state));
        self.draw();
    }

    /// Sends what looks different from the last time.
    fn draw(&self) {
        // Held throughout, so that frames arrive in the order of the states they show.
        let mut drawn = lock(&self.drawn);
        let (page, dark, tray, menu): (_, _, _, Vec<TrayItem>) = {
            let state = lock(&self.state);
            let (icon, tooltip) = view::tray(&state.status);
            (view::page(&state).to_string(), state.dark, (icon, words::say(&tooltip)), view::tray_menu(&state).into_iter().map(TrayItem::said).collect())
        };
        if drawn.page != page {
            self.handle.send(HostCommand::Render { json: page.clone(), dark });
            drawn.page = page;
        }
        if drawn.tray.as_ref() != Some(&tray) {
            self.handle.send(HostCommand::SetTray { icon: tray.0, tooltip: tray.1.clone() });
            drawn.tray = Some(tray);
        }
        // An unchanged menu is left alone: replacing it would close it under the mouse.
        if drawn.menu != menu {
            self.handle.send(HostCommand::SetTrayMenu(menu.clone()));
            drawn.menu = menu;
        }
    }

    pub(crate) fn note(&self, text: impl Into<String>) {
        let text = text.into();
        if !caller::answer(|| AppAnswer::of(Ok(text.clone()))) {
            self.change(|state| state.toast = (state.toast.0 + 1, text));
        }
    }

    /// A short note about something that cannot be done now.
    pub(crate) fn refuse(&self, text: &str) {
        if !caller::answer(|| AppAnswer::of(Err(text.into()))) {
            self.note(text);
        }
    }

    pub(crate) fn ask(&self, mut dialog: Value, question: Option<Question>) {
        // What only informs is told to the command; the window stays as it is.
        if question.is_none() && caller::answer(|| AppAnswer::with_json(&dialog)) {
            return;
        }
        let id = Guid::new_v4().to_n();
        dialog["id"] = json!(id);
        if dialog["close"].is_null() {
            dialog["close"] = json!(if question.is_some() { "Cancel" } else { "Close" });
        }
        *lock(&self.question) = question.map(|question| (id, question));
        caller::answer(|| AppAnswer::with_json(&dialog));
        self.change(|state| state.dialog = Some(dialog));
        self.show_what_is_new();
    }

    /// The person at the tray wants to see it now. Who works in another window is not interrupted.
    fn show_what_is_new(&self) {
        match caller::current() {
            Caller::Window => self.handle.send(HostCommand::CallAttention),
            Caller::Tray => self.handle.send(HostCommand::Show),
            Caller::Command { .. } => true,
        };
    }

    pub(crate) fn tell(&self, title: &str, text: &str) {
        if !caller::answer(|| AppAnswer::of(Err(format!("{title}. {text}")))) {
            self.ask(json!({ "title": title, "text": text, "fields": [], "confirm": null, "danger": false }), None);
        }
    }

    // -------------------------------------------------------------- for the command line

    fn answer_command(self: &Arc<Self>, request: AppRequest) -> AppAnswer {
        match request {
            AppRequest::Page => {
                self.look_at_drives();
                let state = lock(&self.state);
                let mut page = view::page(&state);
                let buttons = view::ids(&page).into_iter().chain(view::tray_ids(&view::tray_menu(&state)));
                let mut buttons: Vec<Vec<String>> = buttons.map(|id| id.split(view::PART).map(str::to_string).collect()).collect();
                buttons.sort();
                buttons.dedup();
                page["buttons"] = json!(buttons);
                page["isLooking"] = json!(state.status.state == RuntimeState::Starting);
                AppAnswer::with_json(&page)
            }
            AppRequest::Press { id, force } => self.press(&id, force),
            AppRequest::Answer { values } => {
                let dialog = lock(&self.state).dialog.clone();
                match dialog.ok_or("The window shows no question.".to_string()).and_then(|dialog| Ok((dialog["id"].to_string(), view::filled_in(&dialog, values)?))) {
                    Ok((id, values)) => caller::hear(false, false, || self.answer(id.trim_matches('"'), values)),
                    Err(why) => AppAnswer::of(Err(why)),
                }
            }
            AppRequest::Show => {
                self.handle.send(HostCommand::ShowBehind);
                AppAnswer::of(Ok("The window is open.".into()))
            }
            AppRequest::Settings => {
                let state = lock(&self.state);
                AppAnswer::with_json(json!({
                    "start-with-windows": state.starts_with_windows, "start-minimized": state.settings.start_minimized,
                    "show-tips": state.settings.show_tips, "theme": state.settings.theme.name().to_lowercase(),
                    "language": state.settings.language,
                }))
            }
            AppRequest::Set { name, value } => self.set(&name, &value),
            AppRequest::Report => AppAnswer::of(Ok(self.report())),
            AppRequest::InUse { .. } | AppRequest::FindEncrypted { .. } => AppAnswer::of(Err("The window does not know this.".into())),
        }
    }

    /// Nobody keeps the list of drives up to date while the window is closed, and a command must not
    /// see what was there before the one that has just ended.
    fn look_at_drives(&self) {
        let drives = self.service.list_drives();
        let newest = self.service.engine.status.wait_after(0, Duration::ZERO);
        self.change(|state| {
            state.drives = drives;
            if let Update::Status(_, status) = newest {
                state.status = *status;
            }
        });
    }

    /// Only what could be clicked now can be pressed.
    fn press(self: &Arc<Self>, id: &str, force: bool) -> AppAnswer {
        self.look_at_drives();
        let (page, tray) = {
            let state = lock(&self.state);
            (view::page(&state), view::tray_ids(&view::tray_menu(&state)))
        };
        // For one volume, the window shows no button for all of them; a command may still mean all.
        let is_for_all = id == "eject-everything" || id.split(view::PART).next() == Some("mount-all");
        if !is_for_all && !view::ids(&page).iter().chain(&tray).any(|known| known == id) {
            return AppAnswer::of(Err("There is no such button now, or it is gray. \"window page\" lists what can be pressed.".into()));
        }
        let dialog = page["dialog"]["id"].as_str().filter(|_| page["dialog"]["progress"].is_null());
        if let Some(open) = dialog {
            if !view::ids(&page["dialog"]).iter().any(|known| known == id) {
                return AppAnswer::of(Err("The window shows a question. Answer or close it first with \"window answer\".".into()));
            }
            self.answer(open, None);
        }
        caller::hear(force, matches!(id, "quit" | "install-update"), || self.act(&id.split(view::PART).collect::<Vec<_>>()))
    }

    fn set(self: &Arc<Self>, name: &str, value: &str) -> AppAnswer {
        let page = {
            let state = lock(&self.state);
            [("start-with-windows", state.starts_with_windows), ("start-minimized", state.settings.start_minimized), ("show-tips", state.settings.show_tips)]
        };
        let button = match (name, value) {
            ("theme", "system" | "light" | "dark") => Some(format!("theme-{value}")),
            ("language", _) => match words::choice(value) {
                Some(code) => Some(format!("language-{code}")),
                None => {
                    let known: Vec<&str> = words::choices().map(|(code, _)| code).collect();
                    return AppAnswer::of(Err(format!("The language can be one of: {}.", known.join(", "))));
                }
            },
            (_, "on" | "off") => match page.iter().find(|(known, _)| *known == name) {
                Some((_, now)) if *now == (value == "on") => None,
                Some(_) => Some(name.into()),
                None => return AppAnswer::of(Err(format!("There is no setting '{name}'."))),
            },
            _ => return AppAnswer::of(Err("Use on or off, and system, light or dark for the theme.".into())),
        };
        caller::hear(false, false, || {
            if let Some(button) = button {
                self.act(&[&button]);
            }
        })
    }

    fn report(&self) -> String {
        let status = lock(&self.state).status.clone();
        crate::report::text(&status, &self.service.list_drives(), &apfs_win::registry::windows_version())
    }

    pub fn on_event(self: &Arc<Self>, event: HostEvent) {
        match event {
            HostEvent::TrayClicked => {
                self.handle.send(HostCommand::Show);
            }
            HostEvent::WindowFailed(error) => {
                let text = format!(
                    "{}\n\n{}\n\n{error}",
                    words::say("The APFS Access window could not be opened. Your drives keep working; the tray icon has the main commands."),
                    words::say("Install or repair the Microsoft Edge WebView2 Runtime and try again."),
                );
                // On a thread of its own: the app must go on, and can be quit, while nobody has read it.
                static IS_SHOWN: AtomicBool = AtomicBool::new(false);
                if !IS_SHOWN.swap(true, Ordering::SeqCst) {
                    std::thread::spawn(move || {
                        apfs_win::dialog::message(&text);
                        IS_SHOWN.store(false, Ordering::SeqCst);
                    });
                }
            }
            HostEvent::Shown(is_open) => {
                self.change(|state| {
                    state.is_open = is_open;
                    if !is_open {
                        // The next window must not repeat it.
                        state.toast.1.clear();
                    }
                });
                self.service.drives_changed();
            }
            HostEvent::Dialog { id, values } => self.answer(&id, values),
            HostEvent::Action(id) => self.act(&id.split(view::PART).collect::<Vec<_>>()),
            HostEvent::TrayAction(id) => caller::on_behalf(Caller::Tray, || self.act(&id.split(view::PART).collect::<Vec<_>>())),
        }
    }

    fn act(self: &Arc<Self>, parts: &[&str]) {
        match *parts {
            // All of these disconnect a mounted volume, some only for a moment.
            ["eject" | "eject-device" | "eject-all" | "eject-everything" | "quit" | "install-update", ..] | ["mount" | "mount-ro" | "fix" | "letter-now", _, _] => {
                if !self.take_on("Looking for open files…") {
                    return;
                }
                let (app, parts) = (self.clone(), parts.iter().map(|part| part.to_string()).collect());
                caller::spawn(move || app.go_on_unless_used(parts));
            }
            _ => self.act_now(parts),
        }
    }

    /// Ejects (quitting and updating do that too), or asks first when a program still has files open
    /// there. Looking for them is the work that was taken on; whatever comes next draws the page.
    fn go_on_unless_used(self: &Arc<Self>, parts: Vec<String>) {
        let parts_now: Vec<&str> = parts.iter().map(String::as_str).collect();
        let is_meant = |m: &MountedVolumeState| match *parts_now {
            ["eject" | "mount" | "mount-ro" | "fix" | "letter-now", _, volume] => m.volume_id == volume,
            [_, device] => m.device_id.as_deref() == Some(device),
            [_, device, uuid] => m.device_id.as_deref() == Some(device) && m.catalog_container_uuid.as_deref() == Some(uuid),
            _ => true,
        };
        let is_forced = matches!(caller::current(), Caller::Command { force: true, .. });
        let used = if is_forced { Vec::new() } else { self.service.volumes_in_use(is_meant) };
        lock(&self.state).busy = None;
        if used.is_empty() {
            return self.act_now(&parts_now);
        }
        if caller::is_command() {
            self.draw();
            let text = format!("{} {}", used.join(" "), apfs_ipc::app::FORCE);
            caller::answer(|| AppAnswer { in_use: true, ..AppAnswer::of(Err(text)) });
            return;
        }
        let verb = match parts_now[0] {
            "quit" => "Quit",
            "install-update" => "Update",
            "mount" | "mount-ro" => "Mount again",
            "fix" => view::RESTORE,
            "letter-now" => "Change the letter",
            "eject" if self.find(parts_now[1], parts_now[2]).is_some_and(|(_, v)| v.registered_image.is_some()) => "Lock",
            _ => "Eject",
        };
        self.ask(
            json!({
                "title": format!("{verb} while files are open?"),
                "text": format!("{} Changes that are not saved there yet would be lost. A copy that is still running stops, and the file it was working on stays incomplete. It is better to close the files first.", used.join(" ")),
                "fields": [], "confirm": format!("{verb} anyway"), "danger": true,
            }),
            Some(Question::GoOnAnyway(parts)),
        );
    }

    fn act_now(self: &Arc<Self>, parts: &[&str]) {
        match *parts {
            ["show"] => {
                self.handle.send(HostCommand::Show);
            }
            ["quit"] => self.ask_to_quit(),
            [verb, drive] if verb.starts_with("drive-") => self.act_on_drive(verb, drive, ""),
            [verb, drive, container] if verb.starts_with("drive-") => self.act_on_drive(verb, drive, container),
            ["rescan"] => self.work("Looking for APFS drives…", "Looking for drives failed", |app| {
                app.service.engine.poll(&CancelToken::none()).map(|()| String::new()).map_err(|e| e.to_string())
            }),
            ["theme-system"] => self.set_theme(ThemeMode::System),
            ["theme-light"] => self.set_theme(ThemeMode::Light),
            ["theme-dark"] => self.set_theme(ThemeMode::Dark),
            [id] if id.starts_with("language-") => {
                if let Some(code) = words::choice(&id["language-".len()..]) {
                    self.change(|state| (state.settings.language, state.language) = (code, words::set(code)));
                    self.save();
                }
            }
            ["start-minimized"] => {
                lock(&self.state).settings.start_minimized ^= true;
                self.save();
            }
            ["show-tips"] => {
                lock(&self.state).settings.show_tips ^= true;
                self.save();
            }
            ["start-with-windows"] => {
                let wanted = !lock(&self.state).starts_with_windows;
                let saved = self.store.set_starts_with_windows(wanted);
                let now = self.store.starts_with_windows();
                self.change(|state| state.starts_with_windows = now);
                if let Err(error) = saved {
                    self.tell("The setting was not saved", &error.to_string());
                }
            }
            ["report"] => self.work("Preparing the report…", "The report could not be made", |app| {
                let report = app.report();
                app.ask(
                    json!({
                        "title": "Copy this problem report?",
                        "text": "This is all that is copied. The names of your drives, volumes and files, their ids and places are left out. Nothing is sent: the report only leaves this PC if you paste it somewhere. Everybody can read what is on GitHub.",
                        "report": report, "fields": [], "confirm": "Copy", "danger": false,
                    }),
                    Some(Question::Report(report)),
                );
                Ok(String::new())
            }),
            ["check-update"] => {
                // The answer appears in the window.
                if matches!(caller::current(), Caller::Tray) {
                    self.handle.send(HostCommand::Show);
                }
                self.work(LOOKING, "The update could not be downloaded", App::fetch_update)
            }
            // The replacement starts when the service has ended; see `watch`.
            ["install-update"] => self.work("Updating. APFS Access starts again by itself…", "The update was not installed", |app| {
                caller::answer(|| AppAnswer::of(Ok("APFS Access is being updated and starts again by itself.".into())));
                *lock(&app.installing) = lock(&app.state).update.clone();
                app.service.quit().map(|()| String::new()).inspect_err(|_| *lock(&app.installing) = None)
            }),
            ["open-github"] => self.open(GITHUB),
            ["open-image"] => self.choose_image(),
            ["open-snapshot", image, container, object, xid] => self.open_snapshot(image, container, object, xid),
            ["delete-snapshot", volume, number, name] => self.ask_snapshot_deletion(volume, number, name),
            ["eject-everything"] => self.eject_everything(),
            ["eject-device", device] => self.eject_group("Ejecting APFS drive…", commands::DEVICE_EJECT, device, None),
            ["mount-all", device] => self.mount_all(device, None),
            ["mount-all", device, uuid] => self.mount_all(device, Some(uuid)),
            ["eject-all", device, uuid] => self.eject_group("Ejecting all volumes…", commands::CONTAINER_UNMOUNT, device, Some(uuid)),
            [verb, device, volume] => match self.find(device, volume) {
                Some((device, volume)) => self.act_on(verb, &device, &volume),
                None => self.refuse("This volume is no longer connected."),
            },
            _ => {}
        }
    }

    fn find(&self, device: &str, volume: &str) -> Option<(DeviceInventory, VolumeInfo)> {
        let state = lock(&self.state);
        let device = view::devices(&state.status).iter().find(|d| d.device.device_id == device)?;
        Some((device.clone(), device.volumes.iter().find(|v| v.volume_id == volume)?.clone()))
    }

    fn act_on(self: &Arc<Self>, verb: &str, device: &DeviceInventory, volume: &VolumeInfo) {
        let mount = view::mount_of(&lock(&self.state).status, &volume.volume_id).cloned();
        if let ("open", Some(mount)) = (verb, &mount) {
            return self.open(&mount.mount_point);
        }
        let target = match selected_target::create(device, volume) {
            Ok(target) => target,
            Err(error) => return self.tell("This volume cannot be used", &error.to_string()),
        };
        let subject = Subject { target, name: volume.volume_name.clone() };
        let name = subject.name.clone();
        let mount_as = |mode: &'static str| {
            let subject = subject.clone();
            let title = format!("{name} could not be mounted");
            self.work("Opening drive…", &title, move |app| {
                app.run(commands::MOUNT, &subject.target, Some(mode)).map(|_| format!("{} is ready.", subject.name))
            })
        };
        match verb {
            "mount" => mount_as(modes::READ_WRITE),
            "mount-ro" => mount_as(modes::READ_ONLY),
            // Another drive may have got the number of the one that was opened before.
            "unlock" if view::is_drive(volume) => self.unlock_on_drive(volume),
            "unlock" => self.ask(images::unlock_dialog(&device.device.display_name), Some(Question::Unlock(subject))),
            "eject" if subject.target.registered_image.is_some() => self.work("Locking…", "The volume could not be locked", move |app| {
                app.run(commands::LOCK, &subject.target, None).map(|_| "The volume is locked.".into())
            }),
            "eject" => self.work("Ejecting APFS drive…", &format!("{name} could not be ejected"), move |app| {
                // It also says whether the drive can be unplugged.
                app.run(commands::EJECT, &subject.target, None).map(|result| result.diagnostic.unwrap_or_default())
            }),
            "remove" => self.work("Removing…", "The image was not removed", move |app| {
                app.service.remove_image(&subject.target.device_id).map(|()| "Removed from the list. The file is still there.".into()).map_err(|refusal| refusal.message)
            }),
            "letter-now" => self.work("Changing the drive letter…", "The drive letter was not changed", move |app| {
                let is_read_only = mount.is_some_and(|m| m.access_mode == MountAccessMode::ReadOnly);
                app.run(commands::EJECT, &subject.target, None)?;
                app.run(commands::MOUNT, &subject.target, Some(if is_read_only { modes::READ_ONLY } else { modes::READ_WRITE })).map(|_| format!("{} is ready.", subject.name))
            }),
            "fix" => self.work("Restoring full access…", &format!("Full access to {name} was not restored"), move |app| {
                app.run(commands::FIX, &subject.target, None).map(|_| format!("Full access to {} is restored.", subject.name))
            }),
            "snapshots" => self.work("Reading snapshots…", "The snapshots could not be read", move |app| app.show_snapshots(&subject)),
            "letter" => self.ask_letter(volume, subject),
            "rename" => self.ask_name(&volume.volume_id, &name),
            "limit" => {
                let state = lock(&self.state);
                let space = view::observed(Some(volume), view::mount_of(&state.status, &volume.volume_id));
                let seen = space.and_then(|s| s.volume.quota.as_ref()).map_or(0, |quota| quota.bytes);
                drop(state);
                self.ask_limit(&volume.volume_id, &name, seen);
            }
            _ => {}
        }
    }

    fn ask_letter(&self, volume: &VolumeInfo, subject: Subject) {
        let Some(preference) = volume.drive_letter_preference.as_ref().filter(|p| p.can_edit) else {
            return self.refuse("The drive letter of this volume cannot be changed.");
        };
        let current = preference.preferred_letter.as_ref().or(preference.actual_letter.as_ref());
        let letters: Vec<String> = preference.allowed_letters.chars().filter(char::is_ascii_alphabetic).map(String::from).collect();
        let options: Vec<Value> = letters.iter().map(|letter| json!([letter, format!("{letter}:")])).collect();
        let value = current.or(letters.first()).cloned().unwrap_or_default();
        self.ask(
            json!({
                "title": format!("Drive letter for {}", subject.name),
                "text": "This volume gets the letter every time it is mounted, as long as the letter is free.",
                "fields": [{ "key": "letter", "label": "Letter", "value": value, "options": options, "hint": "Only letters that are free now are in the list" }],
                "confirm": "Save", "danger": false,
            }),
            Some(Question::Letter(subject)),
        );
    }

    fn answer(self: &Arc<Self>, id: &str, values: Option<Vec<(String, String)>>) {
        if lock(&self.state).dialog.as_ref().is_none_or(|dialog| dialog["id"] != json!(id)) {
            return;
        }
        // The dialog about an open snapshot closes it.
        lock(&self.snapshot).take();
        lock(&self.state).dialog = None;
        let question = lock(&self.question).take().filter(|(asked, _)| asked == id);
        // What follows an answer draws the page itself, so that a sheet can go on without closing.
        let (Some((_, question)), Some(values)) = (question, values) else { return self.draw() };
        let value = |key: &str| values.iter().find(|(name, _)| name == key).map(|(_, value)| value.trim().to_string()).unwrap_or_default();
        // A password may begin or end with a space.
        let secret = values.iter().find(|(name, _)| name == "password").map(|(_, value)| value.clone()).unwrap_or_default();
        match question {
            Question::GoOnAnyway(parts) => self.act_now(&parts.iter().map(String::as_str).collect::<Vec<_>>()),
            Question::Letter(subject) => self.prefer_letter(subject, value("letter")),
            Question::MountAgain(subject) => self.act(&["letter-now", &subject.target.device_id, &subject.target.volume_id]),
            Question::Drive(question) => self.answer_about_drive(question, value),
            Question::OpenImage(volumes) => {
                let chosen = value("volume").parse().unwrap_or(0);
                self.open_encrypted(volumes, chosen, !value("changes").is_empty(), &secret)
            }
            Question::Unlock(subject) => self.unlock(subject.target, &secret),
            Question::Report(text) if desktop::copy(&text) => self.note("Copied. You can paste it into a report on GitHub now."),
            Question::Report(_) => self.refuse("Another program is using the clipboard. Try again."),
        }
    }

    fn prefer_letter(self: &Arc<Self>, subject: Subject, letter: String) {
        self.work("Saving preferred letter…", "The drive letter was not saved", move |app| {
            let target = &subject.target;
            let request = DriveLetterPreferenceRequestPayload {
                device_id: target.device_id.clone(),
                volume_id: target.volume_id.clone(),
                volume_uuid: target.volume_uuid.clone().unwrap_or_default(),
                letter: letter.clone(),
                target: Some(target.clone()),
            };
            app.service.prefer_letter(&request, &CancelToken::none()).map_err(|refusal| refusal.message)?;
            let now = view::mount_of(&app.service.engine.status.latest().1, &target.volume_id).and_then(view::letter_of);
            if now.is_some_and(|now| !letter.eq_ignore_ascii_case(&now.to_string())) {
                app.ask(
                    json!({
                        "title": format!("Use {letter}: now?"),
                        "text": format!("{} is ejected for a moment and comes back as {letter}:. Close files and folders on it first. Otherwise the new letter is used next time.", subject.name),
                        "fields": [], "confirm": "Change now", "danger": false, "close": "Next time",
                    }),
                    Some(Question::MountAgain(subject)),
                );
            }
            Ok(format!("{letter}: is saved."))
        });
    }

    /// Ejects a whole container or drive.
    fn eject_group(self: &Arc<Self>, busy: &str, command: &'static str, device: &str, uuid: Option<&str>) {
        let target = ApfsControlTarget { container_uuid: uuid.map(str::to_string), ..ApfsControlTarget::new(device, "") };
        self.work(busy, "Not every volume was ejected", move |app| {
            app.run(command, &target, None)?;
            Ok(format!("Safely ejected. {}", app.service.after_eject(&target.device_id)).trim_end().into())
        });
    }

    /// Mounts what is not mounted yet on a drive or in one of its containers. What is mounted stays as it is.
    fn mount_all(self: &Arc<Self>, device: &str, uuid: Option<&str>) {
        let (free, used): (Vec<(DeviceInventory, VolumeInfo)>, Vec<_>) = {
            let state = lock(&self.state);
            let found = view::devices(&state.status).iter().filter(|d| d.device.device_id == device).flat_map(|d| d.volumes.iter().map(move |v| (d.clone(), v.clone())));
            found.filter(|(_, v)| uuid.is_none() || same_uuid(uuid, v.catalog_container_uuid.as_deref())).partition(|(_, v)| view::mount_of(&state.status, &v.volume_id).is_none())
        };
        if free.is_empty() && used.is_empty() {
            return self.refuse("This drive or container is no longer connected, or has no volumes.");
        }
        self.work("Mounting all volumes…", "Not every volume could be mounted", move |app| {
            let mut failed = Vec::new();
            let mut done: Vec<Option<String>> = Vec::new();
            for (device, volume) in free.iter().filter(|(_, v)| allows_mount(v, false)) {
                let container = &volume.catalog_container_uuid;
                if done.contains(container) {
                    continue;
                }
                // A container where nothing is mounted is mounted at once, which is faster.
                let is_whole = container.is_some() && !used.iter().any(|(_, v)| v.catalog_container_uuid == *container);
                let (command, target) = if is_whole {
                    done.push(container.clone());
                    (commands::CONTAINER_MOUNT, Ok(ApfsControlTarget { container_uuid: container.clone(), ..ApfsControlTarget::new(&volume.device_id, "") }))
                } else {
                    (commands::MOUNT, selected_target::create(device, volume))
                };
                let mounted = target.map_err(|error| error.to_string()).and_then(|target| app.run(command, &target, Some(modes::READ_WRITE)));
                failed.extend(mounted.err());
            }
            if failed.is_empty() { Ok("All volumes are mounted.".into()) } else { Err(failed.join("\n\n")) }
        });
    }

    fn eject_everything(self: &Arc<Self>) {
        let devices: Vec<String> = {
            let state = lock(&self.state);
            let is_used = |d: &&DeviceInventory| d.volumes.iter().any(|v| view::mount_of(&state.status, &v.volume_id).is_some());
            view::devices(&state.status).iter().filter(is_used).map(|d| d.device.device_id.clone()).collect()
        };
        if devices.is_empty() {
            caller::answer(|| AppAnswer::of(Ok("No APFS volume is mounted.".into())));
            return;
        }
        self.work("Ejecting APFS drives…", "Not every drive could be ejected", move |app| {
            let eject = |id: &String| app.run(commands::DEVICE_EJECT, &ApfsControlTarget::new(id.clone(), ""), None).err();
            let failed: Vec<String> = devices.iter().filter_map(eject).collect();
            if !failed.is_empty() {
                return Err(failed.join("\n\n"));
            }
            let mut next: Vec<String> = devices.iter().map(|device| app.service.after_eject(device)).filter(|text| !text.is_empty()).collect();
            next.sort();
            next.dedup();
            Ok(format!("All APFS volumes are safely ejected. {}", next.join(" ")).trim_end().into())
        });
    }

    pub(crate) fn run(&self, command: &str, target: &ApfsControlTarget, mode: Option<&str>) -> Result<OperationResultPayload, String> {
        self.submit(request(command, target, mode))
    }

    fn submit(&self, request: ControlOperationRequestPayload) -> Result<OperationResultPayload, String> {
        let result = self.service.submit(request);
        if result.success { Ok(result) } else { Err(result.diagnostic.unwrap_or(result.code)) }
    }

    /// Marks the app as busy with this; false when it already is with something else.
    fn take_on(&self, what: &str) -> bool {
        let mut state = lock(&self.state);
        if state.busy.is_some() {
            drop(state);
            if matches!(caller::current(), Caller::Tray) {
                self.handle.send(HostCommand::Show);
            }
            self.refuse("Please wait until the current operation is done.");
            return false;
        }
        state.busy = Some(what.into());
        drop(state);
        self.draw();
        true
    }

    /// Does one thing at a time; `failure` is the title for a problem.
    pub(crate) fn work(self: &Arc<Self>, busy: &str, failure: &str, work: impl FnOnce(&App) -> Finished + Send + 'static) {
        if !self.take_on(busy) {
            return;
        }
        let (app, failure) = (self.clone(), failure.to_string());
        caller::spawn(move || {
            let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&app)));
            app.change(|state| state.busy = None);
            match finished.unwrap_or_else(|_| Err("The operation ended unexpectedly.".into())) {
                Ok(note) if note.is_empty() => {}
                Ok(note) => app.note(note),
                Err(error) => app.tell(&failure, &view::explain(&error)),
            }
        });
    }

    fn set_theme(&self, theme: ThemeMode) {
        self.change(|state| {
            state.settings.theme = theme;
            state.dark = theme.is_dark();
        });
        self.save();
    }

    fn save(&self) {
        let settings = lock(&self.state).settings.clone();
        self.draw();
        if let Err(error) = self.store.save(&settings) {
            self.tell("The setting was not saved", &error.to_string());
        }
    }

    fn open(&self, what: &str) {
        // A command gets the place itself, because opening it would put a window in front.
        if caller::answer(|| AppAnswer::of(Ok(what.into()))) {
            return;
        }
        if let Err(error) = desktop::open(what) {
            self.tell("It could not be opened", &error.to_string());
        }
    }
}

pub(crate) fn request(command: &str, target: &ApfsControlTarget, mode: Option<&str>) -> ControlOperationRequestPayload {
    let expires = DateTime::utc_now().add_minutes(OPERATION_MINUTES);
    ControlOperationRequestPayload::new(Guid::new_v4().to_d(), command, Some(target.clone()), mode.map(str::to_string), Some(expires))
}
