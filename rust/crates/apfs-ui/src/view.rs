//! What the dashboard and the tray show for a given state. Pure: the same state always gives the
//! same page (see the contract at the top of assets/app.js), tooltip and menu.

use std::collections::BTreeMap;

use apfs_ipc::drives::Drive;
use apfs_ipc::messages::{MountedVolumeDisplay, StatusChangedPayload};
use apfs_model::capabilities::{allows_mount, allows_ordinary_mount};
use apfs_model::encrypted::EncryptedVolumeState;
use apfs_model::models::{
    ApfsVolumeSpaceObservation, DeviceInventory, MountAccessMode, NativeWriteSafetyState, RuntimeState, VolumeInfo,
};
use apfs_model::net::eq_ignore_case;
use apfs_service::drives::{count, size};
use serde_json::{json, Value};

use apfs_launcher::update::Release;

use crate::settings::{Settings, ThemeMode};
use crate::words;
use crate::shell::{TrayIconKind, TrayItem};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The one click that installs a downloaded update.
pub const RELAUNCH: &str = "Relaunch to update";
pub const RESTORE: &str = "Restore Full Access";
const RESTORE_TIP: &str = "Looks for damage on the whole drive first, then tries to open the volume with write access again";

/// Shown without the last zero: 2.0.0 is "2.0" in the window.
pub fn version(full: &str) -> &str {
    full.strip_suffix(".0").unwrap_or(full)
}


pub use apfs_ipc::app::PART;

pub fn action(parts: &[&str]) -> String {
    parts.join(&PART.to_string())
}

/// Everything the dashboard depends on.
pub struct State {
    pub status: StatusChangedPayload,
    pub settings: Settings,
    pub starts_with_windows: bool,
    pub dark: bool,
    /// The code of the language in use.
    pub language: &'static str,
    pub busy: Option<String>,
    /// A newer release that is downloaded and checked.
    pub update: Option<Release>,
    /// A short message and its number; a new number shows it again.
    pub toast: (u64, String),
    pub dialog: Option<Value>,
    pub is_open: bool,
    pub drives: Vec<Drive>,
    pub sheet: Option<crate::drives::Sheet>,
}

impl State {
    /// Nobody looks at the drives while the window is closed.
    pub fn needs_drives(&self) -> bool {
        self.is_open || self.sheet.is_some()
    }
}

/// How a mounted volume is doing, from best to worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Health {
    Healthy,
    Finishing,
    ReadOnly,
    Attention,
    Problem,
}

impl Health {
    pub fn of(m: &MountedVolumeDisplay) -> Self {
        let safety = |state| m.native_write_safety_state == state;
        if m.state == RuntimeState::Error || m.recovery_active || safety(NativeWriteSafetyState::RecoveryBlocked) {
            Health::Problem
        } else if is_writing(m) || m.shutdown_drain_active || m.in_flight_mutation_callbacks > 0 {
            Health::Finishing
        } else if m.access_mode != MountAccessMode::ReadWrite || !m.write_enabled || safety(NativeWriteSafetyState::ReadOnlyFallback) {
            Health::ReadOnly
        } else if m.state != RuntimeState::MountedRw || !m.mount_ready {
            Health::Attention
        } else {
            Health::Healthy
        }
    }

    fn palette(self) -> &'static str {
        ["Green", "Blue", "Yellow", "Orange", "Red"][self as usize]
    }

    fn text(self) -> &'static str {
        ["Healthy read/write", "Finishing writes", "Read-only", "Needs attention", "Problem"][self as usize]
    }
}

/// Whether a volume is stuck or became read-only by itself. One the person made read-only is fine.
fn is_impaired(m: &MountedVolumeDisplay) -> bool {
    let health = Health::of(m);
    health > Health::ReadOnly || health == Health::ReadOnly && !m.read_only_by_choice
}

fn is_writing(m: &MountedVolumeDisplay) -> bool {
    m.pending_durability || m.wal_accepted_sequence > m.wal_apfs_durable_sequence || m.dirty_transaction_count > 0
}

fn first<'a>(texts: impl IntoIterator<Item = &'a Option<String>>) -> Option<&'a str> {
    texts.into_iter().flatten().map(String::as_str).find(|text| !text.trim().is_empty())
}

fn explained(v: &VolumeInfo, m: &MountedVolumeDisplay, health: Health) -> String {
    match health {
        Health::Healthy => "Full read/write access is available.".into(),
        Health::Finishing if is_writing(m) => "Recent writes are still settling. Wait a moment before unplugging.".into(),
        Health::Finishing if m.shutdown_drain_active => "APFS Access is finishing pending work before shutdown or eject.".into(),
        Health::Finishing => "A file operation is still in progress.".into(),
        Health::ReadOnly if m.read_only_by_choice => "Mounted read-only, as you chose. Files can be opened and copied, but not changed.".into(),
        Health::ReadOnly => {
            let reason = first([&m.recovery_reason, &v.native_write_admission_block_reason, &v.write_block_reason]);
            let reason = reason.map(|reason| format!(" Reason: {}", short(reason))).unwrap_or_default();
            format!("It is read-only, because changing files on it was not safe. They can still be opened and copied.{reason}")
        }
        Health::Attention => "Something is not right with this volume. Restore Full Access checks the drive and mounts it again.".into(),
        Health::Problem => match first([&m.recovery_reason]) {
            Some(reason) => format!("Files on it cannot be changed now. Reason: {}", short(reason)),
            None => "Something went wrong with this volume. Restore Full Access checks the drive and mounts it again.".into(),
        },
    }
}

/// Known technical messages and what they mean for the person at the PC.
const MEANINGS: &[(&[&str], &str)] = &[
    (
        &["still present after unmount", "still present after eject", "NamespaceStillPresent", "MountPointStillVisible"],
        "The drive could not be ejected because files or folders on it are open. Close File Explorer windows and programs that use the drive, then try again.",
    ),
    (
        &["quarantined", "StartupExit"],
        "The drive could not be started safely. Disconnect and reconnect it, or restart APFS Access.",
    ),
    (
        &["unsafe-ownership", "OwnerExitedWithMountNamespace", "OwnerTerminalProofUnproven", "ContainerMemberDetachUnproven"],
        "The drive is still being released. Wait a few seconds and try again; if that does not help, reconnect it.",
    ),
    (&["SharingViolation"], "Another program is using the drive right now. Wait a moment, then click Rescan."),
    (&["CatalogDeviceOpenFailed", "CatalogDeviceGeometryFailed"], "The drive is not ready yet. Wait a moment, then click Rescan."),
    (&["CatalogNoApfsStores", "CatalogDeviceEmpty"], "No readable APFS volumes were found on this drive."),
    (
        &["PhysicalWritePermission", "NativeWriteValidation", "ReadOnlyFallback", "WriteGateBlocked"],
        "Not every check for safe writing passed, so the drive can only be read. Files can be opened and copied from it.",
    ),
];

/// A message a person can act on, with the technical text below it.
pub fn explain(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return "Something went wrong. Reconnect the drive or restart APFS Access.".into();
    }
    let lower = raw.to_lowercase();
    let known = MEANINGS.iter().find(|(tokens, _)| tokens.iter().any(|token| lower.contains(&token.to_lowercase())));
    known.map_or_else(|| raw.to_string(), |(_, meaning)| format!("{meaning}\n\nDetails: {raw}"))
}

fn short(text: &str) -> String {
    let text = explain(text);
    let line = text.lines().next().unwrap_or_default();
    if line.chars().count() <= 160 { line.into() } else { format!("{}…", line.chars().take(159).collect::<String>()) }
}

pub fn item(id: String, label: &str, enabled: bool) -> Value {
    json!({ "id": id, "label": label, "disabled": !enabled })
}

/// The same entry with a word on what it does.
fn tipped(mut item: Value, tip: &str) -> Value {
    item["tip"] = tip.into();
    item
}

pub fn separator() -> Value {
    json!({ "separator": true })
}

/// None for a volume in a folder, as encrypted images that can be changed are.
pub fn letter_of(mount: &MountedVolumeDisplay) -> Option<char> {
    match mount.mount_point.trim_end_matches('\\').as_bytes() {
        [letter, b':'] if letter.is_ascii_alphabetic() => Some(letter.to_ascii_uppercase() as char),
        _ => None,
    }
}

pub fn mounts(status: &StatusChangedPayload) -> &[MountedVolumeDisplay] {
    status.mounted_volumes.as_deref().unwrap_or_default()
}

pub fn devices(status: &StatusChangedPayload) -> &[DeviceInventory] {
    status.connected_inventory.as_deref().unwrap_or_default()
}

pub fn mount_of<'a>(status: &'a StatusChangedPayload, volume_id: &str) -> Option<&'a MountedVolumeDisplay> {
    mounts(status).iter().find(|m| eq_ignore_case(&m.volume_id, volume_id))
}

fn is_reconnecting(status: &StatusChangedPayload, mount: &MountedVolumeDisplay) -> bool {
    let start = format!("APFS drive '{}", mount.mount_point);
    status.warnings.iter().any(|w| w.starts_with(&start) && w.contains("is reconnecting after sleep"))
}

fn space(observed: &ApfsVolumeSpaceObservation) -> Option<Value> {
    let free = observed.volume.available.bytes;
    let total = observed.volume.quota.as_ref().map_or(observed.container_total.bytes, |quota| quota.bytes);
    (total > 0).then(|| {
        let used = 1.0 - (free.min(total) as f64 / total as f64);
        json!({ "text": format!("{} free of {}", size(free.min(total)), size(total)), "fraction": used })
    })
}

/// A mounted drive is not read again; its mount program knows the present figures.
pub fn observed<'a>(volume: Option<&'a VolumeInfo>, mount: Option<&'a MountedVolumeDisplay>) -> Option<&'a ApfsVolumeSpaceObservation> {
    mount.and_then(|m| m.catalog_space.as_ref()).or(volume.and_then(|v| v.catalog_space.as_ref()))
}

fn row(label: &str, value: impl Into<String>) -> Value {
    let value: String = value.into();
    json!([label, if value.trim().is_empty() { "none".to_string() } else { value }])
}

/// The technical side of a volume.
pub fn details(volume: Option<&VolumeInfo>, mount: Option<&MountedVolumeDisplay>) -> Vec<Value> {
    let mut rows = Vec::new();
    if let Some(m) = mount {
        rows.push(row("Access", if m.access_mode == MountAccessMode::ReadWrite { "Read and write" } else { "Read-only" }));
        rows.push(row("Writing", format!("{} ({})", if m.write_enabled { "enabled" } else { "disabled" }, m.write_backend)));
        rows.push(row("Safety", m.native_write_safety_state.to_string()));
        let reason = m.recovery_reason.as_deref().unwrap_or("active");
        rows.push(row("Recovery", if m.recovery_active { reason } else { "not needed" }));
        rows.push(row("Unsaved changes", m.dirty_transaction_count.to_string()));
        rows.push(row("Last commit", m.last_commit_xid.map(|xid| xid.to_string()).unwrap_or_default()));
        for d in m.native_write_diagnostics.iter().flatten() {
            rows.push(row(&d.code, d.message.clone()));
        }
    }
    if let Some(space) = observed(volume, mount) {
        rows.push(row("Reserve", space.volume.reserve.as_ref().map_or("None".into(), |r| size(r.bytes))));
    }
    if let Some(v) = volume {
        let blocked = v.native_write_admission_block_reason.as_deref().or(v.write_block_reason.as_deref());
        rows.extend(blocked.filter(|text| !text.trim().is_empty()).map(|text| row("Write block", text)));
        let reasons = v.catalog_reasons.as_deref().unwrap_or_default();
        rows.extend((!reasons.is_empty()).then(|| row("Restrictions", reasons.join(", "))));
        rows.push(row("Volume UUID", v.catalog_volume_uuid.as_deref().unwrap_or_default()));
        rows.push(row("Volume ID", v.volume_id.as_str()));
        rows.push(row("Device ID", v.device_id.as_str()));
    }
    rows
}

pub fn is_drive(v: &VolumeInfo) -> bool {
    apfs_model::physical_permissions::normalize_device(Some(&v.device_id)).is_some()
}

/// A volume with what is done with it every day. Nothing is offered while its drive is worked on.
pub fn volume_card(state: &State, v: &VolumeInfo, is_busy: bool) -> Value {
    let mount = mount_of(&state.status, &v.volume_id);
    let id = |verb: &str| action(&[verb, &v.device_id, &v.volume_id]);
    let (can_mount, can_inspect) = (allows_mount(v, false), allows_mount(v, true));
    let is_registered = v.registered_image.is_some();
    let is_locked = is_registered || v.is_encrypted && is_drive(v);
    let is_beside_encrypted = v.catalog_reasons.as_ref().is_some_and(|all| all.iter().any(|r| r == apfs_model::capabilities::REASON_BESIDE_ENCRYPTED));
    let health = mount.map(Health::of);
    let reconnecting = mount.is_some_and(|m| is_reconnecting(&state.status, m));
    let summary = match (mount, health) {
        _ if is_busy => "This drive is being worked on.".into(),
        (Some(_), _) if reconnecting => "Waiting for the drive to come back after sleep.".into(),
        (Some(_), Some(Health::ReadOnly)) if is_locked && is_drive(v) => "The volume is unlocked. Its files can be opened and copied, but not changed.".into(),
        (Some(m), Some(health)) => explained(v, m, health),
        _ if is_registered && v.encryption_state == Some(EncryptedVolumeState::Failed) => "Not unlocked. Try again.".into(),
        _ if v.is_encrypted && is_drive(v) => "This volume is locked. Its password opens it for reading.".into(),
        _ if is_registered => "This image is locked. Its password opens it.".into(),
        _ if v.is_encrypted => "This volume is encrypted, so it cannot be mounted.".into(),
        _ if can_mount => "The APFS volume is not mounted.".into(),
        _ if can_inspect => "This volume belongs to macOS and can only be opened read-only.".into(),
        _ if is_beside_encrypted => "Another volume of this drive is encrypted. APFS Access cannot open this one next to it yet.".into(),
        _ => "This volume uses APFS features that APFS Access does not support.".into(),
    };
    let restores = mount.is_some_and(is_impaired) && !is_locked && allows_ordinary_mount(v);
    let primary = match mount {
        Some(_) => restores.then(|| json!({ "id": id("fix"), "label": RESTORE, "tooltip": RESTORE_TIP })),
        None if is_locked => Some(json!({ "id": id("unlock"), "label": "Unlock…", "accent": true, "tooltip": "Asks for the password and opens the volume" })),
        None if can_mount => Some(json!({ "id": id("mount"), "label": "Mount", "accent": true, "tooltip": "Makes the files available in File Explorer" })),
        None if can_inspect => Some(json!({ "id": id("mount-ro"), "label": "Inspect read-only", "tooltip": "Opens the volume for looking at files and copying them" })),
        None => None,
    };
    let letter = mount.and_then(letter_of);
    let can_choose = v.drive_letter_preference.as_ref().is_some_and(|p| p.can_edit);
    let mut menu = Vec::new();
    match mount {
        _ if is_registered => menu.extend(
            (mount.is_none() && !is_drive(v)).then(|| tipped(item(id("remove"), "Remove from this list", true), "The image file itself is not deleted")),
        ),
        Some(m) if m.access_mode == MountAccessMode::ReadWrite => {
            menu.push(tipped(item(id("mount-ro"), "Mount again read-only", true), "Protects the files from being changed until you allow it again"));
        }
        // One that became read-only by itself has Restore Full Access, which looks for damage first.
        Some(_) if can_mount && !restores => {
            menu.push(tipped(item(id("mount"), "Mount again with write access", true), "Files can be changed again"));
        }
        None if can_mount => menu.push(tipped(item(id("mount-ro"), "Mount read-only", true), "Files can be opened and copied, but not changed")),
        _ => {}
    }
    if !is_registered {
        let mut entry = tipped(item(id("letter"), "Change drive letter…", can_choose), "The letter this volume gets in File Explorer");
        entry["reason"] = json!("This volume has no letter of its own that could be saved.");
        menu.push(entry);
    }
    let observed = observed(Some(v), mount);
    json!({
        "key": v.volume_id,
        "title": if v.volume_name.trim().is_empty() { "APFS volume" } else { v.volume_name.as_str() },
        "letter": letter,
        "letterId": (can_choose && !is_busy).then(|| id("letter")),
        "palette": if reconnecting { "Blue" } else { health.map_or("Gray", Health::palette) },
        "stateText": if reconnecting { "Reconnecting" } else { health.map_or(if is_locked { "Locked" } else { "Not mounted" }, Health::text) },
        "summary": summary,
        "reconnecting": reconnecting,
        "space": observed.and_then(space),
        "primary": primary.filter(|_| !is_busy),
        "openId": mount.filter(|_| !is_busy).map(|_| id("open")),
        "ejectId": mount.filter(|_| !is_busy).map(|_| id("eject")),
        "locks": is_registered,
        "menu": if is_busy { Vec::new() } else { menu },
    })
}

pub fn summary(status: &StatusChangedPayload) -> String {
    let mounts = mounts(status);
    let Some(worst) = mounts.iter().map(Health::of).max() else {
        return if status.state == RuntimeState::Starting { "Looking for APFS drives…".into() } else { "No APFS volumes mounted.".into() };
    };
    let tail = match worst {
        Health::Healthy => "Full read/write access is available.",
        Health::Finishing => "Finishing recent writes.",
        Health::ReadOnly => "At least one is read-only.",
        Health::Attention | Health::Problem => "At least one needs attention.",
    };
    format!("{} mounted. {tail}", count(mounts.len() as u64, "APFS volume"))
}

const THEMES: [(ThemeMode, &str, &str); 3] =
    [(ThemeMode::System, "theme-system", "Follow Windows"), (ThemeMode::Light, "theme-light", "Light"), (ThemeMode::Dark, "theme-dark", "Dark")];

/// The whole page.
pub fn page(state: &State) -> Value {
    let check = |id: &str, label: &str, checked: bool| json!({ "id": id, "label": label, "checked": checked });
    let mut minimized = check("start-minimized", "Start minimized to the tray", state.settings.start_minimized);
    minimized["tip"] = "When it starts together with Windows, only the icon beside the clock appears".into();
    if !state.starts_with_windows {
        (minimized["disabled"], minimized["reason"]) = (true.into(), "This only counts when APFS Access starts with Windows.".into());
    }
    let themes: Vec<Value> = THEMES.iter().map(|(mode, id, label)| check(id, label, state.settings.theme == *mode)).collect();
    let languages: Vec<Value> = words::choices().map(|(code, name)| check(&format!("language-{code}"), name, state.settings.language == code)).collect();
    let is_starting = state.status.state == RuntimeState::Starting;
    let error = state.status.last_error.as_deref().map(short);
    let busy_text = state.busy.as_deref().unwrap_or(if is_starting { "Looking for APFS drives…" } else { "" });
    let (update_id, update_label) = update_entry(state);
    json!({
        "theme": if state.dark { "dark" } else { "light" },
        "summary": summary(&state.status),
        "busy": state.busy.is_some(),
        "busyText": busy_text,
        "rescanEnabled": state.busy.is_none() && !is_starting,
        "tips": state.settings.show_tips,
        "language": state.language,
        "update": state.update.as_ref().map(|release| json!({ "label": RELAUNCH, "enabled": state.busy.is_none(), "hint": format!("APFS Access {} is ready. Your drives are ejected safely, the new version is installed and starts by itself.", version(&release.version)) })),
        "diskImages": [tipped(item("open-image".into(), "Open encrypted image…", state.busy.is_none()), "Choose an image file from a Mac that is locked with a password")],
        "settings": [
            tipped(check("start-with-windows", "Start with Windows", state.starts_with_windows), "Your drives are ready as soon as you sign in"),
            minimized,
            tipped(check("show-tips", "Show tips", state.settings.show_tips), "Short explanations like this one"),
            { "id": "theme", "label": "Theme", "items": themes },
            { "id": "language", "label": "Language", "items": languages },
            separator(),
            tipped(item("report".into(), "Copy problem report…", true), "Shows the text first. It has no names or files in it, and nothing is sent."),
            tipped(item("open-github".into(), "Open GitHub page", true), "Opens your browser: news, help and problem reports"),
            tipped(item("star-github".into(), "Star APFS Access on GitHub", true), "Do you like the app? Opens your browser, where a click on Star helps others find it."),
            tipped(item(update_id.into(), &update_label, state.busy.is_none()), "Only looks for a newer version. You decide when it is installed."),
            separator(),
            tipped(item("quit".into(), "Quit APFS Access", true), "Ejects all APFS volumes safely first"),
        ],
        "drives": crate::drives::tree(state),
        "isLooking": is_starting || !state.is_open,
        "footer": error.unwrap_or_else(|| format!("APFS Access {}", version(VERSION))),
        "toast": state.toast.1, "toastId": state.toast.0,
        "dialog": state.dialog.clone().or_else(|| state.sheet.as_ref().map(|sheet| crate::drives::progress(sheet, &state.drives))),
    })
}

/// The buttons of a page that can be pressed now.
pub fn ids(page: &Value) -> Vec<String> {
    fn add(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Array(all) => all.iter().for_each(|one| add(one, found)),
            Value::Object(members) if members.get("disabled") != Some(&Value::Bool(true)) => {
                let is_dialog = members.contains_key("close") || members.contains_key("progress");
                for (name, value) in members {
                    match value.as_str().filter(|text| !text.is_empty()) {
                        // The id of a dialog is no button, and an entry with more entries only opens them.
                        Some(id) if matches!(name.as_str(), "openId" | "ejectId" | "letterId") || name == "id" && !is_dialog && !members.contains_key("items") => {
                            found.push(id.into());
                        }
                        Some(_) => {}
                        None => add(value, found),
                    }
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    add(page, &mut found);
    found.extend((page["rescanEnabled"] == true).then(|| "rescan".into()));
    found.sort();
    found.dedup();
    found
}

/// The same of the menu of the tray icon.
pub fn tray_ids(menu: &[TrayItem]) -> Vec<String> {
    let of = |item: &TrayItem| match item {
        TrayItem::Item { id, enabled: true, .. } | TrayItem::Check { id, .. } => vec![id.clone()],
        TrayItem::Group { items, .. } => tray_ids(items),
        _ => Vec::new(),
    };
    menu.iter().flat_map(of).collect()
}

/// The answer to a dialog as the window would give it: what is not said keeps the value it shows.
pub fn filled_in(dialog: &Value, given: Option<BTreeMap<String, String>>) -> Result<Option<Vec<(String, String)>>, String> {
    let Some(mut given) = given else { return Ok(None) };
    if dialog["confirm"].is_null() {
        return Err("This dialog can only be closed.".into());
    }
    let mut values = Vec::new();
    for field in dialog["fields"].as_array().into_iter().flatten() {
        let text = |name: &str| field[name].as_str().unwrap_or_default().to_string();
        if field["secret"] == true {
            return Err("A password is only accepted over standard input. Use \"images open\", \"unlock\" or \"change-password\".".into());
        }
        let value = given.remove(&text("key")).unwrap_or_else(|| text("value"));
        let options: Vec<&str> = field["options"].as_array().into_iter().flatten().filter_map(|option| option[0].as_str()).collect();
        if !options.is_empty() && !options.contains(&value.as_str()) {
            return Err(format!("\"{}\" can only be one of: {}.", text("key"), options.join(", ")));
        }
        if value.trim().is_empty() && field["options"].is_null() && field["check"].is_null() && field["units"].is_null() {
            return Err(format!("\"{}\" is missing: {}.", text("key"), text("label")));
        }
        values.push((text("key"), value));
    }
    match given.keys().next() {
        Some(unknown) => Err(format!("The dialog has no \"{unknown}\".")),
        None => Ok(Some(values)),
    }
}

fn update_entry(state: &State) -> (&'static str, String) {
    match &state.update {
        Some(release) => ("install-update", format!("{RELAUNCH} to {}", version(&release.version))),
        None => ("check-update", "Check for updates".into()),
    }
}

/// The tray icon and its tooltip, which Windows cuts off after 63 characters.
pub fn tray(status: &StatusChangedPayload) -> (TrayIconKind, String) {
    let mounted = mounts(status);
    let (icon, text) = if status.state == RuntimeState::Error {
        (TrayIconKind::Error, "a problem needs attention".to_string())
    } else if status.state == RuntimeState::MountedRw || status.state == RuntimeState::MountedRo {
        let icon = if status.state == RuntimeState::MountedRw { TrayIconKind::MountedReadWrite } else { TrayIconKind::MountedReadOnly };
        let more = if mounted.iter().any(is_impaired) {
            ", one needs attention"
        } else if mounted.iter().any(is_writing) {
            ", still saving"
        } else {
            ""
        };
        (icon, format!("{} mounted{more}", count(mounted.len() as u64, "volume")))
    } else if status.state == RuntimeState::Starting {
        (TrayIconKind::Idle, "looking for drives".into())
    } else if status.state == RuntimeState::Stopping {
        (TrayIconKind::Idle, "closing".into())
    } else {
        (TrayIconKind::Idle, "no volumes mounted".into())
    };
    (icon, format!("APFS Access: {text}"))
}

pub fn tray_menu(state: &State) -> Vec<TrayItem> {
    let item = |id: String, label: String, enabled| TrayItem::Item { id, label, enabled };
    let is_free = state.busy.is_none();
    let connected = devices(&state.status);
    let mounted = connected.iter().flat_map(|d| d.volumes.iter().map(move |v| (d, v)));
    let mounted: Vec<_> = mounted.filter_map(|(d, v)| Some((d, v, mount_of(&state.status, &v.volume_id)?))).collect();
    let eject = if mounted.is_empty() {
        item("eject".into(), "Eject APFS drives".into(), false)
    } else {
        let mut items: Vec<TrayItem> = mounted
            .iter()
            .map(|(d, v, m)| {
                let label = format!("Eject {} ({}, {})", d.device.display_name, m.mount_point.trim_end_matches('\\'), v.volume_name);
                item(action(&["eject", &v.device_id, &v.volume_id]), label, is_free)
            })
            .collect();
        if mounted.len() > 1 {
            items.extend([TrayItem::Separator, item("eject-everything".into(), "Eject all".into(), is_free)]);
        }
        TrayItem::Group { label: format!("Eject APFS drives ({})", mounted.len()), items }
    };
    let theme = |(mode, id, label): &(ThemeMode, &str, &str)| TrayItem::Check {
        id: id.to_string(),
        label: label.to_string(),
        checked: state.settings.theme == *mode,
    };
    let (update_id, update_label) = update_entry(state);
    vec![
        item("show".into(), "Show APFS Access".into(), true),
        TrayItem::Separator,
        eject,
        TrayItem::Separator,
        TrayItem::Group { label: "Theme".into(), items: THEMES.iter().map(theme).collect() },
        item(update_id.into(), update_label, is_free),
        TrayItem::Separator,
        item("quit".into(), "Quit".into(), true),
    ]
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use apfs_model::models::DeviceInfo;

    const IMAGE: &str = r"C:\disk.img";

    /// The page over these drives; their volumes are mounted where they say.
    pub(crate) fn state_with(drives: Vec<Drive>) -> State {
        let mut state = state(Vec::new(), Vec::new());
        let (mut inventory, mut mounted) = (Vec::new(), Vec::new());
        for drive in &drives {
            let mut volumes = Vec::new();
            for volume in drive.containers.iter().flat_map(|c| &c.volumes) {
                volumes.push(VolumeInfo::new(volume.id.clone(), drive.device.clone(), volume.name.clone(), true));
                mounted.extend(volume.mount_point.as_deref().map(|point| MountedVolumeDisplay { volume_id: volume.id.clone(), ..mount(&volume.name, &point[..1]) }));
            }
            let device = DeviceInfo { device_id: drive.device.clone(), display_name: drive.name.clone(), is_connected: true };
            inventory.push(DeviceInventory { device, volumes, topology: None });
        }
        (state.status.connected_inventory, state.status.mounted_volumes, state.drives) = (Some(inventory), Some(mounted), drives);
        state
    }

    fn volume(name: &str) -> VolumeInfo {
        let mut v = VolumeInfo::new(format!("{IMAGE}|{name}"), IMAGE, name, true);
        v.catalog_container_uuid = Some("c1".into());
        v
    }

    fn mount(name: &str, letter: &str) -> MountedVolumeDisplay {
        let mut m = MountedVolumeDisplay::default();
        (m.volume_id, m.mount_point, m.volume_name) = (format!("{IMAGE}|{name}"), format!("{letter}:\\"), name.into());
        m.access_mode = MountAccessMode::ReadWrite.into();
        m.state = RuntimeState::MountedRw.into();
        (m.write_enabled, m.mount_ready) = (true, true);
        m.native_write_safety_state = NativeWriteSafetyState::PilotReadWrite.into();
        m
    }

    /// The page with a volume in every condition.
    pub fn busy_page() -> Value {
        let mut locked = volume("Secret");
        locked.registered_image = Some(serde_json::from_value(json!({ "ContainerUuid": "c1" })).unwrap());
        let mut stuck = mount("Stuck", "S");
        stuck.recovery_active = true;
        let mut read_only = mount("Read", "R");
        (read_only.access_mode, read_only.write_enabled, read_only.read_only_by_choice) = (MountAccessMode::ReadOnly.into(), false, true);
        page(&state(vec![volume("Work"), volume("Stuck"), volume("Read"), volume("Free"), locked], vec![mount("Work", "W"), stuck, read_only]))
    }

    fn state(volumes: Vec<VolumeInfo>, mounts: Vec<MountedVolumeDisplay>) -> State {
        let device = DeviceInfo { device_id: IMAGE.into(), display_name: "Disk".into(), is_connected: true };
        let status = StatusChangedPayload {
            state: if mounts.is_empty() { RuntimeState::Idle } else { RuntimeState::MountedRw }.into(),
            mounted_volumes: Some(mounts),
            connected_inventory: Some(vec![DeviceInventory { device, volumes, topology: None }]),
            ..Default::default()
        };
        let settings = Settings::default();
        State { status, settings, starts_with_windows: false, dark: true, language: "en", busy: None, update: None, toast: (0, String::new()), dialog: None, is_open: false, drives: Vec::new(), sheet: None }
    }

    fn card(state: &State, index: usize) -> Value {
        volume_card(state, &devices(&state.status)[0].volumes[index], false)
    }

    fn entry(menu: &Value, verb: &str) -> Option<bool> {
        let is_it = |i: &&Value| i["id"].as_str().is_some_and(|id| id.split(PART).next() == Some(verb));
        menu.as_array()?.iter().find(is_it).map(|i| i["disabled"] == false)
    }

    #[test]
    fn a_volume_offers_what_can_be_done_with_it_now() {
        let state = state(vec![volume("Work"), volume("Spare")], vec![mount("Work", "W")]);
        let (work, spare) = (card(&state, 0), card(&state, 1));
        assert_eq!((&work["letter"], &work["palette"], &work["stateText"]), (&json!("W"), &json!("Green"), &json!("Healthy read/write")));
        assert_eq!(work["ejectId"], action(&["eject", IMAGE, r"C:\disk.img|Work"]));
        assert!(work["primary"].is_null());
        assert_eq!((entry(&work["menu"], "fix"), entry(&work["menu"], "letter")), (None, Some(false)));
        let busy = volume_card(&state, &devices(&state.status)[0].volumes[0], true);
        assert!(busy["ejectId"].is_null() && busy["openId"].is_null() && busy["menu"] == json!([]));
        assert_eq!((&spare["primary"]["label"], &spare["stateText"]), (&json!("Mount"), &json!("Not mounted")));
        assert!(spare["ejectId"].is_null() && spare["letter"].is_null());
        assert_eq!(entry(&spare["menu"], "mount-ro"), Some(true));
        assert_eq!(entry(&page(&state)["settings"], "check-update"), Some(true));
        assert_eq!(summary(&state.status), "1 APFS volume mounted. Full read/write access is available.");
        assert!(!state.needs_drives());
        let sheet = crate::drives::Sheet { drive: String::new(), kind: apfs_ipc::drives::JobKind::Check, name: String::new(), is_started: false, refusal: None };
        assert!(State { sheet: Some(sheet), ..state }.needs_drives());
    }

    #[test]
    fn full_access_is_restored_only_where_it_was_lost() {
        let offers = |change: fn(&mut VolumeInfo, &mut MountedVolumeDisplay)| {
            let (mut v, mut m) = (volume("Work"), mount("Work", "W"));
            change(&mut v, &mut m);
            let card = card(&state(vec![v], vec![m]), 0);
            (card["primary"]["label"].as_str().unwrap_or_default().to_string(), entry(&card["menu"], "mount").is_some(), card["summary"].as_str().unwrap().to_string())
        };
        assert_eq!(offers(|_, _| {}).0, "");
        let chosen = offers(|_, m| {
            (m.access_mode, m.write_enabled, m.read_only_by_choice) = (MountAccessMode::ReadOnly.into(), false, true);
        });
        assert!(chosen.0.is_empty() && chosen.1 && chosen.2.contains("as you chose"), "{chosen:?}");
        let fallen = offers(|v, m| {
            (m.access_mode, m.write_enabled) = (MountAccessMode::ReadOnly.into(), false);
            v.write_block_reason = Some("The drive is write-protected.".into());
        });
        assert!(fallen.0 == RESTORE && !fallen.1 && fallen.2.ends_with("Reason: The drive is write-protected."), "{fallen:?}");
        assert_eq!(offers(|_, m| m.recovery_active = true).0, RESTORE);
        let system = offers(|v, m| {
            (m.access_mode, m.write_enabled) = (MountAccessMode::ReadOnly.into(), false);
            v.catalog_auto_mount_allowed = Some(false);
        });
        assert!(system.0.is_empty() && !system.1, "macOS keeps such a volume for itself: {system:?}");
    }

    #[test]
    fn a_command_can_press_only_what_a_person_could() {
        let mut state = state(vec![volume("Work")], vec![mount("Work", "W")]);
        state.dialog = Some(json!({
            "id": "7", "close": "Cancel", "confirm": "Add", "rows": [{ "actions": [{ "id": "open-snapshot" }] }],
            "fields": [{ "key": "name", "label": "Name", "value": "Untitled" }, { "key": "case", "value": "", "options": [["", "APFS"], ["on", "Other"]] },
                       { "key": "limit", "value": "", "units": ["GB"] }],
        }));
        let page = page(&state);
        let ids = ids(&page);
        for (id, wanted) in [("rescan", true), ("quit", true), ("show-tips", true), ("start-minimized", false), ("theme", false), ("theme-dark", true), ("open-snapshot", true), ("7", false)] {
            assert_eq!(ids.iter().any(|known| known == id), wanted, "{id}");
        }
        let answer = |given: &[(&str, &str)]| filled_in(&page["dialog"], Some(given.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()));
        let values = answer(&[("case", "on")]).unwrap().unwrap();
        assert_eq!(values, [("name", "Untitled"), ("case", "on"), ("limit", "")].map(|(k, v)| (k.to_string(), v.to_string())));
        assert!(answer(&[("name", " ")]).is_err() && answer(&[("case", "x")]).is_err() && answer(&[("colour", "red")]).is_err());
        assert_eq!(filled_in(&page["dialog"], None), Ok(None));
    }

    #[test]
    fn a_downloaded_update_is_one_click_away() {
        let mut state = state_with(Vec::new());
        assert!(page(&state)["update"].is_null());
        let asset = json!({ "name": "APFS.Access.exe", "browser_download_url": "https://x", "size": 1, "digest": format!("sha256:{}", "a".repeat(64)) });
        let release = json!({ "tag_name": "v2.1.0", "draft": false, "prerelease": false, "assets": [asset] });
        state.update = Release::read(release.to_string().as_bytes());
        assert_eq!(page(&state)["update"]["label"], RELAUNCH);
        assert_eq!(update_entry(&state), ("install-update", "Relaunch to update to 2.1".to_string()));
        state.busy = Some("Resizing…".into());
        assert_eq!(page(&state)["update"]["enabled"], false);
    }

    #[test]
    fn an_encrypted_volume_of_a_drive_can_be_unlocked() {
        let mut locked = volume("Secret");
        (locked.is_encrypted, locked.supports_explorer_mount) = (true, false);
        assert!(card(&state(vec![locked.clone()], Vec::new()), 0)["primary"].is_null());
        locked.device_id = r"\\.\PhysicalDrive12".into();
        assert_eq!(card(&state(vec![locked], Vec::new()), 0)["primary"]["label"], "Unlock…");
    }

    #[test]
    fn the_worst_state_decides() {
        let mut busy = mount("A", "A");
        busy.pending_durability = true;
        let mut read_only = mount("B", "B");
        read_only.write_enabled = false;
        let mut blocked = mount("C", "C");
        blocked.recovery_active = true;
        blocked.pending_durability = true;
        let all = [mount("D", "D"), busy, read_only, blocked].map(|m| Health::of(&m));
        assert_eq!(all, [Health::Healthy, Health::Finishing, Health::ReadOnly, Health::Problem]);
        assert_eq!(all.iter().max(), Some(&Health::Problem));
    }

    #[test]
    fn a_sleeping_drive_is_shown_as_reconnecting() {
        let mut state = state(vec![volume("Work")], vec![mount("Work", "W")]);
        state.status.warnings = vec![r"APFS drive 'W:\ (Work)' is reconnecting after sleep.".into()];
        let work = card(&state, 0);
        assert_eq!((&work["reconnecting"], &work["stateText"]), (&json!(true), &json!("Reconnecting")));
    }

    #[test]
    fn the_tray_names_each_drive_and_stays_within_the_limit() {
        let mut state = state(vec![volume("Work"), volume("Spare")], vec![mount("Work", "W"), mount("Spare", "X")]);
        state.status.warnings = vec!["w".into(); 12];
        state.status.dirty_transaction_count = 123_456;
        state.status.recovery_active = true;
        let (icon, tooltip) = tray(&state.status);
        assert_eq!(icon, TrayIconKind::MountedReadWrite);
        assert_eq!(tooltip, "APFS Access: 2 volumes mounted");
        state.status.mounted_volumes.as_mut().unwrap()[0].recovery_active = true;
        let tooltip = tray(&state.status).1;
        assert_eq!(tooltip, "APFS Access: 2 volumes mounted, one needs attention");
        assert!(tooltip.chars().count() <= 63);
        let menu = tray_menu(&state);
        let TrayItem::Group { label, items } = &menu[2] else { panic!("{menu:?}") };
        assert_eq!((label.as_str(), items.len()), ("Eject APFS drives (2)", 4));
        assert!(matches!(&items[0], TrayItem::Item { label, .. } if label == "Eject Disk (W:, Work)"));
    }

    #[test]
    fn sizes_and_messages_are_readable() {
        assert_eq!([size(512), size(1 << 20), size(1500 << 30)], ["512 bytes", "1.0 MB", "1.46 TB"]);
        assert!(explain("The exact volume is still present after eject.").starts_with("The drive could not be ejected because files"));
        assert_eq!(explain("Something new."), "Something new.");
    }
}
