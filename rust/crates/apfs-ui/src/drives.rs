//! The page: the list of drives, containers and volumes, what is known
//! about each and what can be done with it: erasing, resizing, checking, adding and deleting volumes, names and limits.
//! The service does all of it.

use std::sync::Arc;

use apfs_ipc::app::AppAnswer;
use apfs_ipc::drives::{Container, Drive, DrivesRequest, JobKind, NewVolume, Volume};
use apfs_ipc::messages::StatusChangedPayload;
use apfs_model::capabilities::allows_mount;
use apfs_model::models::{DeviceInventory, VolumeInfo};
use apfs_model::net::eq_ignore_case;
use apfs_service::drives::{count, read_size, size};
use serde_json::{json, Value};

use crate::app::{lock, App, Finished, Question};
use crate::caller;
use crate::view::{self, action, State};

/// Gaps up to this size only align partitions.
const GAP: u64 = 16 << 20;
/// How many colors the page has for volumes.
const COLORS: usize = 6;

/// The sheet that follows the work on a drive.
pub struct Sheet {
    pub drive: String,
    pub kind: JobKind,
    pub name: String,
    /// False until the service has taken the work, or said why not.
    pub is_started: bool,
    pub refusal: Option<String>,
}

// ------------------------------------------------------------------ what the page shows

/// The drives with what is on them, each with everything the page shows once it is selected.
pub fn tree(state: &State) -> Vec<Value> {
    let is_image = |d: &&DeviceInventory| d.volumes.iter().any(|v| v.registered_image.is_some() && !view::is_drive(v));
    let images = view::devices(&state.status).iter().filter(is_image);
    state.drives.iter().map(|drive| drive_node(state, drive)).chain(images.map(|d| locked_image_node(state, d))).collect()
}

fn is_working(drive: &Drive) -> bool {
    drive.job.as_ref().is_some_and(|job| job.is_running)
}

/// The volumes the service knows on a drive.
fn known<'a>(state: &'a State, drive: &Drive) -> impl Iterator<Item = &'a VolumeInfo> {
    let device = view::devices(&state.status).iter().find(|d| eq_ignore_case(&d.device.device_id, &drive.device));
    device.into_iter().flat_map(|d| &d.volumes)
}

/// The volumes of a drive that `wanted` picks, with their everyday buttons.
fn cards(state: &State, drive: &Drive, wanted: impl Fn(&VolumeInfo) -> bool) -> Vec<Value> {
    known(state, drive).filter(|v| wanted(v)).map(|v| view::volume_card(state, v, is_working(drive))).collect()
}

/// Volumes that only open with a password. What else is in their container cannot be read without it.
fn encrypted<'a>(state: &'a State, drive: &'a Drive) -> impl Iterator<Item = &'a VolumeInfo> {
    let is_listed = |v: &VolumeInfo| drive.containers.iter().flat_map(|c| &c.volumes).any(|one| one.id == v.volume_id);
    known(state, drive).filter(move |v| v.is_encrypted && !is_listed(v))
}

fn encrypted_node(state: &State, drive: &Drive, v: &VolumeInfo) -> Value {
    let mount = view::mount_of(&state.status, &v.volume_id).filter(|_| !is_working(drive));
    let id = |verb: &str| mount.map(|_| action(&[verb, &drive.device, &v.volume_id]));
    let own = ["delete", "rename", "limit", "snapshot"].map(|icon| (icon, Err(ONLY_READ)));
    let info = ("info", Ok(action(&["drive-info", &drive.id, &v.volume_id])));
    json!({
        "key": v.volume_id, "drive": drive.id, "icon": "volume", "name": v.volume_name, "isGrey": false, "isMounted": mount.is_some(),
        "openId": id("open"), "ejectId": id("eject"), "subtitle": "Encrypted APFS Volume", "note": null,
        "capacity": size(drive.size), "holds": "ENCRYPTED", "bar": [], "job": null, "tools": toolbar(Page::Volume, own.into_iter().chain([info])),
        "facts": [
            ["Mount Point", mount.map_or("Not mounted", |m| m.mount_point.trim_end_matches('\\'))], ["Type", "Encrypted APFS Volume"],
            ["Connection", drive.connection], ["Device", device_name(drive)],
        ],
        "cards": cards(state, drive, |one| one.volume_id == v.volume_id), "actions": [], "children": [],
    })
}

/// Ejecting everything on a drive or in a container; `None` when nothing is mounted there.
fn eject_id(state: &State, drive: &Drive, container: Option<&Container>) -> Option<String> {
    let is_mounted = known(state, drive).any(|v| is_in(v, container) && view::mount_of(&state.status, &v.volume_id).is_some());
    (is_mounted && !is_working(drive)).then(|| match container {
        None => action(&["eject-device", &drive.device]),
        Some(one) => action(&["eject-all", &drive.device, &one.uuid]),
    })
}

/// Whether a volume is in this container; without one every volume of the drive is meant.
fn is_in(v: &VolumeInfo, container: Option<&Container>) -> bool {
    container.is_none_or(|c| c.volumes.iter().any(|one| one.id == v.volume_id))
}

/// What can be done with everything on a drive or in a container at once.
fn together(state: &State, drive: &Drive, container: Option<&Container>) -> Vec<Value> {
    let button = |id: Option<String>, label: &str, tooltip: &str| id.map(|id| json!({ "id": id, "label": label, "tooltip": tooltip }));
    let can_mount = known(state, drive).any(|v| is_in(v, container) && view::mount_of(&state.status, &v.volume_id).is_none() && allows_mount(v, false));
    let mount = (can_mount && !is_working(drive)).then(|| match container {
        None => action(&["mount-all", &drive.device]),
        Some(one) => action(&["mount-all", &drive.device, &one.uuid]),
    });
    let (eject, tooltip) = match container {
        None if drive.is_image => ("Eject image", "Finishes saving and disconnects every volume of this image"),
        None => ("Eject drive", "Finishes saving and disconnects every volume, so that you can unplug the drive"),
        Some(_) => ("Eject container", "Finishes saving and disconnects every volume in this container"),
    };
    let mount = button(mount, "Mount all", "Mounts every volume here that is not mounted yet");
    mount.into_iter().chain(button(eject_id(state, drive, container), eject, tooltip)).collect()
}

const TOOLS: [(&str, &str, &str); 9] = [
    ("add", "Add Volume", "Makes another volume, which shares the space of this container"),
    ("delete", "Delete Volume", "Deletes this volume and everything on it. It asks first."),
    ("erase", "Erase", "Deletes everything on this drive and sets it up again. It asks first."),
    ("resize", "Resize", "Makes this container larger or smaller. All files stay."),
    ("rename", "Rename", "Gives this volume another name"),
    ("limit", "Quota Size", "Sets how much space this volume may use at most"),
    ("snapshot", "Snapshots", "Keeps all files as they are now, to look at them later"),
    ("check", "Check", "Looks for damage on this drive. It changes and repairs nothing."),
    ("info", "Info", "Shows everything that is known about it"),
];

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Drive,
    Container,
    Volume,
}

/// Where a button works that does not belong to this page.
fn elsewhere(page: Page, icon: &str) -> &'static str {
    match (icon, page) {
        ("erase", _) => "Only a whole drive can be erased. Select the drive first.",
        ("check", _) => "Check looks at the whole drive. Select the drive first.",
        ("resize", Page::Volume) => "Volumes share the space of their container. Select the container, or set a quota size.",
        ("add" | "resize", _) => "Select a container first.",
        ("rename", Page::Container) => "A container has no name. Select a volume to rename it.",
        ("limit", Page::Container) => "Resize changes the size of the container. A quota is for one volume, so select that first.",
        _ => "Select a volume first.",
    }
}

/// The buttons of a page: its `own` ones, and the others with a word on where they work.
fn toolbar<'a>(page: Page, own: impl IntoIterator<Item = (&'a str, Result<String, &'a str>)>) -> Vec<Value> {
    let mut own: Vec<_> = own.into_iter().collect();
    let made = TOOLS.map(|(icon, label, tip)| {
        let wanted = own.iter().position(|(name, _)| *name == icon).map(|at| own.swap_remove(at).1);
        match wanted.unwrap_or_else(|| Err(elsewhere(page, icon))) {
            Ok(id) => json!({ "icon": icon, "label": label, "id": id, "tip": tip }),
            Err(reason) => json!({ "icon": icon, "label": label, "reason": reason }),
        }
    });
    made.into()
}

/// An encrypted image that is opened with a password. It is no drive to the rest of the page.
fn locked_image_node(state: &State, device: &DeviceInventory) -> Value {
    const WHY: &str = "An encrypted image can only be unlocked and locked here.";
    let id = &device.device.device_id;
    let bytes = std::fs::metadata(id).map_or(0, |m| m.len());
    let tools = TOOLS.map(|(icon, ..)| (icon, if icon == "info" { Ok(action(&["drive-info", id, ""])) } else { Err(WHY) }));
    let mounted = device.volumes.iter().find(|v| view::mount_of(&state.status, &v.volume_id).is_some());
    json!({
        "key": id, "drive": id, "heading": "Disk images", "icon": "image", "name": device.device.display_name, "isGrey": false,
        "subtitle": "Encrypted Disk Image", "note": null, "capacity": size(bytes), "holds": "ENCRYPTED", "bar": [], "job": null,
        "tools": toolbar(Page::Drive, tools), "ejectId": mounted.map(|v| action(&["eject", id, &v.volume_id])),
        "cards": device.volumes.iter().map(|v| view::volume_card(state, v, false)).collect::<Vec<_>>(), "actions": [],
        "facts": [["Type", "Encrypted Disk Image"], ["File", id]], "children": [],
    })
}

/// `(color, name, bytes)` from left to right.
type Parts = Vec<(String, String, u64)>;

fn unless(reason: Option<&str>, id: String) -> Result<String, &str> {
    reason.map_or(Ok(id), Err)
}

const WAIT: &str = "Wait until the work on this drive is finished.";
const NO_APFS: &str = "There is no APFS on this drive.";
const ONLY_READ: &str = "An encrypted volume can only be opened for reading.";

/// Whether anything may be changed on the drive now.
fn obstacle(drive: &Drive) -> Option<&str> {
    drive.protection.as_deref().or(is_working(drive).then_some(WAIT))
}

fn resizing(drive: &Drive, container: &Container) -> Result<String, &'static str> {
    if container.most > container.size || container.least < container.size {
        Ok(action(&["drive-resize", &drive.id, &container.uuid]))
    } else {
        Err("It is full, and there is no unused space behind it.")
    }
}

fn adding(drive: &Drive, container: &Container) -> String {
    action(&["drive-add", &drive.id, &container.uuid])
}

fn drive_node(state: &State, drive: &Drive) -> Value {
    let blocked = obstacle(drive);
    let volumes: Vec<&Volume> = drive.containers.iter().flat_map(|c| &c.volumes).collect();
    let mut parts = Parts::new();
    let mut end = 0;
    let unused = |parts: &mut Parts, bytes: u64| {
        if bytes > GAP {
            parts.push(("unused".into(), "Not used".into(), bytes));
        }
    };
    let of_container = |start: u64, size: u64| drive.containers.iter().position(|c| c.start >= start && c.start - start < size);
    for section in &drive.partitions {
        unused(&mut parts, section.start.saturating_sub(end));
        end = end.max(section.start + section.size);
        let known = of_container(section.start, section.size);
        let name = [&section.name, &section.kind].into_iter().find(|n| !n.trim().is_empty()).cloned().unwrap_or("Other".into());
        match known {
            Some(index) => {
                parts.push((format!("v{}", index % COLORS), container_name(drive, index), drive.containers[index].size));
                // A partition can be larger than what APFS uses of it.
                unused(&mut parts, section.size.saturating_sub(drive.containers[index].size));
            }
            None => parts.push(("other".into(), name, section.size)),
        }
    }
    if drive.partitions.is_empty() {
        for (index, c) in drive.containers.iter().enumerate() {
            parts.push((format!("v{}", index % COLORS), container_name(drive, index), c.size));
            end = c.start + c.size;
        }
    }
    unused(&mut parts, drive.size.saturating_sub(end));

    let (heading, icon, kind) = match (drive.is_image, drive.is_external) {
        (true, _) => ("Disk images", "image", "Disk Image".to_string()),
        (_, true) => ("External", "external", format!("{} External Physical Disk", drive.connection)),
        _ => ("Internal", "internal", format!("{} Internal Physical Disk", drive.connection)),
    };
    let map = if drive.map.is_empty() { "Not divided" } else { &drive.map };
    let is_encrypted = encrypted(state, drive).next().is_some();
    let nothing = if is_encrypted { ONLY_READ } else { NO_APFS };
    let holds = match volumes.len() {
        0 if is_encrypted => "ENCRYPTED".to_string(),
        0 => "NO APFS".to_string(),
        many => format!("{} WITH {}", if drive.containers.len() == 1 { "1 CONTAINER".into() } else { format!("{} CONTAINERS", drive.containers.len()) }, count(many as u64, "VOLUME").to_uppercase()),
    };
    let erase = if drive.is_image { Err("An image file cannot be erased. Delete the file instead.") } else { unless(blocked, action(&["drive-erase", &drive.id])) };
    let check = if volumes.is_empty() { Err(nothing) } else { unless(blocked, action(&["drive-check", &drive.id])) };
    let mut tools = vec![("erase", erase), ("check", check), ("info", Ok(action(&["drive-info", &drive.id, ""])))];
    // Without a container there is nothing else to select.
    if drive.containers.is_empty() && !is_encrypted {
        tools.extend(["add", "delete", "resize", "rename", "limit", "snapshot"].map(|icon| (icon, Err(NO_APFS))));
    } else if drive.containers.is_empty() {
        tools.extend(["add", "resize"].map(|icon| (icon, Err(ONLY_READ))));
    }
    let used: u64 = drive.containers.iter().map(|c| c.size.saturating_sub(c.free)).sum();
    let not_used: u64 = parts.iter().filter(|(color, ..)| color == "unused").map(|(_, _, bytes)| bytes).sum();
    let children = drive.containers.iter().enumerate().map(|(index, _)| container_node(state, drive, index));
    let children = children.chain(encrypted(state, drive).map(|v| encrypted_node(state, drive, v)));
    let mut facts = vec![json!(["Type", kind]), json!(["Connection", drive.connection]), json!(["Capacity", size(drive.size)]), json!(["Partition Map", map])];
    if !is_encrypted {
        facts.push(json!(["Used by APFS", size(used)]));
    }
    facts.push(json!(["Device", device_name(drive)]));
    if !is_encrypted {
        facts.push(json!(["Not used", size(not_used)]));
    }
    let mut node = json!({
        "key": drive.id, "drive": drive.id, "heading": heading, "icon": icon, "name": drive.name, "isGrey": drive.protection.is_some(),
        "subtitle": if drive.is_image { kind.clone() } else { format!("{kind} · {map}") },
        "note": drive.protection, "capacity": size(drive.size), "holds": holds,
        "tools": toolbar(Page::Drive, tools),
        "facts": facts,
        "cards": cards(state, drive, |_| true), "actions": together(state, drive, None),
        "ejectId": eject_id(state, drive, None),
        "children": children.collect::<Vec<_>>(),
    });
    finish(&mut node, drive, parts);
    node
}

fn container_name(drive: &Drive, index: usize) -> String {
    if drive.containers.len() == 1 { "Container".into() } else { format!("Container {}", index + 1) }
}

fn device_name(drive: &Drive) -> String {
    drive.id.strip_prefix(r"\\.\PhysicalDrive").map_or(drive.id.clone(), |number| format!("Disk {number}"))
}

/// What every node has: the picture, and work that is going on or has ended on the drive.
fn finish(node: &mut Value, drive: &Drive, mut parts: Parts) {
    parts.retain(|(_, _, bytes)| *bytes > 0);
    let whole: u64 = parts.iter().map(|(_, _, bytes)| bytes).sum::<u64>().max(1);
    let shown = |(color, name, bytes): &(String, String, u64)| json!([color, name, size(*bytes), *bytes as f64 / whole as f64]);
    node["bar"] = parts.iter().map(shown).collect();
    node["job"] = drive.job.as_ref().map_or(Value::Null, |job| {
        json!({ "text": job.message, "palette": palette(job.is_running, job.success, &job.findings), "id": action(&["drive-show", &drive.id]) })
    });
}

fn palette(is_running: bool, success: bool, findings: &[apfs_ipc::drives::Finding]) -> &'static str {
    match (is_running, success, findings.iter().any(|f| f.is_error)) {
        (true, ..) => "Blue",
        (_, true, false) => "Green",
        _ => "Red",
    }
}

fn space_of(container: &Container) -> (u64, u64) {
    let used: u64 = container.volumes.iter().map(|v| v.used).sum();
    (used, container.size.saturating_sub(container.free + used))
}

fn container_node(state: &State, drive: &Drive, index: usize) -> Value {
    let container = &drive.containers[index];
    let blocked = obstacle(drive);
    let (_, itself) = space_of(container);
    let mut parts: Parts = container.volumes.iter().enumerate().map(|(i, v)| (format!("v{}", i % COLORS), v.name.clone(), v.used)).collect();
    parts.push(("other".into(), "APFS itself".into(), itself));
    parts.push(("free".into(), "Free".into(), container.free));
    let resize = match blocked {
        Some(reason) => Err(reason),
        None => resizing(drive, container),
    };
    let tools = [("add", unless(blocked, adding(drive, container))), ("resize", resize), ("info", Ok(action(&["drive-info", &drive.id, &container.uuid])))];
    let mut node = json!({
        "key": container.uuid, "drive": drive.id, "icon": "container", "name": container_name(drive, index), "isGrey": drive.protection.is_some(),
        "subtitle": format!("APFS Container on {}", drive.name), "note": drive.protection,
        "capacity": size(container.size), "holds": shared_by(container),
        "tools": toolbar(Page::Container, tools), "ejectId": eject_id(state, drive, Some(container)),
        "facts": [
            ["Type", "APFS Container"], ["Capacity", size(container.size)], ["Volumes", container.volumes.len().to_string()],
            ["Available", size(container.free)], ["Connection", drive.connection], ["Used", size(container.size.saturating_sub(container.free))],
            ["Device", device_name(drive)], ["Can grow to", if container.most > container.size { size(container.most) } else { "No more space".into() }],
        ],
        "cards": cards(state, drive, |v| is_in(v, Some(container))), "actions": together(state, drive, Some(container)),
        "children": container.volumes.iter().enumerate().map(|(i, _)| volume_node(state, drive, container, i)).collect::<Vec<_>>(),
    });
    finish(&mut node, drive, parts);
    node
}

fn shared_by(container: &Container) -> String {
    format!("SHARED BY {}", count(container.volumes.len() as u64, "VOLUME").to_uppercase())
}

fn format_of(volume: &Volume) -> &'static str {
    match (volume.is_case_sensitive, volume.is_encrypted) {
        (false, false) => "APFS",
        (true, false) => "APFS (Case-sensitive)",
        (false, true) => "APFS (Encrypted)",
        (true, true) => "APFS (Case-sensitive, Encrypted)",
    }
}

/// Why a volume is not changed at all.
fn kept(volume: &Volume) -> Option<&'static str> {
    let system = volume.is_system.then_some("macOS made this volume for itself, so it is left alone.");
    system.or(volume.is_encrypted.then_some("This volume is encrypted. APFS Access can open it for reading, but cannot change it on a drive yet."))
}

/// `rename`, `limit` or `snapshots` for a volume.
fn volume_tool<'a>(drive: &'a Drive, volume: &Volume, verb: &str) -> Result<String, &'a str> {
    let looks = is_working(drive).then_some(WAIT);
    let blocked = if verb == "snapshots" { looks } else { obstacle(drive).or(kept(volume)) };
    unless(blocked, action(&[verb, &drive.device, &volume.id]))
}

fn volume_node(state: &State, drive: &Drive, container: &Container, index: usize) -> Value {
    let volume = &container.volumes[index];
    let id = |verb: &str| action(&[verb, &drive.device, &volume.id]);
    let is_busy = is_working(drive).then_some(WAIT);
    let kept = kept(volume);
    let blocked = obstacle(drive).or(kept);
    // The status is newer than the list of drives.
    let mount = view::mount_of(&state.status, &volume.id);
    let only = if drive.is_image { "This is the only volume. Delete the image file instead." } else { "This is the only volume. Erase the drive instead." };
    let delete = blocked.or((container.volumes.len() == 1).then_some(only));
    let (used, itself) = space_of(container);
    let parts = vec![
        (format!("v{}", index % COLORS), volume.name.clone(), volume.used),
        ("muted".into(), "Other volumes".into(), used.saturating_sub(volume.used)),
        ("other".into(), "APFS itself".into(), itself),
        ("free".into(), "Free".into(), container.free),
    ];
    let available = if volume.limit > 0 { container.free.min(volume.limit.saturating_sub(volume.used)) } else { container.free };
    let letter = mount.map(|m| m.mount_point.trim_end_matches('\\'));
    let is_open = |id: &str| is_busy.is_none().then(|| id.to_string());
    let tools = [
        ("delete", unless(delete, action(&["drive-delete", &drive.id, &volume.id]))), ("rename", volume_tool(drive, volume, "rename")),
        ("limit", volume_tool(drive, volume, "limit")), ("snapshot", volume_tool(drive, volume, "snapshots")),
        ("info", Ok(action(&["drive-info", &drive.id, &volume.id]))),
    ];
    let mut node = json!({
        "key": volume.id, "drive": drive.id, "icon": "volume", "name": volume.name, "isGrey": drive.protection.is_some(),
        "isMounted": mount.is_some(), "ejectId": mount.and_then(|_| is_open(&id("eject"))), "openId": mount.and_then(|_| is_open(&id("open"))),
        "subtitle": format!("APFS Volume · {}", format_of(volume)), "note": drive.protection.as_deref().or(kept),
        "capacity": size(container.size), "holds": shared_by(container),
        "tools": toolbar(Page::Volume, tools),
        "facts": [
            ["Mount Point", letter.unwrap_or("Not mounted")], ["Type", format_of(volume)], ["Capacity", size(container.size)],
            ["Available", size(available)], ["Used", size(volume.used)], ["Quota Size", if volume.limit > 0 { size(volume.limit) } else { "None".into() }],
            ["Connection", drive.connection], ["Device", device_name(drive)],
        ],
        "cards": cards(state, drive, |v| v.volume_id == volume.id), "actions": [], "children": [],
    });
    finish(&mut node, drive, parts);
    node
}

/// The sheet about running or finished work on a drive.
pub fn progress(sheet: &Sheet, drives: &[Drive]) -> Value {
    let title = |running: bool| match (sheet.kind, running) {
        (JobKind::Check, true) => format!("Checking “{}”", sheet.name),
        (JobKind::Check, _) => format!("Check of “{}”", sheet.name),
        (JobKind::Resize, true) => format!("Resizing “{}”", sheet.name),
        (JobKind::Resize, _) => format!("Resize of “{}”", sheet.name),
        (JobKind::AddVolume, true) => format!("Adding a Volume to “{}”", sheet.name),
        (JobKind::AddVolume, _) => format!("New Volume on “{}”", sheet.name),
        (JobKind::DeleteVolume, true) => format!("Deleting a Volume of “{}”", sheet.name),
        (JobKind::DeleteVolume, _) => format!("Deleted Volume of “{}”", sheet.name),
        (JobKind::AddSnapshot, _) => format!("New Snapshot on “{}”", sheet.name),
        (JobKind::DeleteSnapshot, true) => format!("Deleting a Snapshot of “{}”", sheet.name),
        (JobKind::DeleteSnapshot, _) => format!("Deleted Snapshot of “{}”", sheet.name),
        (JobKind::Erase, true) => format!("Erasing “{}”", sheet.name),
        (JobKind::Erase, _) => format!("Erase of “{}”", sheet.name),
    };
    let button = |verb: &str, label: &str, accent: bool| json!({ "id": action(&[verb, &sheet.drive]), "label": label, "accent": accent });
    let shown = |running: bool, palette: &str, text: &str| json!({ "running": running, "palette": palette, "text": text, "percent": null, "log": [], "findings": [], "more": null });
    let job = drives.iter().find(|d| d.id == sheet.drive).map(|d| d.job.as_ref()).filter(|_| sheet.is_started);
    let done = json!([button("drive-done", "Done", true)]);
    let (running, mut progress, buttons) = match (&sheet.refusal, job) {
        (Some(refusal), _) => (false, shown(false, "Red", refusal), done),
        (_, None) if !sheet.is_started => (true, shown(true, "Blue", "Getting ready…"), json!([])),
        (_, Some(Some(job))) => {
            let mut progress = shown(job.is_running, palette(job.is_running, job.success, &job.findings), &job.message);
            progress["percent"] = json!(job.percent);
            progress["log"] = json!(job.log);
            progress["more"] = json!((job.more > 0).then(|| format!("and {} more", job.more)));
            progress["findings"] = job.findings.iter().map(|f| {
                let place = [f.volume.as_str(), f.path.as_str()].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(": ");
                json!([if f.is_error { "Red" } else { "Yellow" }, place, f.text])
            }).collect();
            let mut buttons = Vec::new();
            if job.is_running {
                buttons.push(button("drive-hide", "Hide", false));
                buttons.extend(job.can_cancel.then(|| button("drive-cancel", "Stop", false)));
            }
            (job.is_running, progress, if job.is_running { json!(buttons) } else { done })
        }
        _ => (false, shown(false, "Red", "The drive is no longer connected."), done),
    };
    progress["buttons"] = buttons;
    let failed = !running && progress["palette"] == "Red" && sheet.kind != JobKind::Check;
    let title = if failed { format!("{} did not work", title(true)) } else { title(running) };
    // The same id for as long as it is about the same work: the sheet stays and only its content moves on.
    json!({ "id": format!("work-{}", sheet.drive), "title": title, "icon": icon_of(sheet.kind), "progress": progress })
}

fn icon_of(kind: JobKind) -> &'static str {
    match kind {
        JobKind::Check => "check",
        JobKind::Resize => "resize",
        JobKind::AddVolume => "add",
        JobKind::DeleteVolume => "delete",
        JobKind::AddSnapshot | JobKind::DeleteSnapshot => "snapshot",
        JobKind::Erase => "erase",
    }
}

// ------------------------------------------------------------------ what the person asks for

/// What a dialog about a drive is about, as the drive was when it was opened.
#[derive(Clone)]
pub enum DriveQuestion {
    Rename { volume: String },
    Limit { volume: String, seen: u64 },
    Resize { drive: String, title: String, stamp: String, container: String },
    AddVolume { drive: String, title: String, stamp: String, container: String },
    DeleteVolume { drive: String, title: String, stamp: String, volume: String },
    AddSnapshot { volume: String },
    DeleteSnapshot { volume: String, number: String },
    Erase { drive: String, title: String, stamp: String },
    Check { drive: String, title: String },
    StopAndQuit,
}

fn dialog(icon: &str, title: String, text: String, fields: Value, confirm: &str) -> Value {
    json!({ "icon": icon, "title": title, "text": text, "fields": fields, "confirm": confirm, "danger": confirm == "Erase" || confirm == "Delete", "stays": !matches!(icon, "rename" | "limit") })
}

/// The snapshots there are, and the name for a new one.
fn snapshot_dialog(name: &str, text: &str, rows: Value, new_name: &str) -> Value {
    let fields = json!([{ "key": "name", "label": "Name of a new snapshot", "value": new_name, "hint": "So that you find the right one later" }]);
    let mut sheet = dialog("snapshot", format!("Snapshots of “{name}”"), text.into(), fields, "Take Snapshot");
    sheet["rows"] = rows;
    sheet
}

fn format_field() -> Value {
    json!({
        "key": "case", "label": "Format", "value": "", "options": [["", "APFS"], ["on", "APFS (Case-sensitive)"]],
        "hint": "APFS is right for almost everybody. With Case-sensitive, “Photo” and “photo” can be two different files.",
    })
}

const NAME_HINT: &str = "Shown in File Explorer and on a Mac. You can change it later.";
const LIMIT_HINT: &str = "Leave empty for no limit. The volume can then use all the free space in the container, which it shares with the other volumes.";

fn add_dialog(drive: &Drive, container: &Container) -> Value {
    dialog(
        "add",
        format!("Add a volume to “{}”?", drive.name),
        format!("The new volume shares the {} of free space with the others. The volumes are unmounted for a few seconds, so close files on them first.", size(container.free)),
        json!([
            { "key": "name", "label": "Name of the new volume", "value": "Untitled", "hint": NAME_HINT }, format_field(),
            { "key": "limit", "label": "Quota Size (optional)", "value": "", "units": ["MB", "GB", "TB"], "hint": LIMIT_HINT },
        ]),
        "Add",
    )
}

fn delete_dialog(volume: &Volume) -> Value {
    dialog(
        "delete",
        format!("Delete the volume “{}”?", volume.name),
        format!("The volume and everything on it, {} of files, are permanently deleted and cannot be brought back. The other volumes stay as they are.", size(volume.used)),
        json!([{ "key": "name", "label": format!("To confirm, type the name of the volume: {}", volume.name), "value": "", "must": volume.name }]),
        "Delete",
    )
}

fn erase_dialog(state: &State, drive: &Drive) -> Value {
    let mut lost: Vec<String> = Vec::new();
    for volume in drive.containers.iter().flat_map(|c| &c.volumes) {
        let letter = volume.mount_point.as_deref().map(|point| format!(" ({})", point.trim_end_matches('\\'))).unwrap_or_default();
        lost.push(format!("• {}{letter}: {} of files", volume.name, size(volume.used)));
    }
    lost.extend(encrypted(state, drive).map(|v| format!("• {}: an encrypted volume", v.volume_name)));
    let apfs = |start: u64, bytes: u64| drive.containers.iter().any(|c| c.start >= start && c.start - start < bytes);
    for section in drive.partitions.iter().filter(|p| !apfs(p.start, p.size)) {
        let name = if section.name.trim().is_empty() { &section.kind } else { &section.name };
        lost.push(format!("• {name}: a part of {}", size(section.size)));
    }
    let lost = if lost.is_empty() { "It looks empty to Windows.".into() } else { lost.join("\n") };
    let first = drive.containers.first().and_then(|c| c.volumes.first()).map_or("Untitled", |v| v.name.as_str());
    dialog(
        "erase",
        format!("Erase “{}”?", drive.name),
        format!(
            "Everything on this {} drive of {} is permanently deleted and cannot be brought back:\n{lost}",
            drive.connection,
            size(drive.size),
        ),
        json!([
            { "key": "names", "label": "Name of the new volume", "value": first, "list": "Add another volume", "hint": NAME_HINT },
            format_field(),
            { "key": "name", "label": format!("To confirm, type the name of the drive: {}", drive.name), "value": "", "must": drive.name },
        ]),
        "Erase",
    )
}

/// The picture of the drive that is dragged: what lies before and behind the container.
fn resize_dialog(drive: &Drive, index: usize) -> Value {
    let container = &drive.containers[index];
    // An image file could fill the whole disk it is on; the picture shows a part of that.
    let total = if drive.is_image { (4 * container.size).min(container.most) } else { drive.size };
    let others = drive.partitions.iter().filter(|p| !(p.start..p.start + p.size).contains(&container.start));
    let others: Vec<Value> = others.map(|p| json!([p.start, p.size])).collect();
    let names: Vec<String> = container.volumes.iter().map(|v| format!("“{}”", v.name)).collect();
    let resize = json!({
        "total": total, "start": container.start, "now": container.size, "least": container.least, "most": container.most, "others": others,
        "name": container_name(drive, index), "volumes": names.join(", "),
        "first": if drive.is_image { (2 * container.size).min(container.most) } else { container.most },
    });
    dialog(
        "resize",
        format!("Resize “{}” on {}?", container_name(drive, index), drive.name),
        "Drag the handle or enter a size. The volumes are unmounted for a few seconds, so close files on them first.".into(),
        json!([{ "key": "size", "label": "Size", "value": "", "resize": resize }]),
        "Apply",
    )
}

const CHECK: &str = "APFS Access looks for damage on the whole drive. It only looks and repairs nothing. The volumes are unmounted for the check and come back afterwards, so close files on them first.";
const LIMIT: &str = "The volumes of a container share its space. A limit keeps this one from using more than its part.";

fn check_fields() -> Value {
    let hint = "Finds files whose contents were damaged. It reads everything on the drive, which can take hours.";
    json!([{ "key": "files", "label": "Also read every file (takes much longer)", "check": true, "value": "", "hint": hint }])
}

fn limit_fields(seen: u64) -> Value {
    let value = if seen > 0 { size(seen) } else { String::new() };
    json!([{ "key": "limit", "label": "Quota Size", "value": value, "units": ["MB", "GB", "TB"], "hint": LIMIT_HINT }])
}

/// What is known about an encrypted image file, which is no drive to the rest of the page.
fn image_info(status: &StatusChangedPayload, device: &DeviceInventory) -> Value {
    let id = &device.device.device_id;
    let bytes = std::fs::metadata(id).map_or(0, |m| m.len());
    let mut facts = vec![json!(["Type", "Encrypted Disk Image"]), json!(["File", id]), json!(["Size", format!("{} ({bytes} bytes)", size(bytes))])];
    facts.extend(device.volumes.iter().flat_map(|v| view::details(Some(v), view::mount_of(status, &v.volume_id))));
    json!({ "icon": "info", "title": device.device.display_name, "text": "", "facts": facts, "fields": [], "confirm": null, "close": "Done" })
}

/// Everything known about the selected drive, container (by its id) or volume.
fn info_dialog(status: &StatusChangedPayload, drive: &Drive, key: &str) -> Value {
    let exact = |bytes: u64| format!("{} ({bytes} bytes)", size(bytes));
    let map = if drive.map.is_empty() { "Not divided" } else { &drive.map };
    let mut facts = Vec::new();
    let mut name = drive.name.as_str();
    let container = drive.containers.iter().find(|c| c.uuid == key || c.volumes.iter().any(|v| v.id == key));
    if let Some(c) = container {
        if let Some(v) = c.volumes.iter().find(|v| v.id == key) {
            name = &v.name;
            facts.extend([("Volume", v.name.clone()), ("Format", format_of(v).into()), ("Mount point", v.mount_point.clone().unwrap_or("Not mounted".into()))]);
            facts.extend([("Used", exact(v.used)), ("Quota Size", if v.limit > 0 { exact(v.limit) } else { "None".into() })]);
        }
        facts.extend([("Container size", exact(c.size)), ("Container free", exact(c.free)), ("Container starts at", exact(c.start)), ("Container UUID", c.uuid.clone())]);
    }
    facts.extend([("Drive", drive.name.clone()), ("Drive size", exact(drive.size)), ("Connection", drive.connection.clone())]);
    facts.extend([("Partition map", map.to_string()), ("Serial number", drive.serial.clone()), ("Device", drive.id.clone())]);
    let facts: Vec<Value> = facts.into_iter().filter(|(_, value)| !value.is_empty()).map(|(label, value)| json!([label, value])).collect();
    let known = view::devices(status).iter().flat_map(|d| &d.volumes).find(|v| v.volume_id == key);
    // An encrypted volume is in no container that can be read.
    let name = known.filter(|_| container.is_none()).map_or(name, |v| &v.volume_name);
    let facts: Vec<Value> = facts.into_iter().chain(known.map(|v| view::details(Some(v), view::mount_of(status, key))).unwrap_or_default()).collect();
    json!({ "icon": "info", "title": name, "text": "", "facts": facts, "fields": [], "confirm": null, "close": "Done" })
}

impl App {
    /// Keeps the list of drives up to date while somebody looks at it.
    pub(crate) fn watch_drives(self: Arc<Self>) {
        // Only for the space in use; the service tells at once when a drive comes or goes.
        const LOOK: std::time::Duration = std::time::Duration::from_secs(10);
        let mut seen = 0;
        // The first window opens with the drives in it.
        let drives = self.service.list_drives();
        self.change(|state| state.drives = drives);
        loop {
            seen = self.service.wait_for_drives(seen, LOOK);
            if lock(&self.state).needs_drives() {
                let drives = self.service.list_drives();
                self.change(|state| {
                    if state.needs_drives() {
                        state.drives = drives;
                    }
                });
            }
        }
    }

    pub(crate) fn drive_of_volume(&self, volume: &str) -> Result<Drive, String> {
        let has = |d: &Drive| d.containers.iter().flat_map(|c| &c.volumes).any(|v| eq_ignore_case(&v.id, volume));
        self.service.list_drives().into_iter().find(has).ok_or_else(|| "This volume is no longer connected.".to_string())
    }

    fn manage(&self, request: DrivesRequest) -> Finished {
        let answer = self.service.manage_drives(request);
        self.change(|state| {
            if state.needs_drives() {
                state.drives = answer.drives;
            }
        });
        if answer.success { Ok(answer.message) } else { Err(answer.message) }
    }

    pub(crate) fn act_on_drive(self: &Arc<Self>, verb: &str, id: &str, part: &str) {
        let hide = || self.change(|state| state.sheet = None);
        match verb {
            "drive-hide" => return hide(),
            "drive-done" => {
                hide();
                return self.carry_out(DrivesRequest::Dismiss { drive: id.into() });
            }
            "drive-cancel" => return self.carry_out(DrivesRequest::Cancel { drive: id.into() }),
            _ => {}
        }
        let drive = lock(&self.state).drives.iter().find(|d| d.id == id).cloned();
        if verb == "drive-info" && drive.is_none() {
            let info = {
                let status = &lock(&self.state).status;
                view::devices(status).iter().find(|d| d.device.device_id == id).map(|device| image_info(status, device))
            };
            if let Some(info) = info {
                return self.ask(info, None);
            }
        }
        let Some(drive) = drive else { return self.refuse("This drive is no longer connected.") };
        let (id, title, stamp) = (drive.id.clone(), drive.name.clone(), drive.stamp.clone());
        let ask = |dialog, question| self.ask(dialog, Some(Question::Drive(question)));
        match verb {
            "drive-check" => ask(
                dialog(
                    "check",
                    format!("Check “{}”?", drive.name),
                    CHECK.into(),
                    check_fields(),
                    "Check",
                ),
                DriveQuestion::Check { drive: id, title },
            ),
            "drive-erase" => {
                let question = erase_dialog(&lock(&self.state), &drive);
                ask(question, DriveQuestion::Erase { drive: id, title, stamp })
            }
            "drive-resize" => {
                if let Some(index) = drive.containers.iter().position(|c| c.uuid == part) {
                    ask(resize_dialog(&drive, index), DriveQuestion::Resize { drive: id, title, stamp, container: part.into() });
                }
            }
            "drive-add" => {
                if let Some(container) = drive.containers.iter().find(|c| c.uuid == part) {
                    ask(add_dialog(&drive, container), DriveQuestion::AddVolume { drive: id, title, stamp, container: part.into() });
                }
            }
            "drive-delete" => {
                if let Some(volume) = drive.containers.iter().flat_map(|c| &c.volumes).find(|v| v.id == part) {
                    ask(delete_dialog(volume), DriveQuestion::DeleteVolume { drive: id, title, stamp, volume: part.into() });
                }
            }
            "drive-info" => {
                let info = info_dialog(&lock(&self.state).status, &drive, part);
                self.ask(info, None);
            }
            "drive-show" => {
                let Some(job) = &drive.job else { return };
                let sheet = Sheet { drive: id, kind: job.kind, name: title, is_started: true, refusal: None };
                self.change(|state| state.sheet = Some(sheet));
            }
            _ => {}
        }
    }

    /// A request that is answered at once.
    fn carry_out(self: &Arc<Self>, request: DrivesRequest) {
        let app = self.clone();
        caller::spawn(move || {
            let done = app.manage(request);
            caller::answer(|| AppAnswer::of(done));
        });
    }

    /// Longer work, which the open sheet then follows.
    fn begin(self: &Arc<Self>, drive: String, name: String, kind: JobKind, request: DrivesRequest) {
        if caller::is_command() {
            // The page of the drive shows what is going on; a command needs no sheet.
            self.change(|_| {});
            let app = self.clone();
            return caller::spawn(move || {
                let done = app.manage(request).and_then(|_| app.service.wait_for_work(&drive));
                caller::answer(|| AppAnswer::of(done));
            });
        }
        self.change(|state| {
            state.dialog = None;
            state.sheet = Some(Sheet { drive, kind, name, is_started: false, refusal: None });
        });
        let app = self.clone();
        std::thread::spawn(move || {
            let answer = app.service.manage_drives(request);
            app.change(|state| {
                if let Some(sheet) = &mut state.sheet {
                    sheet.is_started = true;
                    sheet.refusal = (!answer.success).then_some(answer.message);
                }
                state.drives = answer.drives;
            });
        });
    }

    /// `rows` are the snapshots there are; the field below them takes a new one.
    pub(crate) fn ask_snapshot(&self, volume: &str, name: &str, text: &str, rows: Vec<Value>, new_name: &str) {
        self.ask(snapshot_dialog(name, text, json!(rows), new_name), Some(Question::Drive(DriveQuestion::AddSnapshot { volume: volume.into() })));
    }

    pub(crate) fn ask_snapshot_deletion(&self, volume: &str, number: &str, name: &str) {
        let text = "Files that were deleted or changed since then can no longer be looked up in it. The files on the volume stay as they are. The volumes are unmounted for a few seconds, so close files on them first.";
        let question = DriveQuestion::DeleteSnapshot { volume: volume.into(), number: number.into() };
        self.ask(dialog("snapshot", format!("Delete the snapshot “{name}”?"), text.into(), json!([]), "Delete"), Some(Question::Drive(question)));
    }

    pub(crate) fn ask_name(&self, volume: &str, name: &str) {
        let fields = json!([{ "key": "name", "label": "Name", "value": name, "hint": "Shown in File Explorer and on a Mac" }]);
        let rename = DriveQuestion::Rename { volume: volume.into() };
        let sheet = dialog("rename", format!("Rename “{name}”?"), "The files on it stay as they are.".into(), fields, "Rename");
        self.ask(sheet, Some(Question::Drive(rename)));
    }

    pub(crate) fn ask_limit(&self, volume: &str, name: &str, seen: u64) {
        let limit = DriveQuestion::Limit { volume: volume.into(), seen };
        self.ask(dialog("limit", format!("Quota size of “{name}”"), LIMIT.into(), limit_fields(seen), "OK"), Some(Question::Drive(limit)));
    }

    pub(crate) fn answer_about_drive(self: &Arc<Self>, question: DriveQuestion, value: impl Fn(&str) -> String) {
        let begin_on = |volume: &str, kind, request: &dyn Fn(String) -> DrivesRequest| match self.drive_of_volume(volume) {
            Ok(drive) => self.begin(drive.id.clone(), drive.name, kind, request(drive.id)),
            Err(why) => self.tell("Nothing was done", &why),
        };
        match question {
            DriveQuestion::Rename { volume } => {
                let name = value("name");
                self.work("Renaming…", "The volume was not renamed", move |app| {
                    app.manage(DrivesRequest::Rename { drive: app.drive_of_volume(&volume)?.id, volume, name })
                });
            }
            DriveQuestion::Limit { volume, seen } => {
                let text = value("limit");
                let Some(mut limit) = (if text.is_empty() { Some(0) } else { read_size(&text) }) else {
                    return self.tell("The quota size was not changed", "Enter a size such as 200 GB, or nothing for no limit.");
                };
                // The text rounds; an untouched limit is still the same one.
                if text == size(seen) {
                    limit = seen;
                }
                self.work("Saving…", "The quota size was not changed", move |app| {
                    app.manage(DrivesRequest::Limit { drive: app.drive_of_volume(&volume)?.id, volume, seen, limit })
                });
            }
            DriveQuestion::Resize { drive, title, stamp, container } => {
                let size = read_size(&value("size")).unwrap_or_default();
                self.begin(drive.clone(), title, JobKind::Resize, DrivesRequest::Resize { drive, stamp, container, size });
            }
            DriveQuestion::AddVolume { drive, title, stamp, container } => {
                let text = value("limit");
                let Some(limit) = (if text.is_empty() { Some(0) } else { read_size(&text) }) else {
                    return self.tell("The volume was not added", "Enter a quota such as 200 GB, or nothing for none.");
                };
                let volume = NewVolume { name: value("name"), case_sensitive: !value("case").is_empty() };
                self.begin(drive.clone(), title, JobKind::AddVolume, DrivesRequest::AddVolume { drive, stamp, container, volume, limit });
            }
            DriveQuestion::DeleteVolume { drive, title, stamp, volume } => {
                self.begin(drive.clone(), title, JobKind::DeleteVolume, DrivesRequest::DeleteVolume { drive, stamp, volume, name: value("name") });
            }
            DriveQuestion::AddSnapshot { volume } => {
                let name = value("name");
                begin_on(&volume, JobKind::AddSnapshot, &|drive| DrivesRequest::AddSnapshot { drive, volume: volume.clone(), name: name.clone() });
            }
            DriveQuestion::DeleteSnapshot { volume, number } => {
                begin_on(&volume, JobKind::DeleteSnapshot, &|drive| DrivesRequest::DeleteSnapshot { drive, volume: volume.clone(), number: number.clone() });
            }
            DriveQuestion::Erase { drive, title, stamp } => {
                let case_sensitive = !value("case").is_empty();
                let names = value("names");
                let names = names.lines().map(str::trim).filter(|name| !name.is_empty());
                let volumes = names.map(|name| NewVolume { name: name.into(), case_sensitive }).collect();
                self.begin(drive.clone(), title, JobKind::Erase, DrivesRequest::Erase { drive, stamp, name: value("name"), volumes });
            }
            DriveQuestion::Check { drive, title } => {
                self.begin(drive.clone(), title, JobKind::Check, DrivesRequest::Check { drive, files: !value("files").is_empty() });
            }
            DriveQuestion::StopAndQuit => self.work("Stopping the check…", "APFS Access is still running", |app| {
                for drive in app.service.list_drives() {
                    if drive.job.is_some_and(|job| job.is_running && job.kind == JobKind::Check) {
                        app.service.manage_drives(DrivesRequest::Cancel { drive: drive.id });
                    }
                }
                let mut seen = 0;
                while app.service.drive_work().is_some_and(|(can_stop, _)| can_stop) {
                    seen = app.service.wait_for_drives(seen, std::time::Duration::from_secs(1));
                }
                app.service.quit().map(|()| String::new())
            }),
        }
    }

    /// Quits, unless a drive is being worked on; that is said first.
    pub(crate) fn ask_to_quit(self: &Arc<Self>) {
        match self.service.drive_work() {
            None => self.work("Ejecting APFS drives…", "APFS Access is still running", |app| app.service.quit().map(|()| String::new())),
            Some((true, _)) => self.ask(
                dialog("check", "Stop the check?".into(), "A drive is still being checked. Nothing on it is changed when you stop.".into(), json!([]), "Stop and quit"),
                Some(Question::Drive(DriveQuestion::StopAndQuit)),
            ),
            Some((false, work)) => self.tell("Please wait a moment", &format!("{work}\n\nQuitting now could damage the drive. Do not unplug it. This takes only a short time; quit again afterwards.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_ipc::drives::{Finding, Job, Section};

    fn tree(drives: &[Drive]) -> Vec<Value> {
        super::tree(&view::tests::state_with(drives.to_vec()))
    }

    fn drive() -> Drive {
        let volume = |name: &str, used| Volume { id: name.into(), name: name.into(), used, mount_point: (name == "Work").then(|| "E:\\".into()), ..Volume::default() };
        let volumes = vec![volume("Work", 40 << 30), volume("Play", 10 << 30)];
        let container =
            Container { uuid: "c".into(), start: 1 << 30, size: 100 << 30, free: 49 << 30, least: 52 << 30, whole: 199 << 30, most: 199 << 30, volumes };
        let section = |start: u64, size: u64, kind: &str| Section { start: start << 30, size: size << 30, kind: kind.into(), name: String::new() };
        Drive {
            id: "d".into(),
            device: "d".into(),
            name: "Fast Disk".into(),
            size: 200 << 30,
            connection: "USB".into(),
            is_external: true,
            partitions: vec![section(0, 1, "EFI"), section(1, 100, "APFS")],
            containers: vec![container],
            ..Drive::default()
        }
    }

    fn named<'a>(node: &'a Value, label: &str) -> &'a Value {
        node["tools"].as_array().unwrap().iter().find(|t| t["label"] == label).unwrap()
    }

    #[test]
    fn the_picture_shows_unused_space() {
        let node = &tree(&[drive()])[0];
        let bar = |node: &Value| node["bar"].as_array().unwrap().iter().map(|p| p[1].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(bar(node), ["EFI", "Container", "Not used"]);
        assert_eq!((&node["bar"][2][2], &node["heading"], &node["holds"]), (&json!("99.0 GB"), &json!("External"), &json!("1 CONTAINER WITH 2 VOLUMES")));
        let container = &node["children"][0];
        assert_eq!(bar(container), ["Work", "Play", "APFS itself", "Free"]);
        assert_eq!(bar(&container["children"][1]), ["Play", "Other volumes", "APFS itself", "Free"]);
        assert_eq!(container["children"][1]["holds"], "SHARED BY 2 VOLUMES");
        assert_eq!(bar(&tree(&[Drive { size: 200 << 30, ..Drive::default() }])[0]), ["Not used"]);
    }

    #[test]
    fn an_encrypted_image_is_on_the_page_too() {
        let mut state = view::tests::state_with(vec![Drive { id: "i".into(), device: "i".into(), ..drive() }]);
        let volume = &mut state.status.connected_inventory.as_mut().unwrap()[0].volumes[1];
        volume.registered_image = Some(serde_json::from_str("{}").unwrap());
        state.drives.clear();
        let node = &super::tree(&state)[0];
        assert_eq!((&node["heading"], node["cards"].as_array().unwrap().len()), (&json!("Disk images"), 2));
        let locked = node["cards"].as_array().unwrap().iter().find(|c| c["stateText"] == "Locked").expect("one is locked");
        assert_eq!((&locked["menu"][0]["label"], &locked["locks"]), (&json!("Remove from this list"), &json!(true)));
        assert!(node["tools"].as_array().unwrap().iter().all(|t| t["reason"].is_string() != (t["label"] == "Info")));
        assert!(node["ejectId"].is_string(), "it is mounted");
    }

    #[test]
    fn an_encrypted_volume_of_a_drive_is_in_the_list() {
        let bare = Drive { id: "i".into(), device: r"\\.\PhysicalDrive12".into(), size: 64 << 30, ..Drive::default() };
        let mut state = view::tests::state_with(vec![bare.clone()]);
        assert_eq!(super::tree(&state)[0]["holds"], "NO APFS");
        let device = &mut state.status.connected_inventory.as_mut().unwrap()[0];
        let secret = VolumeInfo::new("s", bare.device.clone(), "Secret", false);
        device.volumes.push(VolumeInfo { is_encrypted: true, ..secret });
        let node = &super::tree(&state)[0];
        let volume = &node["children"][0];
        assert_eq!((&node["holds"], &volume["name"], volume["cards"].as_array().unwrap().len()), (&json!("ENCRYPTED"), &json!("Secret"), 1));
        assert!(!node["facts"].to_string().contains("Used by APFS"));
        assert!(named(volume, "Info")["id"].is_string() && named(volume, "Check")["id"].is_null());
        assert_eq!(info_dialog(&state.status, &state.drives[0], "s")["title"], "Secret");
        assert!(named(node, "Erase")["id"].is_string() && named(node, "Resize")["reason"] == ONLY_READ);
        assert!(erase_dialog(&state, &state.drives[0])["text"].to_string().contains("Secret: an encrypted volume"));
    }

    #[test]
    fn the_suggested_name_of_a_snapshot_is_allowed() {
        let name = crate::desktop::now();
        assert!(name.len() == 16 && !name.contains(['/', ':', '\\']), "{name}");
        // Next to "Take Snapshot" the other button is "Cancel", which every question gets that does not name its own.
        assert!(snapshot_dialog("Photos", "", json!([]), &name)["close"].is_null());
    }

    #[test]
    fn every_button_has_a_command() {
        let busy = Drive { job: Some(Job { is_running: true, can_cancel: true, ..Job::default() }), ..drive() };
        let mut pages = vec![view::tests::busy_page()];
        for drive in [drive(), busy] {
            let mut state = view::tests::state_with(vec![drive.clone()]);
            let sheet = |is_started| Sheet { drive: drive.id.clone(), kind: JobKind::Check, name: "x".into(), is_started, refusal: None };
            for sheet in [None, Some(sheet(true)), Some(sheet(false))] {
                state.sheet = sheet;
                pages.push(view::page(&state));
            }
        }
        let mut verbs: Vec<String> = pages.iter().flat_map(view::ids).collect();
        verbs.extend(view::tray_ids(&view::tray_menu(&view::tests::state_with(vec![drive()]))));
        verbs.iter_mut().for_each(|id| *id = id.split(view::PART).next().unwrap().to_string());
        verbs.sort();
        verbs.dedup();
        assert!(verbs.len() > 20, "{verbs:?}");
        let missing: Vec<_> = verbs.iter().filter(|verb| !apfs_ipc::app::COMMANDS.iter().any(|(button, _)| button == verb)).collect();
        assert!(missing.is_empty(), "no command does what these buttons do: {missing:?}");
    }

    #[test]
    fn a_button_works_or_says_why_not() {
        let node = &tree(&[drive()])[0];
        let (container, volume) = (&node["children"][0], &node["children"][0]["children"][0]);
        let works = |node: &Value, label: &str| named(node, label)["id"].is_string();
        for (label, wanted) in [
            ("Add Volume", [false, true, false]), ("Delete Volume", [false, false, true]), ("Erase", [true, false, false]), ("Resize", [false, true, false]), ("Rename", [false, false, true]),
            ("Quota Size", [false, false, true]), ("Snapshots", [false, false, true]), ("Check", [true, false, false]), ("Info", [true; 3]),
        ] {
            let nodes = [node, container, volume];
            assert_eq!(nodes.map(|n| works(n, label)), wanted, "{label}");
            assert!(nodes.iter().all(|n| works(n, label) != named(n, label)["reason"].is_string()));
        }
        // The volumes are on the page of their drive, their container and their own.
        assert_eq!([node, container, volume].map(|n| n["cards"].as_array().unwrap().len()), [2, 2, 1]);
        let labels = |n: &Value| n["actions"].as_array().unwrap().iter().map(|a| a["label"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!([node, container].map(labels), [vec!["Mount all".to_string(), "Eject drive".into()], vec!["Mount all".to_string(), "Eject container".into()]]);
        assert!([node, container, volume].iter().all(|n| n["ejectId"].is_string()), "each can be ejected in the list");
        let mut both = drive();
        both.containers[0].volumes[1].mount_point = Some("F:\\".into());
        let both = &tree(&[both])[0];
        assert_eq!([both, &both["children"][0]].map(labels), [vec!["Eject drive".to_string()], vec!["Eject container".to_string()]]);
        let mut none = drive();
        none.containers[0].volumes[0].mount_point = None;
        let none = &tree(&[none])[0];
        assert!(labels(none) == ["Mount all"] && none["ejectId"].is_null() && none["children"][0]["ejectId"].is_null());
        assert!(volume["openId"].is_string() && volume["ejectId"].is_string() && container["children"][1]["openId"].is_null());
        let kept = &tree(&[Drive { protection: Some("Windows runs from this disk.".into()), ..drive() }])[0];
        assert!(!works(kept, "Erase") && !works(kept, "Resize") && !works(kept, "Check") && kept["isGrey"] == true);
        assert_eq!(named(kept, "Erase")["reason"], kept["note"]);
        let mut alone = drive();
        alone.containers[0].volumes.truncate(1);
        let alone = &tree(&[alone])[0];
        assert!(!works(&alone["children"][0]["children"][0], "Delete Volume"), "the last volume stays");
        for label in ["Rename", "Quota Size", "Snapshots"] {
            assert!(!works(alone, label) && !works(&alone["children"][0], label), "{label} is only on the page of a volume, also when there is one");
        }
        let text = erase_dialog(&view::tests::state_with(vec![drive()]), &drive())["text"].to_string();
        assert!(text.contains("Work (E:): 40.0 GB") && text.contains("EFI: a part of 1.0 GB") && !text.contains("APFS: a part"));
    }

    #[test]
    fn the_sheet_follows_the_work() {
        let sheet = |is_started, refusal: Option<&str>| Sheet { drive: "d".into(), kind: JobKind::Check, name: "Fast".into(), is_started, refusal: refusal.map(str::to_string) };
        let labels = |shown: &Value| shown["progress"]["buttons"].as_array().unwrap().iter().map(|b| b["label"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let with = |job: Job| [Drive { job: Some(job), ..drive() }];
        // An old result is not taken for the new one.
        let waiting = progress(&sheet(false, None), &with(Job { success: true, ..Job::default() }));
        assert!(waiting["progress"]["running"] == true && labels(&waiting).is_empty());
        let running = with(Job { is_running: true, can_cancel: true, percent: Some(40), ..Job::default() });
        let shown = progress(&sheet(true, None), &running);
        assert_eq!((labels(&shown), &shown["progress"]["percent"]), (vec!["Hide".to_string(), "Stop".into()], &json!(40)));
        let node = &tree(&running)[0];
        assert!(named(node, "Erase")["reason"].is_string() && node["ejectId"].is_null() && node["cards"][0]["ejectId"].is_null());
        let finding = Finding { is_error: true, volume: "Work".into(), path: "/a".into(), text: "Damaged.".into() };
        let found = progress(&sheet(true, None), &with(Job { success: true, findings: vec![finding], more: 2, ..Job::default() }));
        assert_eq!((&found["progress"]["palette"], &found["progress"]["findings"][0][1], labels(&found)), (&json!("Red"), &json!("Work: /a"), vec!["Done".to_string()]));
        assert_eq!(progress(&sheet(true, Some("No.")), &running)["progress"]["text"], "No.");
        assert_eq!(progress(&sheet(true, None), &[])["progress"]["palette"], "Red");
        let title = |success| progress(&Sheet { kind: JobKind::DeleteVolume, ..sheet(true, None) }, &with(Job { success, ..Job::default() }))["title"].clone();
        assert_eq!([title(true), title(false)], ["Deleted Volume of “Fast”", "Deleting a Volume of “Fast” did not work"]);
    }

    /// The preview page shows what this code makes, not a copy that grows old.
    #[test]
    #[ignore = "run by hand after a change of the page"]
    fn the_samples_of_the_preview_are_written() {
        const GB: u64 = 1 << 30;
        let volume = |name: &str, used: u64, letter: Option<&str>| Volume {
            id: name.into(), name: name.into(), used: used * GB, mount_point: letter.map(str::to_string), ..Volume::default()
        };
        let section = |start: u64, size: u64, kind: &str| Section { start, size, kind: kind.into(), name: String::new() };
        let usb = |id: &str, name: &str, size: u64| Drive {
            id: format!(r"\\.\PhysicalDrive{id}"), device: format!(r"\\.\PhysicalDrive{id}"), name: name.into(), size, connection: "USB".into(), serial: "S5T7NS0R1".into(),
            map: "GUID Partition Map".into(), is_external: true, ..Drive::default()
        };
        let volumes = vec![
            volume("Work", 180, Some("E:\\")), Volume { limit: 200 * GB, ..volume("Photos", 111, Some("F:\\")) },
            Volume { is_case_sensitive: true, ..volume("Time Machine", 18, None) },
        ];
        let c = Container { uuid: "11111111-aaaa".into(), start: 20480 + (200 << 20), size: 500 * GB, free: 185 * GB, least: 320 * GB, whole: 930 * GB, most: 930 * GB, volumes };
        let samsung = Drive { containers: vec![c], partitions: vec![section(20480, 200 << 20, "EFI"), section(20480 + (200 << 20), 500 * GB, "APFS")], ..usb("2", "Samsung Portable SSD T7", 931 * GB) };
        let small = Container { uuid: "2222".into(), start: 20480, size: GB, free: GB - (20 << 20), least: 512 << 20, whole: 128 * GB, most: 128 * GB, volumes: vec![volume("Test", 0, Some("G:\\"))] };
        let test = Drive { containers: vec![small], partitions: vec![section(20480, GB, "APFS")], ..usb("3", "Samsung Flash Drive", 128 * GB) };
        let windows = Drive {
            is_external: false, connection: "NVMe".into(), partitions: vec![section(1 << 20, 100 << 20, "EFI"), section(101 << 20, 1862 * GB, "Windows")],
            protection: Some("Windows runs from this disk, so it cannot be changed here.".into()), ..usb("0", "WD Black SN850", 1863 * GB)
        };
        let image = Container { uuid: "3333".into(), size: 16 << 20, free: 12 << 20, least: 16 << 20, whole: 16 << 20, most: 90 * GB, volumes: vec![Volume { used: 3 << 20, ..volume("Backup", 0, None) }], start: 0 };
        let image = Drive { id: r"D:\Images\Backup.img".into(), device: r"D:\Images\Backup.img".into(), name: "Backup.img".into(), size: 16 << 20, connection: "Image file".into(), is_image: true, containers: vec![image], ..Drive::default() };
        let log = ["Getting ready to check the drive…", "Checking how the space is used…", "Checking the files and folders of 'Work'…"];
        let job = |job: Job| [Drive { job: Some(Job { log: log.map(str::to_string).into(), ..job }), ..samsung.clone() }];
        let sheet = |drives: &[Drive]| progress(&Sheet { drive: samsung.id.clone(), kind: JobKind::Check, name: samsung.name.clone(), is_started: true, refusal: None }, drives);
        let finding = |is_error, path: &str, text: &str| Finding { is_error, volume: "Work".into(), path: path.into(), text: text.into() };
        let running = job(Job { is_running: true, can_cancel: true, percent: Some(62), message: log[2].into(), ..Job::default() });
        let good = job(Job { success: true, message: "No problems found. 48,112 files and folders checked.".into(), ..Job::default() });
        let findings = vec![finding(true, "/Holiday/2019/beach.mov", "The contents of this file are damaged."), finding(false, "", "Lost space: 12.0 MB (places: 3) of the drive are marked as used, but belong to nothing. No file is affected.")];
        let bad = job(Job { success: true, findings, more: 3, message: "Problems found. Copy important files to another drive, then erase this one.".into(), ..Job::default() });
        let mut dialogs = json!({
            "erase": erase_dialog(&view::tests::state_with(vec![samsung.clone()]), &samsung), "resize": resize_dialog(&samsung, 0), "add": add_dialog(&samsung, &samsung.containers[0]), "delete": delete_dialog(&samsung.containers[0].volumes[1]), "info": info_dialog(&view::tests::state_with(vec![samsung.clone()]).status, &samsung, "Photos"), "running": sheet(&running), "good": sheet(&good), "bad": sheet(&bad),
            "check": dialog("check", "Check “Samsung Portable SSD T7”?".into(), CHECK.into(), check_fields(), "Check"),
            "snapshots": snapshot_dialog("Photos", crate::images::SNAPSHOTS, json!([{ "title": "Before the trip", "time": 1_797_000_000_000u64, "actions": [{ "id": "o", "label": "Open" }, { "id": "d", "label": "Delete" }] },
                         { "title": "2026-12-23 18.40", "time": 1_798_000_000_000u64, "actions": [{ "id": "o", "label": "Open" }, { "id": "d", "label": "Delete" }] }]), "2026-12-24 09.15"),
            "limit": dialog("limit", "Quota size of “Photos”".into(), LIMIT.into(), limit_fields(200 * GB), "OK"),
            "unlock": crate::images::unlock_dialog("Secret.dmg"),
        });
        for (id, shown) in dialogs.as_object_mut().unwrap() {
            if shown["id"].is_null() {
                shown["id"] = json!(id);
                shown["close"] = json!("Cancel");
            }
        }
        let page = view::page(&view::tests::state_with(vec![samsung.clone()]));
        dialogs["report"] = json!({
            "id": "report", "title": "Copy this problem report?", "text": "This is all that is copied.", "report": "APFS Access 2.0.1\nWindows 11\n\nDrive 1: USB, 128 GB", "fields": [],
            "confirm": "Copy", "close": "Cancel", "danger": false,
        });
        let samples = json!({ "drives": tree(&[samsung, test, windows, image]), "dialogs": dialogs, "settings": page["settings"], "diskImages": page["diskImages"], "version": page["version"] });
        let text = format!("// Made by a test of src/drives.rs, for the preview only.\nwindow.apfsSamples = {};\n", serde_json::to_string_pretty(&samples).unwrap());
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/preview-drives.js"), text).unwrap();
    }
}
