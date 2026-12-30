//! Encrypted images and drives, and snapshots: choosing, unlocking and looking into them.

use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use apfs_backend::CancelToken;
use apfs_ipc::constants::commands;
use apfs_ipc::drives::{DrivesRequest, Snapshot};
use apfs_ipc::messages::ApfsControlTarget;
use apfs_ipc::selected_target;
use apfs_model::credential::{SupervisedCredential, SupervisedCredentialSet};
use apfs_model::encrypted::EncryptedImageProfile;
use apfs_model::models::VolumeInfo;
use apfs_model::net::Guid;
use apfs_service::EncryptedVolume;
use apfs_win::launch::CREATE_NO_WINDOW;
use serde_json::{json, Value};

use crate::app::{lock, request, App, Finished, Question, Subject};
use crate::caller;
use crate::desktop;
use crate::view::action;
use crate::words::say;

/// A mounted snapshot. The command line program holds it, until its input ends.
pub struct OpenSnapshot {
    program: Child,
    folder: std::path::PathBuf,
}

pub(crate) const SNAPSHOTS: &str = "A snapshot keeps all files as they are at that time and takes space only for what changes later. The volumes are unmounted for a few seconds to take one.";

impl Drop for OpenSnapshot {
    fn drop(&mut self) {
        if let Some(mut input) = self.program.stdin.take() {
            let _ = input.write_all(b"close\n");
        }
        let _ = self.program.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

pub fn unlock_dialog(name: &str) -> Value {
    json!({
        "title": format!("Unlock {name}"),
        "text": "The password is only used to open it. It is not saved.",
        "fields": [{ "key": "password", "label": "Password", "value": "", "secret": true, "hint": "The one that was set on the Mac" }],
        "confirm": "Unlock", "danger": false,
    })
}

/// Asks for one of the passwords of a volume.
fn choose_dialog(name: &str, volumes: &[EncryptedVolume]) -> Value {
    let mut dialog = unlock_dialog(name);
    if volumes.len() > 1 {
        let options: Vec<Value> = volumes.iter().enumerate().map(|(i, v)| json!([i.to_string(), v.name])).collect();
        let choice = json!({ "key": "volume", "label": "Open with", "value": "0", "options": options });
        dialog["fields"].as_array_mut().expect("a list").insert(0, choice);
    }
    dialog
}

impl App {
    pub(crate) fn choose_image(self: &Arc<Self>) {
        if caller::is_command() {
            return self.refuse("This asks for a file on the screen. Use \"images open\" with --image.");
        }
        self.work("Looking into the image…", "This image cannot be opened", |app| {
            let kinds = format!("{}\0*.dmg;*.img;*.raw;*.image\0{}\0*.*\0", say("Disk images"), say("All files"));
            let Some(path) = desktop::choose_file(&say("Open encrypted image"), &kinds) else {
                return Ok(String::new());
            };
            let volumes = app.service.encrypted_volumes(&path, &CancelToken::none()).map_err(|e| e.to_string())?;
            if volumes.is_empty() {
                return Err("No encrypted APFS volume was found in this file. Compressed and encrypted Mac images (made with \"encryption\" in Disk Utility) must first be converted on a Mac.".into());
            }
            let name = Path::new(&path).file_name().unwrap_or_default().to_string_lossy().into_owned();
            let mut dialog = choose_dialog(&name, &volumes);
            dialog["fields"].as_array_mut().expect("a list").push(json!({ "key": "changes", "label": "Also allow changes to the files", "check": true, "value": "", "hint": "Without it, files can only be opened and copied" }));
            let volumes = volumes.into_iter().map(|v| (v.name, v.profile)).collect();
            app.ask(dialog, Some(Question::OpenImage(volumes)));
            Ok(String::new())
        });
    }

    /// Asks for the password of an encrypted volume of a drive, which is opened for reading only.
    pub(crate) fn unlock_on_drive(self: &Arc<Self>, volume: &VolumeInfo) {
        let (device, id, name) = (volume.device_id.clone(), volume.volume_id.clone(), volume.volume_name.clone());
        self.work("Looking into the drive…", "This volume cannot be opened", move |app| {
            let mut volumes = app.service.encrypted_volumes(&device, &CancelToken::none()).map_err(|e| e.to_string())?;
            volumes.retain(|v| v.profile.volume_id().is_ok_and(|found| found == id));
            if volumes.is_empty() {
                return Err("APFS Access cannot read the kind of encryption this volume uses.".into());
            }
            let mut dialog = choose_dialog(&name, &volumes);
            dialog["text"] = json!("The password is only used to open the volume. It is not saved. The files can be read and copied, but not changed.");
            let volumes = volumes.into_iter().map(|v| (v.name, v.profile)).collect();
            app.ask(dialog, Some(Question::OpenImage(volumes)));
            Ok(String::new())
        });
    }

    pub(crate) fn open_encrypted(self: &Arc<Self>, mut volumes: Vec<(String, EncryptedImageProfile)>, chosen: usize, changes: bool, password: &str) {
        if chosen >= volumes.len() {
            return;
        }
        let (name, profile) = volumes.swap_remove(chosen);
        let password = secret(password);
        self.work("Unlocking…", "The volume was not unlocked", move |app| {
            let mut volume = EncryptedVolume { name, profile };
            if changes {
                volume = volume.writable().map_err(|e| e.to_string())?;
            }
            let target = selected_target::for_image(&volume.profile);
            app.run(commands::REGISTER_IMAGE, &target, None)?;
            app.unlock_now(&target, password)
        });
    }

    pub(crate) fn unlock(self: &Arc<Self>, target: ApfsControlTarget, password: &str) {
        let password = secret(password);
        self.work("Unlocking…", "The volume was not unlocked", move |app| app.unlock_now(&target, password));
    }

    fn unlock_now(&self, target: &ApfsControlTarget, password: Option<SupervisedCredentialSet>) -> Finished {
        let password = password.ok_or("Enter the password.")?;
        let result = self.service.submit_with(request(commands::UNLOCK, target, None), password);
        if result.success {
            return Ok("The volume is unlocked.".into());
        }
        Err(result.diagnostic.unwrap_or_else(|| "The volume could not be opened.".into()))
    }

    pub(crate) fn show_snapshots(&self, subject: &Subject) -> Finished {
        let volume = &subject.target.volume_id;
        let drive = self.drive_of_volume(volume)?;
        let answer = self.service.manage_drives(DrivesRequest::Snapshots { drive: drive.id.clone(), volume: volume.clone() });
        if !answer.success {
            return Err(answer.message);
        }
        let container = drive.containers.iter().find(|c| c.volumes.iter().any(|v| v.id == *volume));
        let is_mounted = container.is_some_and(|c| c.volumes.iter().any(|v| v.mount_point.is_some()));
        let uuid = container.and_then(|c| Guid::parse(&c.uuid).ok()).unwrap_or_default().to_n();
        let object = subject.target.volume_object_id.unwrap_or_default().to_string();
        let row = |s: &Snapshot| {
            let open = action(&["open-snapshot", &drive.device, &format!("apfs-container:{uuid}"), &object, &s.number]);
            let open = (!drive.is_image || !is_mounted).then(|| json!({ "id": open, "label": "Open" }));
            let delete = json!({ "id": action(&["delete-snapshot", volume, &s.number, &s.name]), "label": "Delete", "harms": true });
            let actions: Vec<Value> = open.into_iter().chain([delete]).collect();
            json!({ "title": s.name, "time": (s.created > 0).then_some(s.created), "actions": actions })
        };
        let rows: Vec<Value> = answer.snapshots.iter().map(row).collect();
        let more = match rows.is_empty() {
            true => "There are none yet.",
            false if drive.is_image && is_mounted => "Eject the volumes of the image to open one.",
            _ => "",
        };
        let now = desktop::now();
        self.ask_snapshot(volume, &subject.name, format!("{SNAPSHOTS} {more}").trim(), rows, &now);
        Ok(String::new())
    }

    /// `device` is an image file or a whole drive, `\\.\PhysicalDrive2`.
    pub(crate) fn open_snapshot(self: &Arc<Self>, device: &str, container: &str, object: &str, xid: &str) {
        if caller::is_command() {
            return self.refuse("This opens File Explorer. Use \"snapshots browse\".");
        }
        let (kind, source) = device.strip_prefix(r"\\.\PhysicalDrive").map_or(("--image", device), |number| ("--drive", number));
        let arguments = [kind, source, container, object, xid].map(str::to_string);
        self.work("Opening the snapshot…", "The snapshot could not be opened", move |app| {
            let [kind, source, container, object, xid] = &arguments;
            let program = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name("ApfsAccess.Cli.exe");
            let folder = std::env::temp_dir().join("ApfsAccess").join("Snapshots").join(Guid::new_v4().to_n());
            let mut command = Command::new(program);
            command.args(["snapshots", "browse", kind, source, "--container-id", container, "--volume-oid", object, "--snapshot-xid", xid]);
            command.args(["--close-on-stdin", "--session-dir"]).arg(&folder).creation_flags(CREATE_NO_WINDOW);
            command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
            let mut open = OpenSnapshot { program: command.spawn().map_err(|e| e.to_string())?, folder };
            while !open.folder.join("ready.json").exists() {
                if open.program.try_wait().map_err(|e| e.to_string())?.is_some() {
                    let answer = std::fs::read_to_string(open.folder.join("result.json")).unwrap_or_default();
                    let answer: Value = serde_json::from_str(&answer).unwrap_or_default();
                    let reason = answer["error"].as_str().map(|e| format!(" Details: {e}")).unwrap_or_default();
                    return Err(format!("The snapshot could not be read. If another program is using the drive or image, close it and try again.{reason}"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let mount = open.folder.join("mount");
            *lock(&app.snapshot) = Some(open);
            app.ask(
                json!({
                    "title": "The snapshot is open",
                    "text": "Copy the files you need. When you are done, close the snapshot here.",
                    "fields": [], "confirm": null, "close": "Close snapshot", "danger": false,
                }),
                None,
            );
            desktop::open(&mount.to_string_lossy()).map(|()| String::new()).map_err(|e| e.to_string())
        });
    }
}

fn secret(password: &str) -> Option<SupervisedCredentialSet> {
    let units: Vec<u16> = password.encode_utf16().collect();
    SupervisedCredential::from_secret_utf16(&units).ok().map(|first| SupervisedCredentialSet::own(first, None))
}
