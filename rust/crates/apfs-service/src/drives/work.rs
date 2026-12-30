//! What is done to a drive, step by step. Every function here runs with the drive's volumes
//! ejected and the drive left alone by everything else, except renaming and limiting.

use std::path::PathBuf;

use apfs_backend::drive_check::{self, Checked};
use apfs_backend::native_recovery_storage::build_recovery_storage_key;
use apfs_backend::CancelToken;
use apfs_ipc::drives::{NewVolume, Snapshot};
use apfs_model::admission::same_uuid;
use apfs_model::models::{MountAccessMode, MountedVolumeState, VolumeInfo};
use apfs_model::net::{eq_ignore_case, parse_canonical_u64, Guid};
use apfs_model::topology::ApfsVolumeRecord;
use apfs_win::{tool_stream, volumes};
use serde_json::Value;

use super::words::explain;
use super::{count, size, whole_blocks, Found, Said, BUSY};
use crate::engine::{key, label, Pick};
use crate::Service;

const CHANGED: &str = "The drive changed in the meantime, so nothing was done. Look at it again, then retry.";

#[derive(Default)]
struct Answer {
    code: Option<i32>,
    last: Value,
}

impl Answer {
    fn text(&self, name: &str) -> &str {
        self.last[name].as_str().unwrap_or_default()
    }

    fn number(&self, name: &str) -> u64 {
        number(&self.last[name])
    }

    fn is(&self, name: &str) -> bool {
        self.last[name] == true
    }

    fn space_gained(&self) -> String {
        match self.number("freeBytesAfter").saturating_sub(self.number("freeBytesBefore")) {
            0 => String::new(),
            more => format!(" {} of space became free.", size(more)),
        }
    }

    /// Why it failed, for the person.
    fn why(&self) -> String {
        match (self.code, self.text("error")) {
            (None, _) => "The drive stopped answering. Unplug it, plug it in again, then retry.".into(),
            (Some(_), "") => "A part of APFS Access ended unexpectedly. Try again.".into(),
            (Some(_), error) => explain(error),
        }
    }
}

fn number(value: &Value) -> u64 {
    value.as_u64().or_else(|| value.as_str()?.parse().ok()).unwrap_or(0)
}

fn percent(progress: &Value) -> Option<u8> {
    let (done, total) = (number(&progress["done"]), number(&progress["total"]));
    (total > 0).then(|| (done.min(total) as u128 * 100 / total as u128) as u8)
}

fn options(pairs: &[(&str, &str)]) -> Vec<String> {
    pairs.iter().flat_map(|(name, value)| [format!("--{name}"), value.to_string()]).collect()
}

fn hex(uuid: &str) -> Said {
    Guid::parse(uuid).map(|guid| guid.to_n()).map_err(|_| "The drive could not be recognized.".into())
}

impl Found {
    fn disk_options(&self) -> Vec<String> {
        let (disk, bus) = (&self.disk, self.disk.bus.to_string());
        let mut named = vec![("device", disk.device.as_str()), ("bus", &bus), ("vendor", &disk.vendor), ("product", &disk.product), ("serial", &disk.serial)];
        named.extend((!disk.instance.is_empty()).then_some(("instance", disk.instance.as_str())));
        options(&named)
    }

    fn is_finished(&self, volumes: &[&VolumeInfo], checkpoint: u64) -> Said<()> {
        for volume in volumes {
            let finished = |id: &String| crate::unfinished::is_finished(id, checkpoint).unwrap_or(false);
            if !volume.recovery_identity.as_ref().is_some_and(finished) {
                let name = &volume.volume_name;
                return Err(format!("Some files saved to '{name}' earlier have not reached the drive yet. Mount it, eject it, then try again."));
            }
        }
        Ok(())
    }

    /// A limit that is larger than the drive would limit nothing.
    fn fits(&self, container: &str, limit: u64) -> Said<()> {
        let topology = self.inventory.as_ref().and_then(|d| d.topology.as_ref());
        let record = topology.and_then(|t| t.snapshot.containers.iter().find(|c| same_uuid(Some(&c.uuid), Some(container))));
        match record.and_then(|c| c.shared_space.as_ref()).map(|s| s.total.bytes) {
            Some(all) if limit > all => Err(format!("The volumes share {}, so a larger limit would change nothing.", size(all))),
            _ => Ok(()),
        }
    }

    fn volume(&self, id: &str) -> Said<(&VolumeInfo, &ApfsVolumeRecord)> {
        let row = self.inventory.as_ref().and_then(|device| {
            let volume = device.volumes.iter().find(|v| v.volume_id == id)?;
            Some((volume, device.topology.as_ref()?.snapshot.volumes.iter().find(|v| v.id == id)?))
        });
        row.ok_or_else(|| "This volume is no longer there. Look at the drive again.".into())
    }
}

impl Service {
    fn run_tool(&self, found: &Found, name: &str, arguments: &[String]) -> Said<Answer> {
        let mut answer = Answer::default();
        let mut line = |text: &str| {
            let value: Value = serde_json::from_str(text).unwrap_or(Value::Null);
            if value["type"] == "progress" {
                self.drives.set_job(&found.disk.device, |job| job.percent = percent(&value));
            }
            answer.last = value;
        };
        let ended = tool_stream::run(&self.drives.tool(name, found.is_image)?, arguments, self.drives.silence(), &|| false, &mut line);
        answer.code = ended.map_err(|error| format!("A part of APFS Access could not be started: {error}"))?.code;
        Ok(answer)
    }

    /// Ejects the volumes of a drive, does the work while nothing else touches it, and mounts
    /// them again.
    pub(super) fn with_quiet_drive(&self, found: Found, work: impl FnOnce(&Service, Found) -> Said) -> Said {
        let (engine, device) = (&self.engine, found.content.clone());
        let cancel = CancelToken::none();
        // Kept until the drive is reserved: a volume that waited for a drive letter must not be mounted in between.
        let command = engine.command(&cancel).map_err(|refusal| refusal.message)?;
        if engine.backend.is_reserved(&device) {
            return Err(BUSY.into());
        }
        let mut mounted = engine.mounts(&cancel).map_err(|e| e.to_string())?;
        mounted.retain(|m| m.device_id.as_deref().is_some_and(|id| eq_ignore_case(id, &device)));
        for mount in &mounted {
            let users = self.programs_staying(mount)?;
            if !users.is_empty() {
                return Err(format!("{} is in use by {}. Close it, then try again.", label(mount), users.join(", ")));
            }
        }
        let work = || {
            if !mounted.is_empty() {
                let retired = engine.eject_group_held(&command, &device, None, &cancel).map_err(|refusal| refusal.message)?;
                if !retired.all_safe() {
                    return Err(format!("The volumes could not be ejected safely, so nothing was done. {}", retired.first_error().unwrap_or_default()));
                }
            }
            // Read again: a mounted drive was shown as it was when it was mounted.
            engine.discover(&cancel).map_err(|e| e.to_string())?;
            let again = self.find_drive(&found.disk.device)?;
            // A volume that was renamed in Explorer still had its old name here; it is the same volume.
            if self.identity(&again) != self.identity(&found) {
                return Err(CHANGED.into());
            }
            engine.backend.reserve(&device, &cancel).map_err(|e| e.to_string())?;
            drop(command);
            work(self, again)
        };
        let said = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        let said = said.unwrap_or_else(|_| Err("The work ended unexpectedly. Look at the drive again.".into()));
        let failures = self.mount_again(&device, &mounted);
        let more = |text: String| if failures.is_empty() { text } else { format!("{text} {failures}") };
        said.map(more).map_err(more)
    }

    /// Who still has files open on the mounted volumes that `is_meant` names, as a sentence each.
    pub fn volumes_in_use(&self, is_meant: impl Fn(&MountedVolumeState) -> bool) -> Vec<String> {
        let mounted = self.engine.mounts(&CancelToken::none()).unwrap_or_default();
        let in_use = |m: &MountedVolumeState| {
            // Nobody has to wait or answer because this is not known.
            let users = self.programs_staying(m).unwrap_or_default();
            (!users.is_empty()).then(|| format!("{} is in use by {}.", label(m), users.join(", ")))
        };
        mounted.iter().filter(|m| is_meant(m)).filter_map(in_use).collect()
    }

    /// The programs that have files open for longer; many only glance at one.
    fn programs_staying(&self, mount: &MountedVolumeState) -> Said<Vec<String>> {
        let clock = std::time::Instant::now();
        loop {
            let users = self.programs_using(mount)?;
            if users.is_empty() || clock.elapsed() > std::time::Duration::from_secs(1) {
                return Ok(users);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// The programs that have files open on a mounted volume. The mount program knows them.
    fn programs_using(&self, mount: &MountedVolumeState) -> Said<Vec<String>> {
        let answer = if let Some(answer) = self.engine.images.open_programs(&mount.mount_point) {
            answer.lines().nth(1).unwrap_or_default().into()
        } else {
            let (Some(container), Some(object)) = (mount.catalog_container_uuid.as_deref(), mount.catalog_volume_object_id) else {
                return Ok(Vec::new());
            };
            let answer = self.engine.backend.open_programs(container, object, &CancelToken::none()).map_err(|e| e.to_string())?;
            if !answer.success {
                // A mount that is already going away has nothing open.
                return if answer.code == "ControlOwnerRefused" { Ok(Vec::new()) } else { Err(explain(&answer.code)) };
            }
            answer.answer
        };
        let answer: Value = serde_json::from_str(&answer).unwrap_or_default();
        let ids = |name: &str| -> Vec<u32> { answer[name].as_array().into_iter().flatten().filter_map(|id| id.as_u64()?.try_into().ok()).collect() };
        Ok(volumes::program_names(&ids("processIds"), &ids("writerIds")))
    }

    fn mount_again(&self, device: &str, before: &[MountedVolumeState]) -> String {
        let engine = &self.engine;
        let cancel = CancelToken::none();
        // First the gate, or a volume that waits for a drive letter takes one that belongs to these.
        let command = (!engine.is_stopping()).then(|| engine.command(&cancel));
        engine.backend.release(device);
        let Some(command) = command else { return String::new() };
        before.iter().for_each(|m| engine.marks().clear(&key(&m.volume_id)));
        let mount = || -> crate::engine::Outcome<Vec<String>> {
            let _command = command?;
            let (devices, mounted) = (engine.discover(&cancel)?, engine.mounts(&cancel)?);
            let missing = before.iter().filter(|m| !mounted.iter().any(|now| now.volume_id == m.volume_id));
            let picks: Vec<Pick> = missing
                .filter_map(|m| {
                    let volume = devices.iter().flat_map(|d| &d.volumes).find(|v| v.volume_id == m.volume_id)?;
                    // An encrypted volume needs its password again.
                    if volume.is_encrypted || engine.is_held(volume).is_some() {
                        return None;
                    }
                    Some(Pick { volume: volume.clone(), mode: Some(m.access_mode) })
                })
                .collect();
            let failed = |(outcome, pick): (Result<_, String>, &Pick)| {
                outcome.err().map(|error| format!("'{}' could not be mounted again: {error}", pick.volume.volume_name))
            };
            let results = engine.mount_picks(&picks, &cancel)?;
            Ok(results.into_iter().zip(&picks).filter_map(failed).collect())
        };
        let failures = mount().unwrap_or_else(|refusal| vec![refusal.message]);
        engine.publish_after(failures.clone());
        failures.join(" ")
    }

    // ------------------------------------------------------------------ size and volumes

    /// Says which container it is to the program that changes containers and volumes.
    fn container_options(&self, found: &Found, container: &str) -> Said<(Vec<String>, u64)> {
        let topology = &found.inventory.as_ref().and_then(|d| d.topology.as_ref()).ok_or(CHANGED)?.snapshot;
        let record = topology.containers.iter().find(|c| c.uuid == container).ok_or(CHANGED)?;
        let store = topology.stores.iter().find(|s| s.container_id == record.id || record.store_ids.contains(&s.id)).ok_or(CHANGED)?;
        let mut arguments = if found.is_image { options(&[("image", &found.disk.device)]) } else { found.disk_options() };
        let start = store.offset_bytes.max(0) as u64;
        match found.sections().iter().find(|(at, _)| *at == start) {
            Some((at, bytes)) => arguments.extend(options(&[("offset", &at.to_string()), ("size", &bytes.to_string())])),
            None if found.is_image && start == 0 => {}
            None => return Err(CHANGED.into()),
        }
        arguments.extend(options(&[("container", &hex(container)?)]));
        Ok((arguments, parse_canonical_u64(&record.checkpoint_xid).ok_or(CHANGED)?))
    }

    /// Runs the program that resizes containers and adds and deletes volumes: first to see what
    /// would happen, then to do it. Whatever interrupts it, the drive stays as it was or is done.
    fn change_container(&self, found: &Found, container: &str, wanted: &[(&str, &str)], switch: Option<&str>) -> Said<Answer> {
        let (mut arguments, checkpoint) = self.container_options(found, container)?;
        let volumes = found.inventory.iter().flat_map(|d| &d.volumes);
        let volumes: Vec<&VolumeInfo> = volumes.filter(|v| same_uuid(v.catalog_container_uuid.as_deref(), Some(container))).collect();
        found.is_finished(&volumes, checkpoint)?;
        let spool = std::env::var_os("APFSACCESS_SPOOL_ROOT").map(PathBuf::from).ok_or("The folder for pending writes is missing.")?;
        for volume in volumes {
            let folder = build_recovery_storage_key(volume.recovery_identity.as_deref().unwrap_or_default()).map_err(|e| e.to_string())?;
            let log = spool.join(folder).join("write-ahead.wal");
            arguments.extend(options(&[("wal", &format!("{}={}", volume.catalog_volume_object_id.unwrap_or_default(), log.display()))]));
        }
        arguments.extend(options(wanted));
        arguments.extend(switch.map(|name| format!("--{name}")));
        let run = |arguments: &[String]| {
            let answer = self.run_tool(found, "DriveVolumes.exe", arguments)?;
            if answer.code == Some(0) && answer.is("success") {
                return Ok(answer);
            }
            let least = answer.number("smallestBytes");
            Err(if answer.text("error").contains("TooSmall") && least > 0 { format!("What is on it needs at least {}.", size(least)) } else { answer.why() })
        };
        let preview = run(&arguments)?;
        if preview.text("confirm").is_empty() {
            return Err(preview.why());
        }
        arguments.extend(options(&[("confirm", preview.text("confirm"))]));
        run(&arguments)
    }

    pub(super) fn resize(&self, found: &Found, container: &str, target: u64) -> Said {
        let described = self.describe(found, &[]);
        let shown = described.containers.iter().find(|c| c.uuid == container).ok_or(CHANGED)?;
        if target > shown.most {
            return Err(format!("There is only room for {}.", size(shown.most)));
        }
        let is_all = target == shown.whole && !found.sections().is_empty();
        let bytes = if is_all { "max".to_string() } else { whole_blocks(target).to_string() };
        let done = self.change_container(found, container, &[("resize", &bytes)], None)?;
        Ok(format!("Done. The volumes now share {}.", size(done.number("targetBytes"))))
    }

    pub(super) fn add_volume(&self, found: &Found, container: &str, volume: &NewVolume, limit: u64) -> Said {
        found.fits(container, limit)?;
        let (name, limit) = (volume.name.trim(), whole_blocks(limit).to_string());
        let mut wanted = vec![("add", name)];
        wanted.extend((limit != "0").then_some(("quota", limit.as_str())));
        self.change_container(found, container, &wanted, volume.case_sensitive.then_some("case-sensitive"))?;
        Ok(format!("The volume '{name}' is added."))
    }

    pub(super) fn delete_allowed(&self, drive: &str, volume: &str, typed: &str) -> Said<()> {
        let found = self.find_drive(drive)?;
        if typed.trim() == found.volume(volume)?.0.volume_name.trim() { Ok(()) } else { Err("The name does not match the volume, so nothing was deleted.".into()) }
    }

    fn change_volume(&self, found: &Found, volume: &VolumeInfo, wanted: &[(&str, &str)]) -> Said<Answer> {
        self.change_container(found, volume.catalog_container_uuid.as_deref().ok_or(CHANGED)?, wanted, None)
    }

    pub(super) fn delete_volume(&self, found: &Found, id: &str) -> Said {
        let (volume, record) = found.volume(id)?;
        let done = self.change_volume(found, volume, &[("delete", &hex(&record.uuid)?)])?;
        Ok(format!("The volume '{}' is deleted.{}", volume.volume_name, done.space_gained()))
    }

    pub(super) fn add_snapshot(&self, found: &Found, id: &str, name: &str) -> Said {
        let (volume, record) = found.volume(id)?;
        self.change_volume(found, volume, &[("snapshot-add", name.trim()), ("volume", &hex(&record.uuid)?)])?;
        Ok(format!("The snapshot '{}' keeps '{}' as it is now.", name.trim(), volume.volume_name))
    }

    pub(super) fn delete_snapshot(&self, found: &Found, id: &str, number: &str) -> Said {
        let (volume, record) = found.volume(id)?;
        let done = self.change_volume(found, volume, &[("snapshot-delete", number), ("volume", &hex(&record.uuid)?)])?;
        Ok(format!("The snapshot is deleted.{}", done.space_gained()))
    }

    /// Read by the mount program while any volume of the container is mounted.
    pub(super) fn snapshots(&self, found: &Found, id: &str) -> Said<Vec<Snapshot>> {
        let (volume, record) = found.volume(id)?;
        let container = volume.catalog_container_uuid.as_deref().ok_or(CHANGED)?;
        if self.drives.board().jobs.get(&found.disk.device).is_some_and(|(job, _)| job.is_running) {
            return Err(BUSY.into());
        }
        let (engine, cancel) = (&self.engine, CancelToken::with_timeout(std::time::Duration::from_secs(60)));
        let _command = engine.command(&cancel).map_err(|refusal| refusal.message)?;
        let mounts = engine.mounts(&cancel).map_err(|e| e.to_string())?;
        let list = if mounts.iter().any(|m| same_uuid(m.catalog_container_uuid.as_deref(), Some(container))) {
            let object = parse_canonical_u64(&record.object_id).unwrap_or(0);
            let answer = engine.backend.live_snapshots(container, object, &cancel).map_err(|e| e.to_string())?;
            if !answer.success {
                return Err(explain(&answer.code));
            }
            serde_json::from_str(&answer.answer).unwrap_or(Value::Null)
        } else {
            let (mut arguments, _) = self.container_options(found, container)?;
            arguments.extend(options(&[("snapshots", &hex(&record.uuid)?)]));
            let answer = self.run_tool(found, "DriveVolumes.exe", &arguments)?;
            if answer.code != Some(0) || !answer.is("success") {
                return Err(answer.why());
            }
            answer.last
        };
        let text = |row: &Value, name: &str| row[name].as_str().unwrap_or_default().to_string();
        let row = |row: &Value| Snapshot { number: text(row, "xid"), name: text(row, "name"), created: number(&row["createTimeNs"]) / 1_000_000 };
        Ok(list["snapshots"].as_array().ok_or("The list of snapshots could not be understood.")?.iter().map(row).collect())
    }

    // ------------------------------------------------------------------ erasing

    pub(super) fn erase_allowed(&self, drive: &str, typed: &str, volumes: &[NewVolume]) -> Said<()> {
        let found = self.find_drive(drive)?;
        if found.is_image {
            return Err("Only whole drives can be erased, not image files.".into());
        }
        if typed.trim() != found.disk.name().trim() {
            return Err("The name does not match the drive, so nothing was erased.".into());
        }
        volumes.iter().try_for_each(|v| good_name(&v.name)).and(if volumes.is_empty() { Err("Give the new volume a name.".into()) } else { Ok(()) })
    }

    pub(super) fn erase(&self, found: &Found, volumes: &[NewVolume]) -> Said {
        let mut arguments = found.disk_options();
        arguments.extend(options(&[("size", &found.disk.size.to_string())]));
        for volume in volumes {
            let option = if volume.case_sensitive { "case-sensitive-volume" } else { "volume" };
            arguments.extend(options(&[(option, volume.name.trim())]));
        }
        let preview = self.run_tool(found, "DriveErase.exe", &arguments)?;
        if preview.code != Some(0) || !preview.is("success") || preview.text("confirm").is_empty() {
            return Err(preview.why());
        }
        let listed = preview.last["partitions"].as_array().cloned().unwrap_or_default();
        let seen: Vec<_> = listed.iter().map(|p| (number(&p["offsetBytes"]), number(&p["sizeBytes"]))).collect();
        let shown: Vec<_> = found.disk.partitions.iter().map(|p| (p.start, p.size)).collect();
        if !was_shown(&seen, &shown) {
            return Err(CHANGED.into());
        }
        arguments.extend(options(&[("confirm", preview.text("confirm"))]));
        let done = self.run_tool(found, "DriveErase.exe", &arguments)?;
        if done.code == Some(0) && done.is("success") {
            let ready = format!("The drive is erased and has {} for {}.", size(done.number("containerBytes")), count(volumes.len() as u64, "new volume"));
            return Ok(if done.is("windowsInformed") { ready } else { format!("{ready} Unplug it and plug it in again so that Windows notices.") });
        }
        // Without an answer nobody knows how far it got.
        Err(if done.is("oldContentsGone") || done.last["oldContentsGone"].is_null() {
            format!("Erasing was interrupted. What was on the drive may be gone; erase it again. {}", done.why())
        } else {
            done.why()
        })
    }

    // ------------------------------------------------------------------ checking

    pub(super) fn check(&self, found: &Found, read_files: bool) -> Said {
        let described = self.describe(found, &[]);
        let (_, cancel) = self.drives.board().jobs.get(&found.disk.device).cloned().ok_or("The check ended.")?;
        let show = |change: &dyn Fn(&mut apfs_ipc::drives::Job)| self.drives.set_job(&found.disk.device, change);
        show(&|job| job.can_cancel = true);
        if described.containers.is_empty() {
            return Err("There is no APFS on this drive that could be checked.".into());
        }
        let mut all = Checked::default();
        for container in &described.containers {
            let what = options(&[
                (if found.is_image { "image" } else { "device" }, found.disk.device.as_str()),
                ("offset", &container.start.to_string()),
                ("size", &container.size.to_string()),
            ]);
            let mut progress = |value: &Value| {
                let percent = percent(value);
                let volume = value["volume"].as_str().map(|name| format!(" of '{name}'")).unwrap_or_default();
                let message = match value["stage"].as_str().unwrap_or_default() {
                    "files" => format!("Checking the files and folders{volume}…"),
                    "contents" => format!("Reading the files{volume}…"),
                    "space" => "Checking how the space is used…".into(),
                    _ => "Checking the structure of the drive…".to_string(),
                };
                if !cancel.is_cancelled() {
                    show(&|job| (job.message, job.percent) = (message.clone(), percent));
                }
            };
            let tool = self.drives.tool(drive_check::TOOL, found.is_image)?;
            let checked = drive_check::run(&tool, &what, read_files, self.drives.silence(), &|| cancel.is_cancelled(), &mut progress);
            if cancel.is_cancelled() {
                return Err("The check was stopped.".into());
            }
            let checked = checked.map_err(|error| format!("The check could not be finished. {}", explain(&error)))?;
            show(&|job| {
                job.more += checked.total - checked.findings.len() as u64;
                job.findings.extend(checked.findings.iter().cloned());
            });
            all.items += checked.items;
            all.total += checked.total;
            all.findings.extend(checked.findings);
        }
        Ok(all.summary())
    }

    // ------------------------------------------------------------------ names and limits

    fn mount_of(&self, volume: &str) -> Said<Option<MountedVolumeState>> {
        let mounts = self.engine.mounts(&CancelToken::none()).map_err(|e| e.to_string())?;
        Ok(mounts.into_iter().find(|m| m.volume_id == volume))
    }

    pub(super) fn rename_volume(&self, found: &Found, id: &str, name: &str) -> Said {
        good_name(name)?;
        let name = name.trim();
        let old = found.volume(id)?.0.volume_name.clone();
        if old == name {
            return Ok(format!("The name is still '{name}'."));
        }
        if let Some(mount) = self.writable_mount_of(id)? {
            volumes::set_label(&mount.mount_point, name).map_err(|error| match error.raw_os_error() {
                Some(ERROR_INVALID_NAME) => explain("NameInvalid"),
                _ => format!("'{old}' could not be renamed. {error}"),
            })?;
            self.engine.backend.renamed(&found.content, id, name);
        } else {
            self.change_quietly(found, id, ("rename", name))?;
        }
        let _ = self.engine.discover(&CancelToken::none());
        self.engine.publish_after(Vec::new());
        Ok(format!("'{old}' is now called '{name}'."))
    }

    /// The mount that can make a change itself. A volume that is only read right now is changed like one that
    /// is not mounted, and is read-only again afterwards.
    fn writable_mount_of(&self, id: &str) -> Said<Option<MountedVolumeState>> {
        Ok(self.mount_of(id)?.filter(|mount| mount.access_mode == MountAccessMode::ReadWrite))
    }

    /// For a volume without a writable mount. The volumes of its drive are mounted again as they were.
    fn change_quietly(&self, found: &Found, id: &str, wanted: (&str, &str)) -> Said {
        self.with_quiet_drive(self.find_drive(&found.disk.device)?, |service, found| {
            let (volume, record) = found.volume(id)?;
            service.change_volume(&found, volume, &[wanted, ("volume", &hex(&record.uuid)?)]).map(|_| String::new())
        })
    }

    pub(super) fn limit_volume(&self, found: &Found, id: &str, seen: u64, limit: u64) -> Said {
        let (volume, record) = found.volume(id)?;
        let (container, object) = (volume.catalog_container_uuid.as_deref().unwrap_or_default(), parse_canonical_u64(&record.object_id).unwrap_or(0));
        found.fits(container, limit)?;
        let limit = whole_blocks(limit);
        if limit == seen {
            return Ok("The size limit stays as it is.".into());
        }
        if self.writable_mount_of(id)?.is_some() {
            let done = self.engine.backend.set_live_volume_limit(container, object, seen, limit, &CancelToken::none()).map_err(|e| e.to_string())?;
            if !done.success {
                return Err(explain(&done.code));
            }
        } else {
            self.change_quietly(found, id, ("limit", &limit.to_string()))?;
            let _ = self.engine.discover(&CancelToken::none());
        }
        self.engine.publish_after(Vec::new());
        let name = &volume.volume_name;
        Ok(if limit == 0 { format!("'{name}' may use all free space now.") } else { format!("'{name}' may use {} at most now.", size(limit)) })
    }
}

const ERROR_INVALID_NAME: i32 = 123;

/// What the erasing program is about to delete must be what the person was shown. It reads the table of
/// the drive itself: in the order of the table, and without the partitions inside an extended one. A
/// drive without a table, which Windows shows as one partition from the start, has nothing it could read.
fn was_shown(seen: &[(u64, u64)], shown: &[(u64, u64)]) -> bool {
    matches!(shown, [(0, _)]) || seen.iter().all(|partition| shown.contains(partition)) && (!seen.is_empty() || shown.is_empty())
}

pub(super) fn good_name(name: &str) -> Said<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the volume a name.".into());
    }
    if name.len() > 255 || name.chars().any(|c| c.is_control() || "/:\\\"".contains(c)) {
        return Err(explain("NameInvalid"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::was_shown;

    #[test]
    fn only_a_drive_as_it_was_shown_is_erased() {
        let (a, b, c) = ((4096, 100), (8192, 200), (16384, 300));
        assert!(was_shown(&[a, b], &[a, b]) && was_shown(&[], &[]));
        assert!(was_shown(&[b, a], &[a, b]), "a table in another order than the partitions");
        assert!(was_shown(&[a, b], &[a, b, c]), "a partition inside an extended one");
        assert!(was_shown(&[], &[(0, 500)]) && was_shown(&[c], &[(0, 500)]), "formatted without a table");
        assert!(!was_shown(&[a, c], &[a, b]) && !was_shown(&[a], &[]) && !was_shown(&[], &[a]));
    }
}
