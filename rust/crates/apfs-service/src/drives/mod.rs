//! The drives themselves rather than the files on them: which there are and how they are used,
//! resizing, erasing and checking them, and adding, deleting, naming and limiting volumes. The engine's
//! programs do the work; while one runs on a drive, nothing else touches that drive.

mod work;
pub(crate) mod words;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use apfs_backend::drive_check::SILENCE;
use apfs_backend::CancelToken;
use apfs_ipc::drives::{Container, Drive, DrivesAnswer, DrivesRequest, Job, JobKind, Section, Volume};
use apfs_model::models::{DeviceInventory, MountedVolumeState};
use apfs_model::net::{eq_ignore_case, sha256_hex_lower};
use apfs_model::topology::ApfsContainerRecord;
use apfs_win::disks::{self, Disk};
use apfs_win::tool_location::resolve_packaged_tool;
use serde::Deserialize;

pub use apfs_ipc::drives::{count, read_size, size};

use crate::Service;
use work::good_name;

/// A sentence for the person: how something went, or why it was not done.
pub(crate) type Said<T = String> = Result<T, String>;

/// Disks that do not exist, for tests and pictures: listed in a file, with stand-ins for the
/// engine's programs, so that no real drive is ever involved.
#[derive(Deserialize)]
struct Pretended {
    tools: PathBuf,
    /// How many seconds a program may say nothing.
    silence: u64,
    /// The numbers of the disks Windows is said to run from.
    #[serde(default)]
    windows: Vec<u32>,
    disks: Vec<PretendedDisk>,
}

#[derive(Deserialize)]
struct PretendedDisk {
    #[serde(flatten)]
    disk: Disk,
    /// The image file that shows what is on it.
    content: Option<String>,
}

/// One drive: what Windows says about the disk and what APFS holds on it.
#[derive(Clone)]
struct Found {
    disk: Disk,
    is_image: bool,
    protection: Option<&'static str>,
    /// The device whose volumes are on this drive, as the rest of the service names it.
    content: String,
    inventory: Option<DeviceInventory>,
}

#[derive(Default)]
struct Board {
    version: u64,
    /// The running or the last work of a drive, by its id.
    jobs: HashMap<String, (Job, CancelToken)>,
}

const CHECKING: &str = "Getting ready to check the drive…";
const BUSY: &str = "This drive is being checked or changed. Wait until that is finished.";

pub(crate) struct Drives {
    pretended: Option<PathBuf>,
    board: Mutex<Board>,
    changed: Condvar,
}

/// The first multiple of 4096 at or below `bytes`; sizes on a drive are whole blocks.
fn whole_blocks(bytes: u64) -> u64 {
    bytes & !4095
}

impl Drives {
    pub fn new(pretended: Option<PathBuf>) -> Drives {
        Drives { pretended, board: Mutex::default(), changed: Condvar::new() }
    }

    fn board(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn pretended(&self) -> Option<Pretended> {
        serde_json::from_slice(&std::fs::read(self.pretended.as_ref()?).ok()?).ok()
    }

    fn tool(&self, name: &str, is_image: bool) -> Said<PathBuf> {
        let found = match self.pretended().filter(|_| !is_image) {
            Some(pretended) => Some(pretended.tools.join(name)),
            None => resolve_packaged_tool(name, None).map(PathBuf::from),
        };
        found.ok_or_else(|| "A part of APFS Access is missing. Install it again.".into())
    }

    /// How long a program may say nothing.
    fn silence(&self) -> Duration {
        self.pretended().map_or(SILENCE, |p| Duration::from_secs(p.silence))
    }

    fn set_job(&self, drive: &str, change: impl FnOnce(&mut Job)) {
        let mut board = self.board();
        if let Some((job, _)) = board.jobs.get_mut(drive) {
            change(job);
            if job.log.last() != Some(&job.message) && job.log.len() < 500 {
                job.log.push(job.message.clone());
            }
            board.version += 1;
            self.changed.notify_all();
        }
    }

    /// What is running, for someone who wants to quit: whether it can be stopped, and what it is.
    pub fn running(&self) -> Option<(bool, String)> {
        let board = self.board();
        let mut running = board.jobs.values().filter(|(job, _)| job.is_running).map(|(job, _)| (job.can_cancel, job.message.clone()));
        let first = running.next()?;
        Some(running.fold(first, |all, one| if one.0 { all } else { one }))
    }

    /// Stops every check and waits for changes, which take seconds.
    pub fn end(&self, limit: Duration) {
        let board = self.board();
        board.jobs.values().filter(|(job, _)| job.can_cancel).for_each(|(_, cancel)| cancel.cancel());
        let busy = |board: &mut Board| board.jobs.values().any(|(job, _)| job.is_running);
        drop(self.changed.wait_timeout_while(board, limit, busy));
    }
}

fn container_of(found: &Found, c: &ApfsContainerRecord, mounts: &[MountedVolumeState]) -> Option<Container> {
    let topology = &found.inventory.as_ref()?.topology.as_ref()?.snapshot;
    let store = topology.stores.iter().find(|s| s.container_id == c.id || c.store_ids.contains(&s.id))?;
    let (start, seen) = (store.offset_bytes.max(0) as u64, c.shared_space.as_ref()?);
    let size = seen.total.bytes;
    // A mounted drive is not read again; its mount program knows the present numbers.
    let live = |id: &str| mounts.iter().find(|m| m.volume_id == id).and_then(|m| m.catalog_space.as_ref()).map(|s| &s.volume);
    let mut free = seen.free.bytes;
    for (before, now) in seen.volumes.iter().filter_map(|v| Some((v, live(&v.volume_id)?))) {
        free = (free + before.allocated.bytes).saturating_sub(now.allocated.bytes);
    }
    let volumes = topology.volumes.iter().filter(|v| c.volume_ids.contains(&v.id)).map(|v| {
        let mount = mounts.iter().find(|m| m.volume_id == v.id);
        let space = live(&v.id).or_else(|| seen.volumes.iter().find(|s| s.volume_id == v.id));
        Volume {
            id: v.id.clone(),
            name: v.name.clone(),
            mount_point: mount.map(|m| m.mount_point.clone()),
            used: space.map_or(0, |s| s.allocated.bytes),
            limit: space.and_then(|s| s.quota.as_ref()).map_or(0, |q| q.bytes),
            is_encrypted: v.locked || v.encryption_mode != "none",
            is_case_sensitive: v.case_mode == "sensitive",
            is_system: v.role_raw != 0,
        }
    });
    let volumes: Vec<Volume> = volumes.collect();
    let mut container = Container { uuid: c.uuid.clone(), start, size, free, least: size, whole: size, most: size, volumes };
    if c.fusion {
        return Some(container);
    }
    // The engine needs some room to work with; it knows the exact number only when it has read the drive.
    let used = size.saturating_sub(free);
    let slots = container.volumes.len().saturating_sub(1) as u64 * (512 << 20);
    container.least = whole_blocks(used + (used / 64).clamp(40 << 20, 4 << 30)).max(slots).min(size);
    let sections = found.sections();
    if !sections.is_empty() {
        let next = sections.iter().map(|(at, _)| *at).filter(|at| *at > start).min();
        let end = next.unwrap_or(u64::MAX).min(found.disk.usable_end);
        container.whole = whole_blocks(end.saturating_sub(start)).max(size);
        container.most = container.whole;
    } else if found.is_image && start == 0 {
        // Nothing lies behind it, so the file itself gets larger.
        let room = apfs_win::volumes::free_space(&found.disk.device).unwrap_or(0).saturating_sub(64 << 20);
        container.most = whole_blocks(size + room);
    }
    Some(container)
}

impl Found {
    /// `(start, size)` of the partitions; none when the container is all there is.
    fn sections(&self) -> Vec<(u64, u64)> {
        if !self.is_image {
            return self.disk.partitions.iter().map(|p| (p.start, p.size)).collect();
        }
        let topology = self.inventory.as_ref().and_then(|d| d.topology.as_ref());
        topology.iter().flat_map(|t| &t.snapshot.partitions).map(|p| (p.start_byte.max(0) as u64, p.size_bytes.max(0) as u64)).collect()
    }
}

/// The identity of the drive, of its division and of what is on it.
fn stamp_of(found: &Found, containers: &[Container]) -> String {
    let disk = &found.disk;
    let mut text = format!("{}|{}|{}|{}|{}", disk.device, disk.instance, disk.product, disk.serial, disk.size);
    disk.partitions.iter().for_each(|p| text += &format!("|{}+{}", p.start, p.size));
    for c in containers {
        text += &format!("|{}={}", c.uuid, c.size);
        c.volumes.iter().for_each(|v| text += &format!("|{}={}", v.id, v.name));
    }
    sha256_hex_lower(&text)[..32].to_string()
}

impl Service {
    /// Like the stamp of [`Service::describe`], but the names of the volumes do not count.
    fn identity(&self, found: &Found) -> String {
        let mut containers = self.describe(found, &[]).containers;
        containers.iter_mut().flat_map(|c| &mut c.volumes).for_each(|v| v.name.clear());
        stamp_of(found, &containers)
    }

    /// Every disk Windows knows and every image file, whether they can be changed or not.
    fn find_drives(&self) -> Vec<Found> {
        let inventory = self.engine.last_seen();
        let row = |id: &str| inventory.iter().find(|d| eq_ignore_case(&d.device.device_id, id)).cloned();
        let mut found: Vec<Found> = match self.drives.pretended() {
            Some(pretended) => pretended.disks.into_iter().map(|p| {
                let content = p.content.unwrap_or_else(|| p.disk.device.clone());
                let host = disks::HostDisks { windows: pretended.windows.clone(), ..Default::default() };
                Found { protection: disks::protection(&p.disk, Some(&host)), inventory: row(&content), content, is_image: false, disk: p.disk }
            }).collect(),
            None if !self.engine.options.native_auto_discover_physical_drives => Vec::new(),
            None => {
                let host = disks::host_disks();
                disks::list().into_iter().map(|disk| Found {
                    protection: disks::protection(&disk, host.as_ref()),
                    inventory: row(&disk.device),
                    content: disk.device.clone(),
                    is_image: false,
                    disk,
                }).collect()
            }
        };
        for device in inventory.iter() {
            let id = &device.device.device_id;
            let is_plain = !device.volumes.iter().any(|v| v.registered_image.is_some());
            if is_plain && apfs_model::verify_scope::is_local_image_path(id) && !found.iter().any(|f| eq_ignore_case(&f.content, id)) {
                let size = std::fs::metadata(id).map_or(0, |m| m.len());
                // The last blocks belong to the copy of the partition table.
                let usable_end = size.saturating_sub(24576);
                let disk = Disk { device: id.clone(), size, usable_end, ..Disk::default() };
                found.push(Found { disk, is_image: true, protection: None, content: id.clone(), inventory: Some(device.clone()) });
            }
        }
        found
    }

    fn describe(&self, found: &Found, mounts: &[MountedVolumeState]) -> Drive {
        let disk = &found.disk;
        let topology = found.inventory.as_ref().and_then(|i| i.topology.as_ref());
        let records = topology.map(|t| t.snapshot.containers.as_slice()).unwrap_or_default();
        let containers: Vec<Container> = records.iter().filter_map(|c| container_of(found, c, mounts)).collect();
        let file_name = || Path::new(&disk.device).file_name().map(|n| n.to_string_lossy().into_owned());
        Drive {
            id: disk.device.clone(),
            device: found.content.clone(),
            name: if found.is_image { file_name().unwrap_or_default() } else { disk.name() },
            size: disk.size,
            connection: if found.is_image { "Image file" } else { disk.connection() }.into(),
            serial: disk.serial.clone(),
            map: disk.map.clone(),
            is_external: disk.is_external(),
            is_image: found.is_image,
            protection: found.protection.map(str::to_string),
            stamp: stamp_of(found, &containers),
            partitions: disk.partitions.iter().map(|p| Section { start: p.start, size: p.size, kind: p.kind.clone(), name: p.name.clone() }).collect(),
            job: self.drives.board().jobs.get(&disk.device).map(|(job, _)| job.clone()),
            containers,
        }
    }

    /// Every drive; the ones that must not be changed say why.
    pub fn list_drives(&self) -> Vec<Drive> {
        let mounts = self.engine.mounts(&CancelToken::none()).unwrap_or_default();
        self.find_drives().iter().filter(|f| f.disk.size > 0).map(|f| self.describe(f, &mounts)).collect()
    }

    /// Lets whoever waits for the drives look again.
    pub fn drives_changed(&self) {
        self.drives.board().version += 1;
        self.drives.changed.notify_all();
    }

    /// Waits until some work on a drive has moved on.
    pub fn wait_for_drives(&self, version: u64, limit: Duration) -> u64 {
        let board = self.drives.board();
        let same = |board: &mut Board| board.version == version;
        self.drives.changed.wait_timeout_while(board, limit, same).unwrap_or_else(|p| p.into_inner()).0.version
    }

    /// What stands in the way of quitting: whether it can be stopped, and what it is.
    pub fn drive_work(&self) -> Option<(bool, String)> {
        self.drives.running()
    }

    /// Answers one request of the window or the command line.
    pub fn manage_drives(self: &Arc<Self>, request: DrivesRequest) -> DrivesAnswer {
        let mut snapshots = Vec::new();
        let said = match request {
            DrivesRequest::List => Ok(String::new()),
            DrivesRequest::Check { drive, files } => {
                self.begin(&drive, None, JobKind::Check, CHECKING, move |s, f| s.check(&f, files))
            }
            DrivesRequest::Resize { drive, stamp, container, size } => {
                self.begin(&drive, Some(&stamp), JobKind::Resize, "Changing the size…", move |s, f| s.resize(&f, &container, size))
            }
            DrivesRequest::AddVolume { drive, stamp, container, volume, limit } => good_name(&volume.name).and_then(|()| {
                let text = "Adding the volume…";
                self.begin(&drive, Some(&stamp), JobKind::AddVolume, text, move |s, f| s.add_volume(&f, &container, &volume, limit))
            }),
            DrivesRequest::DeleteVolume { drive, stamp, volume, name } => self.delete_allowed(&drive, &volume, &name).and_then(|()| {
                let text = "Deleting the volume…";
                self.begin(&drive, Some(&stamp), JobKind::DeleteVolume, text, move |s, f| s.delete_volume(&f, &volume))
            }),
            DrivesRequest::AddSnapshot { drive, volume, name } => good_name(&name).and_then(|()| {
                self.begin(&drive, None, JobKind::AddSnapshot, "Taking the snapshot…", move |s, f| s.add_snapshot(&f, &volume, &name))
            }),
            DrivesRequest::DeleteSnapshot { drive, volume, number } => {
                self.begin(&drive, None, JobKind::DeleteSnapshot, "Deleting the snapshot…", move |s, f| s.delete_snapshot(&f, &volume, &number))
            }
            DrivesRequest::Erase { drive, stamp, name, volumes } => self.erase_allowed(&drive, &name, &volumes).and_then(|()| {
                self.begin(&drive, Some(&stamp), JobKind::Erase, "Erasing the drive…", move |s, f| s.erase(&f, &volumes))
            }),
            DrivesRequest::Cancel { drive } => {
                let running = self.drives.board().jobs.get(&drive).filter(|(job, _)| job.is_running && job.can_cancel).map(|(_, cancel)| cancel.clone());
                running.ok_or_else(|| "There is nothing to stop.".to_string()).map(|cancel| {
                    cancel.cancel();
                    self.drives.set_job(&drive, |job| (job.message, job.percent) = ("Stopping the check…".into(), None));
                    String::new()
                })
            }
            DrivesRequest::Dismiss { drive } => {
                let mut board = self.drives.board();
                board.jobs.retain(|id, (job, _)| *id != drive || job.is_running);
                board.version += 1;
                self.drives.changed.notify_all();
                Ok(String::new())
            }
            DrivesRequest::Snapshots { drive, volume } => {
                let read = self.find_drive(&drive).and_then(|f| self.snapshots(&f, &volume));
                read.map(|list| {
                    snapshots = list;
                    String::new()
                })
            }
            DrivesRequest::Rename { drive, volume, name } => self.find_drive(&drive).and_then(|f| self.rename_volume(&f, &volume, &name)),
            DrivesRequest::Limit { drive, volume, seen, limit } => self.find_drive(&drive).and_then(|f| self.limit_volume(&f, &volume, seen, limit)),
        };
        let (success, message) = said.map_or_else(|error| (false, error), |message| (true, message));
        DrivesAnswer { success, message, drives: self.list_drives(), snapshots }
    }

    fn find_drive(&self, id: &str) -> Said<Found> {
        let found = self.find_drives().into_iter().find(|f| f.disk.device == id);
        let found = found.ok_or("The drive is no longer connected. Plug it in again, then retry.")?;
        match found.protection {
            Some(reason) => Err(reason.into()),
            None => Ok(found),
        }
    }

    /// Waits for the work that runs on a drive and says how it ended.
    pub fn wait_for_work(&self, drive: &str) -> Said {
        let mut seen = 0;
        loop {
            let job = self.drives.board().jobs.get(drive).map(|(job, _)| job.clone());
            match job {
                Some(job) if job.is_running => seen = self.wait_for_drives(seen, Duration::from_millis(500)),
                Some(job) if !job.success => return Err(job.message),
                job => return Ok(job.map(|job| job.message).unwrap_or_default()),
            }
        }
    }

    /// Checks the drive with this device like the Drives page does, and waits for the end.
    pub(crate) fn check_now(self: &Arc<Self>, device: &str, cancel: &CancelToken) -> Said<Job> {
        let found = self.find_drives().into_iter().find(|f| eq_ignore_case(&f.content, device));
        let drive = found.ok_or("The drive is no longer connected. Plug it in again, then retry.")?.disk.device;
        self.begin(&drive, None, JobKind::Check, CHECKING, |s, f| s.check(&f, false))?;
        let mut seen = 0;
        loop {
            let job = self.drives.board().jobs.get(&drive).cloned();
            match job {
                Some((job, _)) if !job.is_running => {
                    self.manage_drives(DrivesRequest::Dismiss { drive });
                    return Ok(job);
                }
                Some((_, check)) if cancel.is_cancelled() => check.cancel(),
                Some(_) => {}
                None => return Err("The check ended.".into()),
            }
            seen = self.wait_for_drives(seen, Duration::from_millis(500));
        }
    }

    /// Starts work on a drive in the background, one at a time.
    fn begin(
        self: &Arc<Self>,
        drive: &str,
        stamp: Option<&str>,
        kind: JobKind,
        message: &str,
        work: impl FnOnce(&Service, Found) -> Said + Send + 'static,
    ) -> Said {
        let found = self.find_drive(drive)?;
        if stamp.is_some_and(|stamp| self.describe(&found, &[]).stamp != stamp) {
            return Err("The drive changed in the meantime, so nothing was done. Look at it again, then retry.".into());
        }
        if self.engine.is_stopping() {
            return Err("APFS Access is quitting.".into());
        }
        {
            let mut board = self.drives.board();
            if board.jobs.get(drive).is_some_and(|(job, _)| job.is_running) {
                return Err(BUSY.into());
            }
            let job = Job { kind, is_running: true, message: message.into(), log: vec![message.into()], ..Job::default() };
            board.jobs.insert(drive.to_string(), (job, CancelToken::new()));
            board.version += 1;
            self.drives.changed.notify_all();
        }
        let (service, id) = (self.clone(), drive.to_string());
        crate::spawn("apfs-drive", move || {
            let said = service.with_quiet_drive(found, work);
            service.drives.set_job(&id, |job| {
                (job.is_running, job.can_cancel, job.percent) = (false, false, None);
                (job.success, job.message) = said.map_or_else(|error| (false, error), |message| (true, message));
            });
        })
        .map_err(|error| error.to_string())?;
        Ok(message.into())
    }
}
