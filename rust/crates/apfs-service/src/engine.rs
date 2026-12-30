//! The drives and mounts of this PC. Everything that starts, stops or replaces a mount runs while
//! holding one gate, so a user command, the automatic loop and shutdown never overlap. Looking at
//! drives happens before the automatic loop takes the gate; if a user command arrived meanwhile
//! the loop drops what it saw and looks again next time.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use apfs_backend::native_apfs_backend::NativeApfsBackend;
use apfs_backend::native_apfs_volume_management::require_clear_root;
use apfs_backend::sync::{Gate, GateGuard};
use apfs_backend::{CancelToken, Error, Result};
use apfs_ipc::constants::codes;
use apfs_ipc::messages::ApfsControlTarget;
use apfs_ipc::selected_target;
use apfs_model::credential::SupervisedCredentialSet;
use apfs_model::encrypted::EncryptedImageProfile;
use apfs_model::drive_letters::{FirstFreeMountPolicy, MountPolicy};
use apfs_model::models::{
    DeviceInventory, MountAccessMode, MountRequest, MountResult, MountedVolumeState, NativeWriteSafetyState, UnmountResult,
    VolumeInfo,
};
use apfs_model::net::{eq_ignore_case, to_lower_invariant};
use apfs_model::options::ServiceHostOptions;
use apfs_model::physical_permissions::PhysicalWritePermissions;
use apfs_model::write_gate::{self, WriteGateDecision};
use apfs_model::{admission, capabilities, verify_scope};
use apfs_win::tool_location::resolve_tool;

use crate::encrypted::{self, Images};
use crate::status::{self, StatusBoard};

/// A drive must be missing from this many looks in a row before its volumes are unmounted.
const MISSES_BEFORE_UNMOUNT: u32 = 2;
/// Waking counts as sleep when the clock jumped this much further than the PC was running.
const SLEEP_GAP: Duration = Duration::from_secs(5);

/// Why a command was not carried out: a protocol code and the text for the person.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
}

pub type Outcome<T> = std::result::Result<T, Refusal>;

pub fn refuse<T>(code: &'static str, message: impl Into<String>) -> Outcome<T> {
    Err(Refusal { code, message: message.into() })
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        let code = if error.is_cancelled() { codes::OPERATION_CANCELLED } else { codes::OPERATION_FAILED };
        Refusal { code, message: error.to_string() }
    }
}

impl From<apfs_backend::Cancelled> for Refusal {
    fn from(cancelled: apfs_backend::Cancelled) -> Self {
        Error::from(cancelled).into()
    }
}

impl From<apfs_model::Error> for Refusal {
    fn from(error: apfs_model::Error) -> Self {
        Error::from(error).into()
    }
}

/// How often the drives are really read. Windows tells when one comes or goes, so while nothing happens
/// the last look is good enough, and drives are left alone.
struct Pace {
    /// What was known at the last look: changes Windows told about, and user commands.
    known: (Option<u64>, u64),
    watch_until: Instant,
    last: Instant,
}

impl Pace {
    /// A drive that was just plugged in may take a while to answer.
    const WATCH: Duration = Duration::from_secs(20);
    /// Should Windows ever forget to tell.
    const REST: Duration = Duration::from_secs(120);

    fn start(now: Instant) -> Self {
        Pace { known: (None, 0), watch_until: now + Self::WATCH, last: now }
    }

    /// The look failed: the next one tries again.
    fn again(&mut self) {
        self.known = (None, 0);
    }

    /// Whether this look has to read the drives again.
    fn read_now(&mut self, now: Instant, known: (Option<u64>, u64), restless: bool) -> bool {
        if restless || known.0.is_none() || known != self.known {
            self.watch_until = now + Self::WATCH;
        }
        self.known = known;
        let read = now < self.watch_until || now.duration_since(self.last) >= Self::REST;
        if read {
            self.last = now;
        }
        read
    }
}

struct Retry {
    failures: u32,
    not_before: Instant,
}

/// What the service remembers about volumes until it is restarted; keys are lower-case ids.
#[derive(Default)]
pub(crate) struct Marks {
    /// Ejected by the user: stays unmounted until mounted explicitly or plugged in again.
    pub ejected: HashSet<String>,
    /// Ejected without proof that all writes reached the drive.
    pub unsafe_ejected: HashSet<String>,
    /// A change of access mode stopped halfway.
    pub incomplete: HashSet<String>,
    /// Mounted read-only on request.
    pub read_only: HashSet<String>,
    mounted_once: HashSet<String>,
    misses: HashMap<String, u32>,
    retries: HashMap<String, Retry>,
    /// When a volume was mounted, until that mount ended by itself; and how many of its mounts in a row were short.
    lives: HashMap<String, (Option<Instant>, u32)>,
}

impl Marks {
    /// A mount that lasted this long was a good one.
    const GOOD_LIFE: Duration = Duration::from_secs(30);

    fn mounted(&mut self, id: String, now: Instant) {
        self.lives.entry(id.clone()).or_default().0 = Some(now);
        self.mounted_once.insert(id);
    }

    /// The mount program ended by itself. The volume comes back at once, unless that happens again and again.
    fn mount_ended(&mut self, id: &str, now: Instant) {
        let Some((since, short)) = self.lives.get_mut(id) else { return };
        let Some(since) = since.take() else { return };
        *short = if now.duration_since(since) < Self::GOOD_LIFE { *short + 1 } else { 0 };
        if *short > 1 {
            let pause = Duration::from_secs(1 << (*short - 1).min(4));
            self.retries.insert(id.to_string(), Retry { failures: (*short).min(6), not_before: now + pause });
        }
    }

    /// An explicit command starts over for this volume.
    pub fn clear(&mut self, id: &str) {
        self.ejected.remove(id);
        self.unsafe_ejected.remove(id);
        self.incomplete.remove(id);
        self.retries.remove(id);
    }
}

#[derive(Default)]
struct Seen {
    inventory: Option<Arc<Vec<DeviceInventory>>>,
    generation: i64,
    warnings: Vec<String>,
    compatibility: BTreeSet<String>,
}

/// One volume to mount.
pub(crate) struct Pick {
    pub volume: VolumeInfo,
    pub mode: Option<MountAccessMode>,
}

/// What became of a set of unmounts.
#[derive(Default)]
pub(crate) struct Retired {
    pub results: Vec<(MountedVolumeState, UnmountResult)>,
}

impl Retired {
    pub fn all_safe(&self) -> bool {
        self.results.iter().all(|(_, result)| is_safe(result))
    }

    pub fn first_error(&self) -> Option<&str> {
        self.results.iter().find(|(_, r)| !is_safe(r)).map(|(_, r)| r.error.as_deref().unwrap_or(UNPROVEN_UNMOUNT))
    }
}

pub(crate) const UNPROVEN_UNMOUNT: &str =
    "Unmount did not prove mount removal, host ownership release, and pending durability clearance.";

/// The mount is gone, its writes are on the drive and its mount program let go of the volume.
pub(crate) fn is_safe(result: &UnmountResult) -> bool {
    result.success
        && result.mount_removed
        && result.pending_durability_cleared
        && (result.host_ownership_released || result.container_member_detached)
}

/// `F: (Name)`.
pub(crate) fn label(mount: &MountedVolumeState) -> String {
    match mount.volume_name.as_deref().filter(|name| !name.trim().is_empty()) {
        Some(name) => format!("{} ({name})", mount.mount_point),
        None => mount.mount_point.clone(),
    }
}

fn occupied_letters() -> HashSet<char> {
    let mask = apfs_win::drives::taken_letters();
    (0..26u8).filter(|bit| mask & (1 << bit) != 0).map(|bit| (b'A' + bit) as char).collect()
}

pub(crate) fn key(id: &str) -> String {
    to_lower_invariant(id)
}

/// Volumes of one container share one mount program.
pub(crate) fn same_owner(a: &MountedVolumeState, b: &MountedVolumeState) -> bool {
    a.host_process_id == b.host_process_id
        && a.host_process_creation_time_file_time_utc == b.host_process_creation_time_file_time_utc
}

/// A mounted volume of the same container on the same drive.
fn is_mate(mount: &MountedVolumeState, volume: &VolumeInfo) -> bool {
    admission::same_uuid(mount.catalog_container_uuid.as_deref(), volume.catalog_container_uuid.as_deref())
        && mount.device_id.as_deref().is_some_and(|device| eq_ignore_case(device, &volume.device_id))
}

/// The drive letters that a new mount cannot have.
fn letters_in_use(mounted: &[MountedVolumeState]) -> HashSet<char> {
    let mut used = occupied_letters();
    used.extend(mounted.iter().filter_map(|m| m.mount_point.chars().next()).map(|c| c.to_ascii_uppercase()));
    used
}

/// Read-write, no recovery, nothing waiting, and the mount program says so itself.
pub(crate) fn is_healthy_writable(mount: &MountedVolumeState) -> bool {
    mount.access_mode == MountAccessMode::ReadWrite
        && !mount.recovery_active
        && !has_pending_durability(mount)
        && (mount.runtime_watermarks_known.is_none() || mount.mount_ready)
        && matches!(mount.native_write_safety_state, NativeWriteSafetyState::PilotReadWrite | NativeWriteSafetyState::StableReadWrite)
}

pub(crate) fn has_pending_durability(mount: &MountedVolumeState) -> bool {
    mount.dirty_transaction_count > 0
        || mount.in_flight_mutation_callbacks > 0
        || mount.shutdown_drain_active
        || mount.runtime_mutation_pending
        || mount.runtime_watermarks_known == Some(false)
        || mount.wal_accepted_sequence != mount.wal_apfs_durable_sequence
        || mount.wal_apfs_durable_sequence != mount.wal_cleanup_sequence
}

/// The held gate of one user command.
pub(crate) struct Command<'a>(#[allow(dead_code)] GateGuard<'a>);

pub struct Engine {
    pub(crate) backend: Arc<NativeApfsBackend>,
    pub(crate) options: ServiceHostOptions,
    pub(crate) permissions: PhysicalWritePermissions,
    pub(crate) policy: FirstFreeMountPolicy,
    pub(crate) images: Images,
    pub status: StatusBoard,
    gate: Gate,
    marks: Mutex<Marks>,
    seen: Mutex<Seen>,
    /// Counts user commands, so the automatic loop can tell that one overtook it.
    commands: AtomicU64,
    stopping: AtomicBool,
    clock: Mutex<SleepClock>,
    pace: Mutex<Pace>,
}

impl Engine {
    pub fn new(options: ServiceHostOptions, permissions: PhysicalWritePermissions, policy: FirstFreeMountPolicy) -> Result<Self> {
        let seconds = |value: i32, least: i32| Duration::from_secs(value.clamp(least, 60) as u64);
        let images = Images::new(encrypted::Settings {
            mount_program: resolve_tool(options.native_fs_host_path.as_deref(), "ApfsAccess.FsHost.exe", None),
            journals: options.management_journal_root.clone().filter(|root| !root.trim().is_empty()),
            may_write: options.enable_native_write,
            start_limit: seconds(options.native_host_startup_timeout_seconds, 2),
            stop_limit: seconds(options.native_host_stop_timeout_seconds, 1),
        });
        Ok(Engine {
            images,
            backend: NativeApfsBackend::with_permissions(options.clone(), permissions.clone())?,
            options,
            permissions,
            policy,
            status: StatusBoard::default(),
            gate: Gate::new(),
            marks: Mutex::default(),
            seen: Mutex::default(),
            commands: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            clock: Mutex::new(SleepClock::start()),
            pace: Mutex::new(Pace::start(Instant::now())),
        })
    }

    pub(crate) fn marks(&self) -> MutexGuard<'_, Marks> {
        self.marks.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// The drives as they were last seen, without looking again.
    pub(crate) fn last_seen(&self) -> Arc<Vec<DeviceInventory>> {
        self.seen().inventory.clone().unwrap_or_default()
    }

    /// Why this volume must not be mounted or changed at the moment.
    pub(crate) fn is_held(&self, volume: &VolumeInfo) -> Option<&'static str> {
        self.backend.is_reserved(&volume.device_id).then_some("This drive is being checked or changed. Wait until that is finished.")
    }

    /// Why this volume must not be mounted now. An encrypted volume next to it is read without
    /// noticing changes of the container.
    fn is_kept(&self, volume: &VolumeInfo) -> Option<&'static str> {
        let is_read = || self.images.reads_drive(volume.catalog_container_uuid.as_deref());
        self.is_held(volume).or_else(|| is_read().then_some("An encrypted volume of this drive is open. Eject it first."))
    }

    pub(crate) fn begin_stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.commands.fetch_add(1, Ordering::SeqCst);
    }

    /// Quitting failed: the drives that are left stay usable.
    pub(crate) fn resume(&self) {
        self.stopping.store(false, Ordering::SeqCst);
    }

    /// Waits for the gate on behalf of a user command.
    pub(crate) fn command(&self, cancel: &CancelToken) -> Outcome<Command<'_>> {
        self.commands.fetch_add(1, Ordering::SeqCst);
        let gate = self.gate.acquire(cancel)?;
        if self.is_stopping() {
            return refuse(codes::SERVICE_UNAVAILABLE, "Service shutdown has started.");
        }
        Ok(Command(gate))
    }

    pub(crate) fn gate_within(&self, timeout: Duration) -> Option<Command<'_>> {
        self.gate.acquire_timeout(timeout, &CancelToken::none()).ok().flatten().map(Command)
    }

    /// Whether something happened a moment ago, so that more may follow.
    pub(crate) fn is_watching(&self) -> bool {
        Instant::now() < self.pace.lock().unwrap_or_else(|p| p.into_inner()).watch_until
    }

    /// Looks at every connected drive again.
    pub fn discover(&self, cancel: &CancelToken) -> Result<Arc<Vec<DeviceInventory>>> {
        let mut devices = self.backend.probe_inventory(true, cancel)?;
        devices.retain(|d| d.device.is_connected);
        self.images.show_in(&mut devices);
        let volumes: Vec<VolumeInfo> = devices.iter().flat_map(|d| d.volumes.iter().cloned()).collect();
        self.policy.update_discovery(&volumes);
        let mut seen = self.seen();
        if seen.inventory.as_deref() != Some(&devices) {
            seen.generation += 1;
            seen.inventory = Some(Arc::new(devices));
        }
        Ok(seen.inventory.clone().expect("just stored"))
    }

    pub fn mounts(&self, cancel: &CancelToken) -> Result<Vec<MountedVolumeState>> {
        let mut mounts = self.backend.mount_states(cancel)?;
        mounts.extend(self.images.mounts());
        Ok(mounts)
    }

    /// Unmounts one mount point, whichever kind of mount it is.
    pub(crate) fn unmount(&self, mount_point: &str) -> Result<UnmountResult> {
        match self.images.stop(mount_point) {
            Some(result) => Ok(result),
            None => self.backend.unmount(mount_point, &CancelToken::none()),
        }
    }

    /// The connected drives as clients see them: with the letter each volume prefers.
    pub(crate) fn present(&self, devices: &[DeviceInventory], mounts: &[MountedVolumeState]) -> Vec<DeviceInventory> {
        let mut devices = devices.to_vec();
        for volume in devices.iter_mut().flat_map(|d| d.volumes.iter_mut()) {
            let mounted = mounts.iter().find(|m| eq_ignore_case(&m.volume_id, &volume.volume_id));
            let letter = mounted.filter(|m| m.mount_point.len() <= 3).and_then(|m| m.mount_point.chars().next());
            volume.drive_letter_preference = self.policy.get_cached_drive_letter_preference(volume, letter);
        }
        devices
    }

    pub(crate) fn publish(&self, mounts: &[MountedVolumeState], error: Option<String>) {
        let (inventory, generation, warnings, compatibility) = {
            let mut seen = self.seen();
            seen.compatibility.retain(|note| {
                mounts.iter().filter_map(|m| m.volume_name.as_deref()).any(|name| note.contains(&format!("'{name}'")))
            });
            (seen.inventory.clone(), seen.generation, seen.warnings.clone(), seen.compatibility.iter().cloned().collect())
        };
        let mut status = status::build(
            mounts,
            status::Context {
                error,
                warnings,
                compatibility,
                inventory: inventory.map(|devices| self.present(&devices, mounts)),
                generation,
                recovery_policy: self.options.native_write_recovery_policy.clone(),
                journal_root_ready: self.journal_root_ready(),
            },
        );
        let marks = self.marks();
        for mount in status.mounted_volumes.iter_mut().flatten() {
            mount.read_only_by_choice = mount.access_mode == MountAccessMode::ReadOnly && marks.read_only.contains(&key(&mount.volume_id));
        }
        drop(marks);
        self.status.publish(status);
    }

    /// Publishes after a command, with `warnings` added to what the last look reported.
    pub(crate) fn publish_after(&self, warnings: Vec<String>) {
        {
            let mut seen = self.seen();
            for warning in warnings {
                if !seen.warnings.contains(&warning) {
                    seen.warnings.push(warning);
                }
            }
        }
        match self.mounts(&CancelToken::none()) {
            Ok(mounts) => self.publish(&mounts, None),
            Err(error) => self.publish(&[], Some(error.to_string())),
        }
    }

    pub(crate) fn journal_root_ready(&self) -> bool {
        require_clear_root(self.options.management_journal_root.as_deref()).is_ok()
    }

    pub(crate) fn write_gate(&self, volume: &VolumeInfo) -> WriteGateDecision {
        let (options, volume) = self.permissions.resolve(&self.options, volume);
        write_gate::evaluate_for_volume(&options, &volume)
    }

    // ------------------------------------------------------------------ unmounting

    /// Unmounts the given volumes one after the other. A started unmount always runs to its end.
    pub(crate) fn retire(&self, mounts: Vec<MountedVolumeState>) -> Retired {
        let mut retired = Retired::default();
        for mount in mounts {
            let result = self
                .unmount(&mount.mount_point)
                .unwrap_or_else(|error| UnmountResult::new(false, mount.mount_point.clone(), Some(error.to_string())));
            retired.results.push((mount, result));
        }
        // A member that left a still-running program is only proven gone once that program ended
        // or keeps serving someone else.
        let last_released = retired.results.iter().rev().find(|(_, r)| r.host_ownership_released).map(|(m, _)| m.clone());
        if let Some(last) = last_released {
            for (mount, result) in &mut retired.results {
                if result.container_member_detached && same_owner(mount, &last) {
                    result.host_ownership_released = true;
                }
            }
        }
        retired
    }

    // ------------------------------------------------------------------ mounting

    /// Mounts the picked volumes, one mount program per container. `Ok` holds the mount result of
    /// each volume in the same order; a failure is the text to show.
    pub(crate) fn mount_picks(&self, picks: &[Pick], cancel: &CancelToken) -> Result<Vec<std::result::Result<MountResult, String>>> {
        let mounted = self.mounts(cancel)?;
        let mut used = letters_in_use(&mounted);

        struct Plan {
            index: usize,
            request: MountRequest,
            wanted_write: bool,
            gate: WriteGateDecision,
        }
        let root_ready = self.journal_root_ready();
        let mut outcomes: Vec<std::result::Result<MountResult, String>> = Vec::new();
        let mut plans = Vec::new();
        for (index, pick) in picks.iter().enumerate() {
            let volume = &pick.volume;
            outcomes.push(Err("Unknown error".into()));
            if let Some(reason) = self.is_kept(volume) {
                outcomes[index] = Err(reason.into());
                continue;
            }
            let letter = match self.policy.select_drive_letter(volume, &used) {
                Ok(letter) => letter,
                Err(error) => {
                    outcomes[index] = Err(error.to_string());
                    continue;
                }
            };
            used.insert(letter);
            let mut gate = self.write_gate(volume);
            let remembered = self.marks().read_only.contains(&key(&volume.volume_id)).then_some(MountAccessMode::ReadOnly);
            let wanted_write = match pick.mode.or(remembered) {
                Some(mode) => mode == MountAccessMode::ReadWrite,
                None => true,
            };
            if wanted_write && gate.allow_write && !root_ready && verify_scope::is_local_image_path(&volume.device_id) {
                gate.allow_write = false;
                gate.reason = Some("ManagementJournalRootUninspectedOrPending".into());
            }
            let access_mode =
                if wanted_write && gate.allow_write { MountAccessMode::ReadWrite } else { MountAccessMode::ReadOnly };
            let request = MountRequest { volume_id: volume.volume_id.clone(), drive_letter: letter, access_mode };
            plans.push(Plan { index, request, wanted_write, gate });
        }

        let requests: Vec<MountRequest> = plans.iter().map(|p| p.request.clone()).collect();
        let results = if requests.is_empty() { Vec::new() } else { self.backend.mount_volumes(&requests, cancel)? };
        for (plan, mut result) in plans.into_iter().zip(results) {
            let volume = &picks[plan.index].volume;
            let name = &volume.volume_name;
            let asked_write = plan.request.access_mode == MountAccessMode::ReadWrite;
            let mut note = (!asked_write && self.options.enable_native_write && plan.wanted_write).then(|| {
                let reason = plan.gate.reason.as_deref().unwrap_or("n/a");
                format!("Write gate is active but '{name}' mounted read-only (gate={}, reason={reason}).", plan.gate.gate_state)
            });
            let describe = |r: &MountResult| {
                let gate = r.safety_gate_state.as_deref().unwrap_or("unknown");
                format!("gate={gate}, code={}", r.diagnostic_code.as_deref().unwrap_or("n/a"))
            };
            if !result.success && asked_write && eq_ignore_case(&self.options.read_write_mode, "RwWithRoFallback") {
                let failure = result.error.take();
                let request = MountRequest { access_mode: MountAccessMode::ReadOnly, ..plan.request.clone() };
                result = self.backend.mount(&request, cancel)?;
                if result.success {
                    let detail = failure.filter(|f| !f.trim().is_empty()).map(|f| format!(" detail={f}")).unwrap_or_default();
                    note = Some(format!("Write request for '{name}' fell back to read-only ({}{detail}).", describe(&result)));
                } else {
                    result.error = result.error.or(failure);
                }
            } else if result.success && asked_write && result.effective_access_mode != MountAccessMode::ReadWrite {
                note = Some(format!("Write request for '{name}' stayed read-only ({}).", describe(&result)));
            }
            let id = key(&volume.volume_id);
            let mut seen = self.seen();
            seen.compatibility.retain(|w| !w.starts_with("Write ") || !w.contains(&format!("'{name}'")));
            seen.compatibility.extend(note);
            if let Some(code) = result.diagnostic_code.as_deref().filter(|c| result.success && !c.trim().is_empty()) {
                if result.effective_access_mode != MountAccessMode::ReadWrite || !result.write_enabled {
                    seen.warnings.push(format!("Mounted '{name}' with diagnostic '{code}'."));
                }
            }
            drop(seen);
            let mut marks = self.marks();
            outcomes[plan.index] = if result.success {
                marks.clear(&id);
                marks.misses.remove(&id);
                marks.mounted(id, Instant::now());
                Ok(result)
            } else {
                Err(result.error.unwrap_or_else(|| "Unknown error".into()))
            };
        }
        Ok(outcomes)
    }

    /// Whether the mount program of the container can take this volume while the others stay mounted.
    fn can_join(&self, volume: &VolumeInfo, mode: MountAccessMode, mounts: &[MountedVolumeState]) -> bool {
        // A copy of the drive, which has the same container, is refused where it is mounted.
        if !mounts.iter().any(|m| is_mate(m, volume)) {
            return true;
        }
        let write = mode == MountAccessMode::ReadWrite && self.write_gate(volume).allow_write;
        let letter = self.policy.select_drive_letter(volume, &letters_in_use(mounts));
        letter.map_or(true, |letter| self.backend.can_join(volume, letter, write))
    }

    /// Replaces the mounts of every volume that shares a mount program with `changing`, giving
    /// that volume a new access mode and the others the mode they had. When it is not mounted yet,
    /// it joins the mounted volumes of its container.
    fn remount(&self, mounted: &[MountedVolumeState], changing: &VolumeInfo, mode: MountAccessMode, devices: &[DeviceInventory], cancel: &CancelToken) -> Outcome<()> {
        let current = mounted.iter().find(|m| eq_ignore_case(&m.volume_id, &changing.volume_id));
        let Some(mate) = current.or_else(|| mounted.iter().find(|m| is_mate(m, changing))) else { return Ok(()) };
        let group: Vec<MountedVolumeState> = mounted.iter().filter(|m| same_owner(m, mate)).cloned().collect();
        let mut picks: Vec<Pick> = group
            .iter()
            .filter_map(|m| {
                let volume = devices.iter().flat_map(|d| &d.volumes).find(|v| eq_ignore_case(&v.volume_id, &m.volume_id))?;
                let same = eq_ignore_case(&m.volume_id, &changing.volume_id);
                Some(Pick { volume: volume.clone(), mode: Some(if same { mode } else { m.access_mode }) })
            })
            .collect();
        if picks.len() != group.len() {
            return refuse(codes::AMBIGUOUS_TARGET, "Selected identity or topology changed; mutation was not attempted.");
        }
        if current.is_none() {
            // Nobody asked for the others to be unmounted, so files that are open there come first.
            for mount in &group {
                let users = self.programs_staying(mount).map_err(|message| Refusal { code: codes::OPERATION_FAILED, message })?;
                if !users.is_empty() {
                    let (name, users) = (&changing.volume_name, users.join(", "));
                    let text = format!("{} is in use by {users}. It has to be unmounted for a moment before '{name}' can be mounted. Close the files, then try again.", label(mount));
                    return refuse(codes::OPERATION_CONFLICT, text);
                }
            }
            picks.push(Pick { volume: changing.clone(), mode: Some(mode) });
        }
        self.marks().incomplete.extend(group.iter().map(|m| key(&m.volume_id)));
        let retired = self.retire(group.clone());
        if !retired.all_safe() {
            let error = retired.first_error().unwrap_or(UNPROVEN_UNMOUNT).to_string();
            return refuse(codes::UNSAFE_OWNERSHIP, error);
        }
        // From here on the volumes are unmounted, so the new mounts are not cancelled halfway.
        cancel.check().ok();
        let outcomes = self.mount_picks(&picks, &CancelToken::none())?;
        let failed: Vec<(String, &Pick)> = outcomes.into_iter().zip(&picks).filter_map(|(outcome, pick)| Some((outcome.err()?, pick))).collect();
        let Some((error, pick)) = failed.first() else { return Ok(()) };
        // What was mounted before is mounted again the way it was.
        let before = failed.iter().filter_map(|(_, pick)| {
            let mount = group.iter().find(|m| eq_ignore_case(&m.volume_id, &pick.volume.volume_id))?;
            Some(Pick { volume: pick.volume.clone(), mode: Some(mount.access_mode) })
        });
        self.mount_picks(&before.collect::<Vec<_>>(), &CancelToken::none())?;
        refuse(codes::OPERATION_FAILED, format!("Mount failed for '{}': {error}", pick.volume.volume_name))
    }

    /// The programs that have files open for longer; many only glance at one.
    pub(crate) fn programs_staying(&self, mount: &MountedVolumeState) -> std::result::Result<Vec<String>, String> {
        let clock = Instant::now();
        loop {
            let users = self.programs_using(mount)?;
            if users.is_empty() || clock.elapsed() > Duration::from_secs(1) {
                return Ok(users);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The programs that have files open on a mounted volume. The mount program knows them.
    fn programs_using(&self, mount: &MountedVolumeState) -> std::result::Result<Vec<String>, String> {
        let answer = if let Some(answer) = self.images.open_programs(&mount.mount_point) {
            answer.lines().nth(1).unwrap_or_default().into()
        } else {
            let (Some(container), Some(object)) = (mount.catalog_container_uuid.as_deref(), mount.catalog_volume_object_id) else {
                return Ok(Vec::new());
            };
            let answer = self.backend.open_programs(container, object, &CancelToken::none()).map_err(|e| e.to_string())?;
            if !answer.success {
                // A mount that is already going away has nothing open.
                return if answer.code == "ControlOwnerRefused" { Ok(Vec::new()) } else { Err(crate::drives::words::explain(&answer.code)) };
            }
            answer.answer
        };
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap_or_default();
        let ids = |name: &str| -> Vec<u32> { answer[name].as_array().into_iter().flatten().filter_map(|id| id.as_u64()?.try_into().ok()).collect() };
        Ok(apfs_win::volumes::program_names(&ids("processIds"), &ids("writerIds")))
    }

    /// Mounts one volume in the given mode, or changes the mode of its existing mount. Other
    /// automatically mounted volumes of the same container come along when none is mounted yet.
    pub(crate) fn mount_volume(&self, target: &ApfsControlTarget, mode: MountAccessMode, cancel: &CancelToken) -> Outcome<String> {
        let _command = self.command(cancel)?;
        let devices = self.discover(cancel)?;
        let (_, volume) = self.resolve(&devices, target)?;
        let read_only = mode == MountAccessMode::ReadOnly;
        if !capabilities::allows_mount(volume, read_only) {
            return refuse(codes::INVALID_ARGUMENTS, capabilities::refusal(volume, Some(mode)));
        }
        let id = key(&volume.volume_id);
        let mounts = self.mounts(cancel)?;
        let previous = {
            let mut marks = self.marks();
            marks.clear(&id);
            let previous = marks.read_only.contains(&id);
            if read_only { marks.read_only.insert(id.clone()) } else { marks.read_only.remove(&id) };
            previous
        };
        let result = match mounts.iter().find(|m| eq_ignore_case(&m.volume_id, &volume.volume_id)) {
            Some(mount) if mount.access_mode == mode && (read_only || is_healthy_writable(mount)) => Ok(()),
            Some(_) => self.remount(&mounts, volume, mode, &devices, cancel),
            None => {
                let mut picks = vec![Pick { volume: volume.clone(), mode: Some(mode) }];
                let container = volume.catalog_container_uuid.as_deref();
                let active = mounts.iter().any(|m| admission::same_uuid(m.catalog_container_uuid.as_deref(), container));
                let joins = !active || self.can_join(volume, mode, &mounts);
                if !active && self.options.auto_mount_enabled {
                    let siblings = devices.iter().flat_map(|d| &d.volumes).filter(|v| {
                        v.volume_id != volume.volume_id
                            && admission::same_uuid(v.catalog_container_uuid.as_deref(), container)
                            && self.auto_mount_refusal(v).is_none()
                            && !self.marks().ejected.contains(&key(&v.volume_id))
                    });
                    picks.extend(siblings.map(|v| Pick { volume: v.clone(), mode: None }));
                }
                if joins {
                    let mut outcomes = self.mount_picks(&picks, cancel)?;
                    outcomes.remove(0).map(|_| ()).map_err(|message| Refusal { code: codes::OPERATION_FAILED, message })
                } else {
                    self.remount(&mounts, volume, mode, &devices, cancel)
                }
            }
        };
        if result.is_err() && !previous {
            self.marks().read_only.remove(&id);
        }
        self.publish_after(Vec::new());
        result.map(|()| format!("APFS volume '{}' is mounted.", target.volume_id))
    }

    /// Mounts the listed members of one container together. Nothing of the container may be mounted.
    pub(crate) fn mount_container(&self, target: &ApfsControlTarget, members: &[VolumeInfo], mode: MountAccessMode, cancel: &CancelToken) -> Outcome<()> {
        let _command = self.command(cancel)?;
        let devices = self.discover(cancel)?;
        let current: Vec<&VolumeInfo> = members
            .iter()
            .filter_map(|m| {
                devices.iter().flat_map(|d| &d.volumes).find(|v| {
                    v.volume_id == m.volume_id && v.device_id == m.device_id && v.recovery_identity == m.recovery_identity
                })
            })
            .collect();
        if current.len() != members.len() {
            return refuse(codes::AMBIGUOUS_TARGET, "Container membership or volume identity changed; refresh and retry.");
        }
        let mounts = self.mounts(cancel)?;
        if mounts.iter().any(|m| admission::same_uuid(m.catalog_container_uuid.as_deref(), target.container_uuid.as_deref())) {
            return refuse(codes::OPERATION_FAILED, "Container members are still mounted after the reset; refresh and retry.");
        }
        {
            let mut marks = self.marks();
            for member in members {
                let id = key(&member.volume_id);
                marks.clear(&id);
                if mode == MountAccessMode::ReadOnly { marks.read_only.insert(id) } else { marks.read_only.remove(&id) };
            }
        }
        let picks: Vec<Pick> = current.into_iter().map(|v| Pick { volume: v.clone(), mode: Some(mode) }).collect();
        let outcomes = self.mount_picks(&picks, cancel);
        self.publish_after(Vec::new());
        let failures: Vec<String> = outcomes?
            .into_iter()
            .zip(&picks)
            .filter_map(|(outcome, pick)| Some(format!("{} ({})", pick.volume.volume_name, outcome.err()?)))
            .collect();
        if failures.is_empty() {
            return Ok(());
        }
        refuse(
            codes::OPERATION_FAILED,
            format!("Container mount did not install every requested member: {}", failures.join(", ")),
        )
    }

    /// The one connected volume a command names.
    pub(crate) fn resolve<'d>(&self, devices: &'d [DeviceInventory], target: &ApfsControlTarget) -> Outcome<(&'d DeviceInventory, &'d VolumeInfo)> {
        if target.device_id.trim().is_empty() || target.volume_id.trim().is_empty() {
            return refuse(codes::MISSING_VOLUME, "A non-empty DeviceId and VolumeId are required.");
        }
        let Some(device) = devices.iter().find(|d| eq_ignore_case(&d.device.device_id, &target.device_id)) else {
            return refuse(codes::MISSING_VOLUME, format!("Device '{}' is not connected.", target.device_id));
        };
        let mut rows = device.volumes.iter().filter(|v| eq_ignore_case(&v.volume_id, &target.volume_id));
        let (Some(volume), None) = (rows.next(), rows.next()) else {
            let text = format!("Volume '{}' is not uniquely associated with device '{}'.", target.volume_id, target.device_id);
            return refuse(codes::AMBIGUOUS_TARGET, text);
        };
        if let Some(reason) = self.is_held(volume) {
            return refuse(codes::OPERATION_CONFLICT, reason);
        }
        if !selected_target::matches(devices, target)? {
            return refuse(
                codes::AMBIGUOUS_TARGET,
                "Selected identity or topology observation is stale, conflicting or unavailable; mutation was not attempted.",
            );
        }
        Ok((device, volume))
    }

    /// Unlocks a registered encrypted image or volume of a drive on a drive letter.
    pub(crate) fn unlock_image(&self, target: &ApfsControlTarget, profile: &EncryptedImageProfile, passwords: &mut SupervisedCredentialSet, cancel: &CancelToken) -> Outcome<()> {
        let _command = self.command(cancel)?;
        let devices = self.discover(cancel)?;
        let (_, volume) = self.resolve(&devices, target)?;
        let id = key(&volume.volume_id);
        let mounts = self.mounts(cancel)?;
        if self.marks().unsafe_ejected.contains(&id) || mounts.iter().any(|m| eq_ignore_case(&m.volume_id, &volume.volume_id)) {
            return refuse(codes::OPERATION_FAILED, "The image is in use or was not locked safely.");
        }
        let is_beside = |m: &MountedVolumeState| admission::same_uuid(m.catalog_container_uuid.as_deref(), Some(&profile.container_uuid));
        if profile.is_drive() && self.backend.mount_states(cancel)?.iter().any(is_beside) {
            return refuse(codes::OPERATION_CONFLICT, "Eject the other volumes of this drive first. An encrypted volume can only be read while nothing else on it changes.");
        }
        let letter = self.policy.select_drive_letter(volume, &occupied_letters())?;
        self.marks().clear(&id);
        self.images.unlock(profile, letter, passwords, cancel)?;
        Ok(())
    }

    // ------------------------------------------------------------------ the automatic loop

    /// Why this volume is never mounted without being asked for; an empty text means silently.
    fn auto_mount_refusal(&self, volume: &VolumeInfo) -> Option<String> {
        let name = &volume.volume_name;
        if volume.is_encrypted && self.options.skip_encrypted_volumes {
            Some(format!("Skipped encrypted volume '{name}'."))
        } else if !volume.supports_explorer_mount {
            Some(format!("Volume '{name}' cannot be mounted in Explorer."))
        } else if !capabilities::allows_mount(volume, false) {
            Some(capabilities::refusal(volume, None))
        } else if !self.policy.should_auto_mount(volume) {
            Some(String::new())
        } else {
            None
        }
    }

    /// One look at the drives: unmounts what was pulled out and mounts what was plugged in.
    pub fn poll(&self, cancel: &CancelToken) -> Result<()> {
        let commands = self.commands.load(Ordering::SeqCst);
        let slept = self.clock.lock().unwrap_or_else(|p| p.into_inner()).slept_within(self.options.wake_grace_seconds);
        let restless = slept || {
            let marks = self.marks();
            !marks.misses.is_empty() || !marks.retries.is_empty()
        };
        let known = (apfs_win::disk_events::changes(), commands + self.backend.renamings.load(Ordering::SeqCst));
        let pace = || self.pace.lock().unwrap_or_else(|p| p.into_inner());
        let read = pace().read_now(Instant::now(), known, restless);
        let devices = if read { self.discover(cancel).inspect_err(|_| pace().again())? } else { self.last_seen() };
        let _gate = self.gate.acquire(cancel)?;
        if self.commands.load(Ordering::SeqCst) != commands || self.is_stopping() {
            return Ok(());
        }
        let mut warnings = Vec::new();
        self.unmount_missing(&devices, slept, &mut warnings, cancel)?;
        self.enforce_ejects(&mut warnings, cancel)?;
        let mounts = self.mounts(cancel)?;
        let picks = if self.options.auto_mount_enabled { self.choose(&devices, &mounts, &mut warnings) } else { Vec::new() };
        self.seen().warnings.clear();
        if !picks.is_empty() {
            for (outcome, pick) in self.mount_picks(&picks, cancel)?.into_iter().zip(&picks) {
                let Err(error) = outcome else { continue };
                let mut marks = self.marks();
                let retry = marks
                    .retries
                    .entry(key(&pick.volume.volume_id))
                    .or_insert(Retry { failures: 0, not_before: Instant::now() });
                retry.failures = (retry.failures + 1).min(6);
                retry.not_before = Instant::now() + Duration::from_secs(1 << (retry.failures - 1).min(5));
                warnings.push(format!("Mount failed for '{}': {error}", pick.volume.volume_name));
            }
        }
        self.publish_after(warnings);
        Ok(())
    }

    fn unmount_missing(&self, devices: &[DeviceInventory], waking: bool, warnings: &mut Vec<String>, cancel: &CancelToken) -> Result<()> {
        let present: HashSet<String> = devices.iter().flat_map(|d| &d.volumes).map(|v| key(&v.volume_id)).collect();
        let mounts = self.mounts(cancel)?;
        let mut gone = Vec::new();
        {
            let mut marks = self.marks();
            marks.misses.retain(|id, _| !present.contains(id));
            // Unplugging ends an eject: the volume mounts again when it comes back.
            let connected = |id: &String| present.contains(id);
            marks.ejected.retain(connected);
            marks.retries.retain(|id, _| present.contains(id));
            marks.lives.retain(|id, _| present.contains(id));
            for mount in mounts.into_iter().filter(|m| !present.contains(&key(&m.volume_id))) {
                if waking {
                    warnings.push(format!("APFS drive '{}' is reconnecting after sleep.", label(&mount)));
                    continue;
                }
                let misses = marks.misses.entry(key(&mount.volume_id)).or_insert(0);
                *misses += 1;
                if *misses >= MISSES_BEFORE_UNMOUNT {
                    gone.push(mount);
                } else {
                    warnings.push(format!(
                        "APFS drive '{}' was not seen in this scan; waiting for another scan before unmounting.",
                        label(&mount)
                    ));
                }
            }
        }
        for (mount, result) in self.retire(gone).results {
            let mut marks = self.marks();
            marks.misses.remove(&key(&mount.volume_id));
            if !result.success {
                let error = result.error.as_deref().unwrap_or("Unknown error");
                warnings.push(format!("Stale unmount failed for '{}': {error}", mount.mount_point));
            } else if !result.pending_durability_cleared {
                marks.unsafe_ejected.insert(key(&mount.volume_id));
            }
        }
        Ok(())
    }

    /// A volume the user ejected must not be mounted, however it got there.
    fn enforce_ejects(&self, warnings: &mut Vec<String>, cancel: &CancelToken) -> Result<()> {
        let mut mounts = self.mounts(cancel)?;
        {
            let marks = self.marks();
            mounts.retain(|m| marks.ejected.contains(&key(&m.volume_id)));
        }
        for (mount, result) in self.retire(mounts).results {
            let name = mount.volume_name.clone().unwrap_or_else(|| mount.volume_id.clone());
            warnings.push(if is_safe(&result) {
                format!("'{name}' was mounted despite explicit eject suppression and was unmounted to honor it.")
            } else {
                let error = result.error.as_deref().unwrap_or("no terminal proof");
                format!("Suppressed mount '{}' resisted release: {error}.", label(&mount))
            });
        }
        Ok(())
    }

    fn choose(&self, devices: &[DeviceInventory], mounts: &[MountedVolumeState], warnings: &mut Vec<String>) -> Vec<Pick> {
        let mut picks = Vec::new();
        let mut marks = self.marks();
        let mut volumes: Vec<&VolumeInfo> = devices.iter().filter(|d| admission::validate(d)).flat_map(|d| &d.volumes).collect();
        volumes.sort_by_cached_key(|v| to_lower_invariant(&v.volume_name));
        for volume in volumes {
            let (id, name) = (key(&volume.volume_id), &volume.volume_name);
            if volume.registered_image.is_some() || self.is_kept(volume).is_some() || mounts.iter().any(|m| eq_ignore_case(&m.volume_id, &volume.volume_id)) {
                continue;
            }
            if let Some(refusal) = self.auto_mount_refusal(volume) {
                warnings.extend(Some(refusal).filter(|text| !text.is_empty()));
                continue;
            }
            marks.mount_ended(&id, Instant::now());
            let wait = marks.retries.get(&id).map(|r| r.not_before.saturating_duration_since(Instant::now()));
            let held = if marks.incomplete.contains(&id) {
                Some(format!("'{name}' remains unmounted after an incomplete container access mode transition; use Mount or Restore Full Access to retry."))
            } else if marks.unsafe_ejected.contains(&id) {
                Some(format!("'{name}' remains unmounted after an unsafe host stop; use Restore Full Access to recover it before mounting it again."))
            } else if marks.ejected.contains(&id) {
                Some(format!("'{name}' is safely ejected; use Mount to mount it again."))
            } else if marks.mounted_once.contains(&id) && !self.options.native_auto_remount_on_reconnect {
                Some(format!("Auto-remount disabled for '{name}' after prior disconnect."))
            } else {
                wait.filter(|wait| !wait.is_zero()).map(|wait| {
                    format!(
                        "Automatic mount retry for '{}' is paused for {}s after a failed startup; use Mount or Restore Full Access to retry now.",
                        volume.volume_id,
                        wait.as_secs_f64().ceil() as u64
                    )
                })
            };
            match held {
                Some(warning) => warnings.push(warning),
                None => picks.push(Pick { volume: volume.clone(), mode: None }),
            }
        }
        picks
    }
}

/// Notices that the PC slept: the wall clock moved on while the running-time clock stood still.
struct SleepClock {
    wall: std::time::SystemTime,
    awake: u64,
    woke: Option<Instant>,
}

impl SleepClock {
    fn awake_ticks() -> u64 {
        let mut ticks = 0;
        // SAFETY: the pointer is valid for the call.
        unsafe { windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime(&mut ticks) };
        ticks
    }

    fn start() -> Self {
        SleepClock { wall: std::time::SystemTime::now(), awake: Self::awake_ticks(), woke: None }
    }

    fn slept_within(&mut self, grace_seconds: i32) -> bool {
        let (wall, awake) = (std::time::SystemTime::now(), Self::awake_ticks());
        let passed = wall.duration_since(self.wall).unwrap_or_default();
        let running = Duration::from_nanos(awake.saturating_sub(self.awake).saturating_mul(100));
        if passed.saturating_sub(running) >= SLEEP_GAP {
            self.woke = Some(Instant::now());
        }
        (self.wall, self.awake) = (wall, awake);
        let grace = Duration::from_secs(grace_seconds.clamp(0, 300) as u64);
        self.woke.is_some_and(|woke| woke.elapsed() < grace)
    }
}

#[cfg(test)]
mod pace_tests {
    use super::*;

    #[test]
    fn a_volume_whose_mount_ended_by_itself_comes_back_but_not_nonstop() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let pause = |marks: &Marks, now| marks.retries.get("v").map_or(0, |r| r.not_before.saturating_duration_since(now).as_secs());
        let mut marks = Marks::default();
        marks.mount_ended("v", at(0));
        marks.mounted("v".into(), at(0));
        marks.mount_ended("v", at(3));
        assert_eq!(pause(&marks, at(3)), 0, "the first time at once");
        for (now, wait) in [(10, 2), (20, 4), (30, 8), (40, 16), (60, 16)] {
            marks.clear("v");
            marks.mounted("v".into(), at(now));
            marks.mount_ended("v", at(now + 1));
            marks.mount_ended("v", at(now + 2));
            assert_eq!(pause(&marks, at(now + 1)), wait, "counted once");
        }
        marks.clear("v");
        marks.mounted("v".into(), at(100));
        marks.mount_ended("v", at(200));
        assert_eq!(pause(&marks, at(200)), 0, "a long mount starts over");
    }

    #[test]
    fn drives_are_read_when_something_happened_and_left_alone_otherwise() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut pace = Pace::start(start);
        assert!(pace.read_now(at(0), (Some(0), 0), false));
        assert!(pace.read_now(at(18), (Some(0), 0), false));
        assert!(!pace.read_now(at(22), (Some(0), 0), false), "nothing happens");
        assert!(!pace.read_now(at(136), (Some(0), 0), false));
        assert!(pace.read_now(at(138), (Some(0), 0), false), "the safety net");
        assert!(!pace.read_now(at(140), (Some(0), 0), false));
        assert!(pace.read_now(at(142), (Some(1), 0), false), "a drive came or went");
        assert!(pace.read_now(at(160), (Some(1), 0), false), "it may need time to answer");
        assert!(!pace.read_now(at(164), (Some(1), 0), false));
        assert!(pace.read_now(at(166), (Some(1), 1), false), "the user did something");
        assert!(!pace.read_now(at(188), (Some(1), 1), false));
        assert!(pace.read_now(at(190), (Some(1), 1), true), "a drive is missing or did not mount");
        assert!(!pace.read_now(at(212), (Some(1), 1), false));
        pace.again();
        assert!(pace.read_now(at(214), (Some(1), 1), false), "the last look failed");
        assert!(pace.read_now(at(500), (None, 1), false) && pace.read_now(at(502), (None, 1), false), "Windows does not tell");
    }
}
