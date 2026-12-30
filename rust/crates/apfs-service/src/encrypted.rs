//! Encrypted images and volumes of drives the user registered: unlocking, locking and changing the
//! password. A drive is only ever read; an image can be changed as well. Each unlocked one has a
//! mount program of its own that gets the password through a private pipe; a password is never
//! stored, logged or passed as an argument. A registration lasts until the service ends.

use std::collections::HashMap;
use std::os::windows::io::{AsHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use apfs_backend::apfs_device_layout as layout;
use apfs_backend::{CancelToken, Error, Result};
use apfs_json::{ReadOptions, Value};
use apfs_model::credential::{CancellationToken, SupervisedCredentialSet};
use apfs_model::encrypted::{EncryptedImageProfile as Profile, EncryptedVolumeState as State};
use apfs_model::models::{
    DeviceInfo, DeviceInventory, MountedVolumeState, NativeWriteCommitModel,
    NativeWriteEngineState, NativeWriteReadiness, NativeWriteSafetyState, NativeWriteValidationState, UnmountResult, VolumeInfo,
};
use apfs_model::capabilities::ApfsCapabilityDecision;
use apfs_model::net::{eq_ignore_case, sha256, Guid};
use apfs_model::{admission, physical_permissions::base64_encode};
use apfs_win::files::{self, DIRECTORY_PIN_FLAGS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GENERIC_READ, OPEN_EXISTING};
use apfs_win::guardian::HostProcessGuardian;
use apfs_win::launch::{HostLauncher, HostStartInfo, Win32HostLauncher};
use apfs_win::tool_location::resolve_tool;
use apfs_win::tool_stream;
use apfs_win::sentinels::{new_guid_n, HostLifetimeSentinel, HostStartupGate};

const NAME: &str = "Encrypted image";
const LIMIT: usize = 16;
const LOOK: Duration = Duration::from_millis(50);
const FILE_TRAVERSE_AND_ATTRIBUTES: u32 = 0x81;
/// Device, reparse point.
const SPECIAL: u32 = 0x440;
const DIRECTORY: u32 = 0x10;
const READ_ONLY_VOLUME: u32 = 0x8_0000;
const KEY_TOOL: &str = "ApfsAccess.ApfsImageKeyManagementTool.exe";
const KEY_WORK: Duration = Duration::from_secs(300);
const KEY_CANCEL: Duration = Duration::from_secs(30);
const UNCERTAIN: &str = "It is not certain whether the password was changed. Open the image again and try the new password, then the old one.";

fn io<T>(message: &str) -> Result<T> {
    Err(Error::io(message))
}

fn win32(code: u32) -> Error {
    Error::from(std::io::Error::from_raw_os_error(code as i32))
}

/// An encrypted volume of an image that is not registered yet, for one of its passwords.
pub struct EncryptedVolume {
    pub name: String,
    pub profile: Profile,
}

impl EncryptedVolume {
    /// The same volume for changing files as well, which needs the image for itself.
    pub fn writable(mut self) -> Result<EncryptedVolume> {
        if self.profile.is_drive() {
            return Err(Error::invalid_operation("An encrypted volume of a drive can only be read."));
        }
        let p = &mut self.profile;
        let file = files::create_file(&p.image_path, FILE_READ_ATTRIBUTES, 3, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT).map_err(win32)?;
        let info = files::file_information(file.as_handle()).map_err(win32)?;
        p.source_id = source_id(&info, true, (p.store_offset, p.store_size));
        p.writable = true;
        Ok(self)
    }
}

/// The encrypted volumes of an image file or a whole drive as they are found, one for every
/// password. This needs no password and unlocks nothing.
pub(crate) fn find_volumes(path: &str, cancel: &CancelToken) -> Result<Vec<EncryptedVolume>> {
    /// The recovery keys of macOS; nobody has them as a password.
    const RECOVERY: &str = "-0000-11aa-aa11-00306543ecac";
    let tool = resolve_tool(None, "ApfsEncryptedReadTool.exe", None).ok_or_else(|| Error::io("ApfsEncryptedReadTool.exe is missing."))?;
    // The names inside are not readable yet, only where the container is and which volumes it has.
    let mut places = Vec::new();
    for found in layout::discover_legacy_volumes(path) {
        let (start, header) = (found.device_offset_bytes, &found.container_header);
        let block = layout::try_read_bytes(path, start, 4096).unwrap_or_default();
        let objects = block.get(0xB8..0xB8 + 100 * 8).unwrap_or_default().as_chunks::<8>().0;
        let window = (start, header.total_blocks.saturating_mul(header.block_size.into()));
        places.extend(objects.iter().map(|id| u64::from_le_bytes(*id)).filter(|id| *id != 0).map(|id| (window, id)));
    }
    let mut volumes: Vec<EncryptedVolume> = Vec::new();
    for (window, object) in places {
        let object = object.to_string();
        // Two ways of counting the length of a key bag exist; only the right one can be read.
        for length in ["includes-header", "entries-only"] {
            let (offset, size) = (window.0.to_string(), window.1.to_string());
            let arguments = ["--mode", "selectors", "--image", path, "--store-offset", &offset, "--store-size", &size, "--volume-oid", &object, "--bag-length", length];
            let mut answer = String::new();
            let ended = tool_stream::run(Path::new(&tool), &arguments.map(str::to_string), KEY_CANCEL, &|| cancel.is_cancelled(), &mut |line| answer += line)?;
            cancel.check()?;
            if ended.code != Some(0) {
                continue;
            }
            let answer = apfs_json::parse(&answer, &ReadOptions::default()).map_err(|e| Error::json(e.to_string()))?;
            let text = |name: &str| answer.get(name).and_then(Value::as_str).unwrap_or_default().to_string();
            let number = |name: &str| answer.get(name).and_then(Value::as_u64).unwrap_or_default();
            let uuid = |text: &str| Guid::parse(text).map(|id| id.to_d()).unwrap_or_default();
            let users = answer.get("users").and_then(Value::as_array).unwrap_or_default().iter().filter_map(Value::as_str).map(uuid);
            let users: Vec<String> = users.filter(|user| !user.ends_with(RECOVERY)).collect();
            for user in &users {
                let profile = Profile {
                    image_path: path.into(),
                    source_id: text("sourceId"),
                    store_offset: window.0,
                    store_size: window.1,
                    container_uuid: uuid(&text("containerUuid")),
                    volume_uuid: uuid(&text("volumeUuid")),
                    volume_object_id: number("volumeOid"),
                    checkpoint_xid: number("checkpointXid"),
                    container_bag_oid: number("containerBagOid"),
                    container_bag_xid: number("containerBagXid"),
                    volume_bag_oid: number("volumeBagOid"),
                    volume_bag_xid: number("volumeBagXid"),
                    user_uuid: user.clone(),
                    bag_length: length.into(),
                    writable: false,
                };
                if profile.is_valid() {
                    volumes.push(EncryptedVolume { name: format!("Password {}", volumes.len() + 1), profile });
                }
            }
            break;
        }
    }
    Ok(volumes)
}

fn source_id(info: &files::ByHandleFileInformation, is_writer: bool, (offset, size): (u64, u64)) -> String {
    let (volume, index, bytes) = (info.volume_serial_number, info.file_index, info.file_size);
    if is_writer {
        format!("image-writer-v1:{volume}:{index}:{bytes}:{offset}:{size}")
    } else {
        format!("windows-file:{volume}:{index}:{bytes}:{}:scope:{offset}:{size}", info.last_write_time)
    }
}

/// Holds an image and the folders above it, so that neither can be exchanged unnoticed. A drive
/// is not held, so that it can be unplugged.
struct Pin {
    profile: Profile,
    source: Option<OwnedHandle>,
    _folders: Vec<OwnedHandle>,
}

impl Pin {
    fn of(profile: &Profile) -> Result<Pin> {
        if profile.is_drive() {
            let pin = Pin { profile: profile.clone(), source: None, _folders: Vec::new() };
            return pin.check().map(|()| pin);
        }
        let path = &profile.image_path;
        require_fixed(path)?;
        let folders = pin_folders(Path::new(path).parent().ok_or_else(|| Error::io("A local image is required."))?)?;
        // A writer needs the file for itself, so only its attributes are held open.
        let (access, share) = if profile.writable { (FILE_READ_ATTRIBUTES, 3) } else { (GENERIC_READ, 1) };
        let source = files::create_file(path, access, share, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT).map_err(win32)?;
        let pin = Pin { profile: profile.clone(), source: Some(source), _folders: folders };
        pin.check()?;
        Ok(pin)
    }

    /// The path still names the file, or the drive with the container, that was selected.
    fn check(&self) -> Result<()> {
        let p = &self.profile;
        let window = (p.store_offset, p.store_size);
        let Some(source) = &self.source else {
            let found = layout::try_read_apfs_container_header(&p.image_path, p.store_offset);
            let same = found.is_some_and(|found| admission::same_uuid(found.container_uuid.as_deref(), Some(&p.container_uuid)));
            return if same { Ok(()) } else { io("The drive is no longer connected.") };
        };
        let handle = source.as_handle();
        let info = files::file_information(handle).map_err(win32)?;
        let standard = files::file_standard_info(handle).map_err(win32)?;
        let (offset, size) = window;
        let ordinary = info.attributes & (SPECIAL | DIRECTORY) == 0
            && files::file_type(handle) == files::FILE_TYPE_DISK
            && info.number_of_links == 1
            && standard.delete_pending == 0
            && offset <= info.file_size
            && size <= info.file_size - offset;
        let id = source_id(&info, p.writable, window);
        let name = files::final_path_name(handle, 0, files::FINAL_PATH_CAPACITY);
        let same = name.is_some_and(|name| eq_ignore_case(&name, &format!(r"\\?\{}", p.image_path)));
        if ordinary && same && id == p.source_id { Ok(()) } else { io("The image is no longer the selected file.") }
    }

    /// What the file is right now, to notice any later change.
    fn content_mark(&self) -> Option<(u64, u64)> {
        self.check().ok()?;
        files::file_information(self.source.as_ref()?.as_handle()).ok().map(|info| (info.last_write_time, info.file_size))
    }
}

/// Whether the connected volume is the one of a drive that `profile` opens.
fn is_volume(volume: &VolumeInfo, profile: &Profile) -> bool {
    volume.is_encrypted && eq_ignore_case(&volume.device_id, &profile.image_path) && profile.volume_id().is_ok_and(|id| id == volume.volume_id)
}

fn require_fixed(path: &str) -> Result<()> {
    const DRIVE_FIXED: u32 = 3;
    let root = path.get(..3).unwrap_or_default();
    if apfs_model::win::drive_type(root) == DRIVE_FIXED { Ok(()) } else { io("Only local fixed drives are supported.") }
}

/// Opens every folder of a path so that none can be renamed.
fn pin_folders(path: &Path) -> Result<Vec<OwnedHandle>> {
    let mut chain: Vec<&Path> = path.ancestors().collect();
    chain.reverse();
    let mut held = Vec::new();
    for folder in chain {
        let name = folder.to_string_lossy();
        let handle = files::create_file(&name, FILE_TRAVERSE_AND_ATTRIBUTES, 3, OPEN_EXISTING, DIRECTORY_PIN_FLAGS).map_err(win32)?;
        if files::file_information(handle.as_handle()).map_err(win32)?.attributes & (SPECIAL | DIRECTORY) != DIRECTORY {
            return io("Only ordinary local folders are supported.");
        }
        held.push(handle);
    }
    Ok(held)
}

/// A new folder for one started program; it holds nothing worth keeping.
fn work_folder() -> PathBuf {
    std::env::temp_dir().join("ApfsAccess").join("encrypted").join(new_guid_n())
}

/// What the reason a program gave means to a person; `None` when it is not a known one.
fn explain(stage: &str, reason: &str) -> Option<String> {
    let has = |part: &str| reason.contains(part);
    let text = if has("OldKeyChangeUnfinished") {
        "APFS Access 1.0.7 did not finish changing the keys of this image. Open the image once with 1.0.7 to finish that. Until then it can only be opened for reading."
    } else if has("ImageInUse") {
        "Another program is using the image. Close it and try again."
    } else if has("SinglePassword") {
        "This image does not have exactly one password, so it can only be opened for reading."
    } else if has("UnlockFailed:6") || has("PasswordRefused:6") || stage == "Unlock" && reason.is_empty() {
        "The password is not right."
    } else if has("PasswordRefused") || has("UnlockFailed") {
        return Some(format!("The password of this image cannot be used here ({reason})."));
    } else if has("KeyToolImageChanged") || stage.starts_with("Exact") || stage == "SourceBinding" || stage == "StoreCheckpointBinding" {
        "The image has changed since it was added. Open it again."
    } else if stage != "CannotChange" {
        return None;
    } else if has("Snapshot") {
        "This image has snapshots, so it can only be opened for reading."
    } else if has("TreeCapacity") {
        "This image holds too many files to change it here. It can only be opened for reading."
    } else {
        return Some(format!("This image can only be opened for reading ({reason})."));
    };
    Some(text.into())
}

/// A program started for one image. It ends by itself when the lifetime file disappears.
struct Child {
    folder: PathBuf,
    lifetime: HostLifetimeSentinel,
    guardian: HostProcessGuardian,
}

impl Child {
    /// Starts `program` in the new folder `folder` and hands it the passwords.
    fn start(
        program: &Path,
        folder: &Path,
        mut arguments: Vec<String>,
        passwords: &mut SupervisedCredentialSet,
        cancel: &CancelToken,
    ) -> Result<Child> {
        std::fs::create_dir_all(folder.parent().unwrap_or(folder))?;
        std::fs::create_dir(folder)?;
        let place = |name: &str| folder.join(name).to_string_lossy().into_owned();
        let gate = HostStartupGate::create(&folder.to_string_lossy())?;
        let lifetime = HostLifetimeSentinel::create(&place("lifetime"))?;
        let mut pair = |name: &str, value: &str| arguments.extend([name.to_string(), value.to_string()]);
        pair("--parent-pid", &std::process::id().to_string());
        pair("--lifetime-file", &place("lifetime"));
        pair("--startup-gate-file", gate.file_path());
        pair("--startup-gate-token", gate.authorization_token());
        let mut start = HostStartInfo::new(program.to_string_lossy());
        start.create_no_window = true;
        start.working_directory = folder.to_string_lossy().into_owned();
        start.argument_list = arguments;
        cancel.check()?;
        passwords.create_child_pipe()?;
        let launch = {
            let reader = passwords.reader().map(|handle| handle.as_handle());
            Win32HostLauncher::new().start_with_credential(&start, &gate, reader)?
        };
        let child = Child::own(folder, lifetime, launch.guardian)?;
        passwords.release_local_reader();
        passwords.send(&CancellationToken::new(), &mut || {
            if cancel.is_cancelled() {
                return Err(apfs_model::Error::OperationCanceled);
            }
            if child.guardian.try_observe_process_exit().0 {
                return Err(apfs_model::Error::io("The program ended before it took the password."));
            }
            Ok(())
        })?;
        Ok(child)
    }

    fn own(folder: &Path, lifetime: HostLifetimeSentinel, guardian: Option<HostProcessGuardian>) -> Result<Child> {
        let guardian = guardian.ok_or_else(|| Error::io("The started program has no owner."))?;
        Ok(Child { folder: folder.into(), lifetime, guardian })
    }

    /// Whether the program and everything it started ended within the time.
    fn ended(&self, limit: Duration, cancel: &CancelToken) -> bool {
        let clock = Instant::now();
        loop {
            if self.guardian.try_observe_process_exit().0 && self.guardian.is_settled() {
                return true;
            }
            if clock.elapsed() >= limit || cancel.is_cancelled() {
                return false;
            }
            std::thread::sleep(LOOK);
        }
    }

    fn exit_code(&self) -> Option<i32> {
        self.guardian.try_observe_process_exit().1
    }

    fn read(&self, name: &str, limit: u64) -> Option<Value> {
        let path = self.folder.join(name);
        let size = std::fs::metadata(&path).ok()?.len();
        let bytes = std::fs::read(path).ok().filter(|_| (1..=limit).contains(&size))?;
        apfs_json::read::parse_bytes(&bytes, &ReadOptions::STRICT_IPC).ok()
    }
}

/// What a healthy mount program last said about its image.
#[derive(Clone, PartialEq)]
struct Seen {
    label: String,
    checkpoint: u64,
    dirty: i64,
}

impl Seen {
    fn is_settled(&self) -> bool {
        self.dirty == 0
    }

    /// Reads one status. Anything missing, wrong or older than `before` does not count.
    fn read(profile: &Profile, status: &Value, pid: u32, ending: bool, before: Option<&Seen>) -> Option<Seen> {
        let text = |name: &str| status.get(name)?.as_str();
        let number = |name: &str| status.get(name)?.as_u64();
        let flag = |name: &str| status.get(name)?.as_bool();
        let uuid = |text: &str| Guid::parse(text).ok().map(|id| id.to_n());
        let writes = profile.writable;
        let health = match (writes, ending) {
            (true, false) => "ReadWrite",
            (true, true) => "StoppingReadWrite",
            (false, false) => "ReadOnly",
            (false, true) => "StoppingReadOnly",
        };
        let healthy = number("hostPid")? == u64::from(pid)
            && flag("mountReady")? != ending
            && flag("explicitReadOnly")? != writes
            && flag("immutableEncryptedImage")? != writes
            && text("encryptedFailureReason")? == "None"
            && number("encryptedFailureTickMs")? == 0
            && text("encryptedHealth")? == health;
        if !healthy {
            return None;
        }
        let label = text("volumeLabel").unwrap_or(NAME).to_string();
        if !writes {
            return Some(Seen { label, checkpoint: profile.checkpoint_xid, dirty: 0 });
        }
        let same_image = text("encryptedSourceId")? == profile.source_id
            && text("encryptedContainerUuid")? == uuid(&profile.container_uuid)?
            && text("encryptedVolumeUuid")? == uuid(&profile.volume_uuid)?
            && number("encryptedVolumeOid")? == profile.volume_object_id
            && number("encryptedSelectionCheckpointXid")? == profile.checkpoint_xid
            && flag("walRecoveryStateValid")?;
        let can_write = ending
            || text("writeBackend")? == "Native"
                && text("commitModel")? == "CanonicalApfsCheckpoint"
                && text("nativeWriteReadiness")? == "CommitReady";
        let seen = Seen {
            label,
            checkpoint: number("encryptedCheckpointXid")?,
            dirty: status.get("dirtyTransactionCount")?.as_i64()?,
        };
        let in_order = seen.checkpoint >= before.map_or(profile.checkpoint_xid, |b| b.checkpoint) && seen.dirty >= 0 && (!ending || seen.is_settled());
        (same_image && can_write && in_order).then_some(seen)
    }
}

/// What a path shows: an APFS mount and whether it can be written, or `None` when it is gone.
fn look_at_mount(path: &str) -> std::result::Result<Option<bool>, u32> {
    match files::create_file(path, FILE_READ_ATTRIBUTES, 7, OPEN_EXISTING, files::FILE_FLAG_BACKUP_SEMANTICS) {
        Err(2 | 3) => Ok(None),
        Err(code) => Err(code),
        Ok(handle) => {
            let volume = files::volume_information(handle.as_handle())?;
            Ok((volume.file_system_name == "APFS").then_some(volume.file_system_flags & READ_ONLY_VOLUME == 0))
        }
    }
}

/// One unlocked image.
struct Session {
    child: Child,
    mount: String,
    seen: Mutex<Option<Seen>>,
}

impl Session {
    fn look(&self, profile: &Profile, ending: bool) -> Option<Seen> {
        let status = self.child.read("status.json", 2 * 1024 * 1024)?;
        let mut last = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        let seen = Seen::read(profile, &status, self.child.guardian.process_id(), ending, last.as_ref())?;
        *last = Some(seen.clone());
        Some(seen)
    }

    fn wait_ready(&self, pin: &Pin, profile: &Profile, cancel: &CancelToken) -> Result<()> {
        loop {
            cancel.sleep(LOOK)?;
            pin.check()?;
            if self.child.guardian.try_observe_process_exit().0 {
                let status = self.child.read("status.json", 2 * 1024 * 1024).unwrap_or(Value::Null);
                let text = |name: &str| status.get(name).and_then(Value::as_str).unwrap_or_default();
                let (stage, reason) = (text("encryptedStartupFailureStage"), text("encryptedStartupError"));
                return Err(Error::io(explain(stage, reason).unwrap_or_else(|| format!("The image could not be opened ({stage} {reason})."))));
            }
            if self.look(profile, false).is_some_and(|seen| seen.is_settled()) && look_at_mount(&self.mount) == Ok(Some(profile.writable)) {
                return Ok(());
            }
        }
    }

    /// `ending` tells that the mount program was asked to end: not ready, but nothing is wrong.
    fn state(&self, profile: &Profile, ending: bool) -> MountedVolumeState {
        let seen = Some(self).filter(|s| !s.child.guardian.try_observe_process_exit().0).and_then(|s| s.look(profile, false));
        let healthy = seen.is_some();
        let last = seen.or_else(|| self.seen.lock().unwrap_or_else(|p| p.into_inner()).clone());
        let mut mount = MountedVolumeState::new(profile.volume_id().unwrap_or_default(), self.mount.clone(), profile.access_mode());
        mount.volume_name = Some(last.as_ref().map_or(NAME, |seen| &seen.label).into());
        mount.device_id = Some(profile.image_path.clone());
        mount.device_display_name = Some(NAME.into());
        mount.recovery_active = !healthy && !ending;
        mount.recovery_reason = mount.recovery_active.then(|| "EncryptedOwnerOrDurabilityNotProven".into());
        mount.recovery_identity = Some(profile.contract());
        mount.mount_ready = healthy;
        mount.host_process_id = self.child.guardian.process_id() as i32;
        mount.host_process_creation_time_file_time_utc = self.child.guardian.creation_time_file_time_utc();
        mount.catalog_volume_id = Some(mount.volume_id.clone());
        mount.catalog_container_uuid = Some(profile.container_uuid.clone());
        mount.catalog_volume_object_id = Some(profile.volume_object_id);
        mount.catalog_volume_uuid = Some(profile.volume_uuid.clone());
        mount.last_commit_xid = last.as_ref().map(|seen| seen.checkpoint);
        if !profile.writable {
            return mount;
        }
        let waiting = last.as_ref().is_none_or(|seen| !seen.is_settled());
        mount.write_backend = "Native".into();
        mount.commit_model = NativeWriteCommitModel::CanonicalApfsCheckpoint;
        mount.native_write_engine_state = NativeWriteEngineState::Transactional;
        mount.native_write_validation_state = NativeWriteValidationState::CanonicalImageValidated;
        (mount.native_write_readiness, mount.native_write_safety_state) = if healthy {
            (NativeWriteReadiness::CommitReady, NativeWriteSafetyState::PilotReadWrite)
        } else {
            (NativeWriteReadiness::RecoveryMode, NativeWriteSafetyState::RecoveryBlocked)
        };
        if let Some(seen) = &last {
            mount.dirty_transaction_count = i32::try_from(seen.dirty).unwrap_or(i32::MAX);
        }
        mount.dirty_transaction_count = mount.dirty_transaction_count.max(i32::from(waiting || !healthy));
        mount.runtime_watermarks_known = Some(healthy);
        mount.runtime_mutation_pending = waiting;
        mount
    }

    /// Lets the mount program finish its writes and end. It is never ended by force: what it
    /// holds back would then be missing on the image.
    fn stop(&self, pin: &Pin, profile: &Profile, limit: Duration) -> UnmountResult {
        self.child.lifetime.dispose();
        let mut result = UnmountResult::new(false, self.mount.clone(), None);
        let clock = Instant::now();
        let mut gone = false;
        while !gone && clock.elapsed() < limit {
            let left = limit.saturating_sub(clock.elapsed());
            gone = self.child.ended(left, &CancelToken::none()) && look_at_mount(&self.mount) == Ok(None);
            if !gone {
                std::thread::sleep(LOOK);
            }
        }
        if !gone {
            result.error = Some("The mount program of the encrypted image has not ended yet.".into());
            return result;
        }
        // Nothing is written to a drive, so nothing can be missing on it, unplugged or not.
        let clean = profile.is_drive() || self.child.exit_code() == Some(0) && self.look(profile, true).is_some() && pin.check().is_ok();
        result.success = clean;
        result.mount_removed = true;
        result.host_ownership_released = true;
        result.pending_durability_cleared = clean;
        if !clean {
            result.error = Some("The encrypted image was not closed cleanly. It holds everything up to the last finished change.".into());
        }
        result
    }
}

struct Held {
    profile: Profile,
    pin: Arc<Pin>,
    state: State,
    session: Option<Arc<Session>>,
    /// The file as the last clean lock left it.
    locked: Option<(u64, u64)>,
    /// An operation works on it, see [`Busy`].
    busy: bool,
}

impl Held {
    fn take(profile: &Profile, options: &Settings) -> Result<Held> {
        if profile.writable && (!options.may_write || options.journals.is_none()) {
            return io("Writing to encrypted images is turned off.");
        }
        let pin = Arc::new(Pin::of(profile)?);
        Ok(Held { profile: profile.clone(), pin, state: State::Locked, session: None, locked: None, busy: false })
    }

    /// Whether both cannot be open at the same time. Several volumes of a drive can: they are only read.
    fn is_same(&self, other: &Profile) -> bool {
        let p = &self.profile;
        let same_container = admission::same_uuid(Some(&p.container_uuid), Some(&other.container_uuid));
        if p.is_drive() && other.is_drive() && p.source_id == other.source_id {
            return same_container && p.volume_object_id == other.volume_object_id;
        }
        eq_ignore_case(&p.image_path, &other.image_path) || same_container || p.source_id == other.source_id
    }

    fn shown_state(&self) -> State {
        let is_ready = |session: &Arc<Session>| session.state(&self.profile, self.busy).mount_ready;
        if self.state == State::Unlocked && !self.session.as_ref().is_some_and(is_ready) { State::Failed } else { self.state }
    }

    fn device(&self) -> DeviceInventory {
        let p = &self.profile;
        let mut volume = VolumeInfo::new(p.volume_id().unwrap_or_default(), p.image_path.clone(), NAME, p.writable);
        volume.is_encrypted = true;
        volume.supports_native_write = p.writable;
        volume.recovery_identity = Some(p.contract());
        volume.catalog_volume_id = Some(volume.volume_id.clone());
        volume.catalog_container_uuid = Some(p.container_uuid.clone());
        volume.catalog_volume_object_id = Some(p.volume_object_id);
        volume.catalog_volume_uuid = Some(p.volume_uuid.clone());
        volume.catalog_decision = Some(ApfsCapabilityDecision::Locked);
        let reason = if p.writable { "explicit-writer" } else { "read-only" };
        volume.catalog_reasons = Some(vec![format!("registered-encrypted-image-{reason}")]);
        volume.catalog_auto_mount_allowed = Some(false);
        volume.registered_image = Some(p.clone());
        volume.encryption_state = Some(self.shown_state());
        let file = Path::new(&p.image_path).file_name().map_or(NAME.into(), |name| name.to_string_lossy().into_owned());
        let device = DeviceInfo { device_id: p.image_path.clone(), display_name: file, is_connected: true };
        DeviceInventory { device, volumes: vec![volume], topology: None }
    }
}

/// What the settings say about encrypted images.
pub(crate) struct Settings {
    pub mount_program: Option<String>,
    pub journals: Option<String>,
    pub may_write: bool,
    pub start_limit: Duration,
    pub stop_limit: Duration,
}

/// All registered images. The list is asked for all the time, so it is never kept locked while
/// a program works; the image that program works on is marked instead.
pub(crate) struct Images {
    settings: Settings,
    held: Mutex<Vec<Held>>,
    /// When each image may be tried again; slows down guessing.
    retry: Mutex<HashMap<String, Instant>>,
}

/// An image an operation works on. It stays in the list as it is, and nothing else may use it
/// until this is dropped.
struct Busy<'a> {
    images: &'a Images,
    source_id: String,
    volume: u64,
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        for held in self.images.held().iter_mut().filter(|h| h.profile.source_id == self.source_id && h.profile.volume_object_id == self.volume) {
            held.busy = false;
        }
    }
}

impl Images {
    pub fn new(settings: Settings) -> Images {
        Images { settings, held: Mutex::default(), retry: Mutex::default() }
    }

    fn held(&self) -> MutexGuard<'_, Vec<Held>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn busy(&self, held: &mut Held) -> Busy<'_> {
        held.busy = true;
        Busy { images: self, source_id: held.profile.source_id.clone(), volume: held.profile.volume_object_id }
    }

    /// Where 1.0.7 kept the recovery files of an image that may be changed. A key change it did
    /// not finish is noticed from here, so the name must stay as it is.
    fn old_recovery_folder(&self, p: &Profile) -> Option<String> {
        let root = self.settings.journals.as_ref().filter(|_| p.writable)?;
        let identity = format!("encrypted-owner-recovery-v1\n{}\n{}\n{}\n{}", p.source_id, p.container_uuid, p.volume_uuid, p.volume_object_id);
        let name = base64_encode(&sha256(identity.as_bytes())).trim_end_matches('=').replace('+', "-").replace('/', "_");
        Some(Path::new(root).join("encrypted").join(name).to_string_lossy().into_owned())
    }

    /// Takes a locked image for a program that works on it.
    fn start_work(&self, profile: &Profile) -> Result<(Arc<Pin>, Busy<'_>)> {
        let mut images = self.held();
        let Some(held) = images.iter_mut().find(|h| h.profile == *profile && h.session.is_none() && !h.busy) else {
            return io("The encrypted image changed or is in use already.");
        };
        held.pin.check()?;
        held.locked = None;
        Ok((held.pin.clone(), self.busy(held)))
    }

    /// Adds the images to the connected devices. A volume of a drive is there already.
    pub fn show_in(&self, devices: &mut Vec<DeviceInventory>) {
        for held in self.held().iter() {
            if !held.profile.is_drive() {
                devices.push(held.device());
            } else if let Some(volume) = devices.iter_mut().flat_map(|d| &mut d.volumes).find(|v| is_volume(v, &held.profile)) {
                volume.registered_image = Some(held.profile.clone());
                volume.recovery_identity = Some(held.profile.contract());
                volume.encryption_state = Some(held.shown_state());
            }
        }
    }

    /// Whether a volume of this container on a drive is open. Nobody may change the container then.
    pub fn reads_drive(&self, container: Option<&str>) -> bool {
        let is_open = |h: &Held| h.profile.is_drive() && (h.session.is_some() || h.busy);
        self.held().iter().any(|h| is_open(h) && admission::same_uuid(Some(&h.profile.container_uuid), container))
    }

    pub fn mounts(&self) -> Vec<MountedVolumeState> {
        self.held().iter().filter_map(|held| Some(held.session.as_ref()?.state(&held.profile, held.busy))).collect()
    }

    pub fn register(&self, profile: &Profile, connected: &[DeviceInventory]) -> Result<()> {
        let id = profile.volume_id()?;
        let mut held = self.held();
        // One that is only listed gives way, so that it can be opened again in another way.
        held.retain(|h| h.session.is_some() || h.busy || !h.is_same(profile));
        let volumes = || connected.iter().flat_map(|d| &d.volumes);
        if profile.is_drive() && !volumes().any(|v| is_volume(v, profile)) {
            return io("The encrypted volume is no longer connected.");
        }
        let is_own = |v: &VolumeInfo| profile.is_drive() && eq_ignore_case(&v.device_id, &profile.image_path);
        let taken = held.iter().any(|h| h.is_same(profile))
            || volumes().filter(|v| v.registered_image.is_none() && !is_own(v)).any(|v| {
                v.volume_id == id
                    || eq_ignore_case(&v.device_id, &profile.image_path)
                    || admission::same_uuid(v.catalog_container_uuid.as_deref(), Some(&profile.container_uuid))
            });
        if taken || held.len() >= LIMIT {
            return io("This volume, or a copy of it, is open already.");
        }
        held.push(Held::take(profile, &self.settings)?);
        Ok(())
    }

    /// Takes an image off the list; one that is unlocked or worked on stays.
    pub fn remove(&self, path: &str) -> bool {
        let mut held = self.held();
        let before = held.len();
        held.retain(|h| h.session.is_some() || h.busy || !eq_ignore_case(&h.profile.image_path, path));
        held.len() < before
    }

    /// Whether another attempt at this image is allowed now; it then counts as made.
    pub fn may_try(&self, profile: &Profile) -> bool {
        let mut retry = self.retry.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        retry.retain(|_, next| *next > now);
        let allowed = !retry.contains_key(&profile.contract());
        if allowed {
            retry.insert(profile.contract(), now + Duration::from_secs(5));
        }
        allowed
    }

    pub fn set_state(&self, profile: &Profile, state: State) {
        if let Some(held) = self.held().iter_mut().find(|h| h.profile == *profile) {
            held.state = state;
        }
    }

    pub fn unlock(&self, profile: &Profile, letter: char, passwords: &mut SupervisedCredentialSet, cancel: &CancelToken) -> Result<()> {
        let program = self.settings.mount_program.clone().ok_or_else(|| Error::io("The mount program is missing."))?;
        let (pin, _busy) = self.start_work(profile)?;
        let folder = work_folder();
        let place = |name: &str| folder.join(name).to_string_lossy().into_owned();
        let mut arguments: Vec<String> =
            ["--device", &profile.image_path, "--device-offset", &profile.store_offset.to_string(), "--write-backend", "Disabled"]
                .map(str::to_string)
                .into();
        match self.old_recovery_folder(profile) {
            Some(old) => arguments.extend(["--readwrite", "--encrypted-write-root", &old].map(str::to_string)),
            None => arguments.push("--readonly".into()),
        }
        let mount = format!("{letter}:\\");
        arguments.extend(["--mount".to_string(), format!("{letter}:")]);
        arguments.extend(["--status-file".to_string(), place("status.json")]);
        arguments.extend(profile.host_arguments()?);
        let cancel = cancel.child_with_timeout(self.settings.start_limit);
        let child = Child::start(Path::new(&program), &folder, arguments, passwords, &cancel)?;
        let session = Session { child, mount, seen: Mutex::default() };
        let ready = session.wait_ready(&pin, profile, &cancel);
        if ready.is_ok() || !session.stop(&pin, profile, self.settings.stop_limit).mount_removed {
            if let Some(held) = self.held().iter_mut().find(|h| h.profile == *profile) {
                held.session = Some(Arc::new(session));
            }
        }
        ready
    }

    /// Whether the last clean lock still holds: nobody touched the image since.
    pub fn is_still_locked(&self, profile: &Profile) -> bool {
        self.held().iter().any(|h| {
            h.profile == *profile && profile.writable && h.session.is_none() && h.locked.is_some() && h.pin.content_mark() == h.locked
        })
    }

    /// What the mount program at `mount` said about who has files open; `None` when it is none of these.
    pub fn open_programs(&self, mount: &str) -> Option<String> {
        let held = self.held();
        let session = held.iter().filter_map(|h| h.session.as_ref()).find(|s| eq_ignore_case(&s.mount, mount))?;
        Some(std::fs::read_to_string(session.child.folder.join("status.json.programs")).unwrap_or_default())
    }

    /// Ends the session mounted at `mount`; `None` when none is.
    pub fn stop(&self, mount: &str) -> Option<UnmountResult> {
        let (session, pin, profile, _busy) = {
            let mut images = self.held();
            let held = images.iter_mut().find(|h| h.session.as_ref().is_some_and(|s| eq_ignore_case(&s.mount, mount)))?;
            if held.busy {
                return Some(UnmountResult::new(false, mount, Some("The encrypted image is being locked already.".into())));
            }
            (held.session.clone()?, held.pin.clone(), held.profile.clone(), self.busy(held))
        };
        let result = session.stop(&pin, &profile, self.settings.stop_limit);
        if let Some(held) = self.held().iter_mut().find(|h| h.profile == profile) {
            held.state = if result.success { State::Locked } else { State::Failed };
            if result.mount_removed {
                held.session = None;
            }
            if result.success && profile.writable {
                // The image has moved on; from now on it is known by its newest state.
                let seen = session.seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
                held.profile.checkpoint_xid = seen.map_or(profile.checkpoint_xid, |seen| seen.checkpoint);
                held.locked = pin.content_mark();
            }
        }
        Some(result)
    }

    /// Changes the password of a locked image; `passwords` are the old and the new one.
    pub fn change_password(&self, profile: &Profile, passwords: &mut SupervisedCredentialSet, cancel: &CancelToken) -> Result<()> {
        let Some(old) = self.old_recovery_folder(profile) else {
            return io("The image was opened for reading only. Open it for changes to change its password.");
        };
        let program = self.settings.mount_program.as_ref().ok_or_else(|| Error::io("The key tool is missing."))?;
        let (pin, _busy) = self.start_work(profile)?;
        let folder = work_folder();
        let p = profile;
        let compact = |uuid: &str| Guid::parse(uuid).map(|id| id.to_n());
        let arguments = [
            ("--image", p.image_path.clone()),
            ("--source-id", p.source_id.clone()),
            ("--store-offset", p.store_offset.to_string()),
            ("--store-size", p.store_size.to_string()),
            ("--container-uuid", compact(&p.container_uuid)?),
            ("--volume-uuid", compact(&p.volume_uuid)?),
            ("--volume-oid", p.volume_object_id.to_string()),
            ("--checkpoint-xid", p.checkpoint_xid.to_string()),
            ("--bag-length", p.bag_length.clone()),
            ("--recovery-directory", old),
            ("--receipt-file", folder.join("receipt.json").to_string_lossy().into_owned()),
        ];
        let arguments = arguments.into_iter().flat_map(|(name, value)| [name.to_string(), value]).collect();
        let child = Child::start(&Path::new(program).with_file_name(KEY_TOOL), &folder, arguments, passwords, cancel)?;
        if !child.ended(KEY_WORK, cancel) {
            // Asked to stop, the tool still finishes what it has begun.
            child.lifetime.dispose();
            if !child.ended(KEY_CANCEL, &CancelToken::none()) {
                // It is never ended by force; whoever comes next finds the image in use.
                std::thread::spawn(move || child.ended(Duration::MAX, &CancelToken::none()));
                return io(UNCERTAIN);
            }
        }
        let receipt = child.read("receipt.json", 4096).unwrap_or(Value::Null);
        let number = |name: &str| receipt.get(name).and_then(Value::as_u64);
        let from_child = number("hostPid") == Some(child.guardian.process_id().into())
            && receipt.get("hostCreationTimeFileTimeUtc").and_then(Value::as_i64) == Some(child.guardian.creation_time_file_time_utc());
        if !from_child || child.exit_code() != Some(0) {
            let reason = receipt.get("reason").and_then(Value::as_str).filter(|_| from_child);
            return Err(Error::io(reason.and_then(|reason| explain("", reason)).unwrap_or_else(|| UNCERTAIN.into())));
        }
        let changed = || {
            Some(Profile {
                checkpoint_xid: number("checkpointXid")?,
                container_bag_oid: number("containerBagOid")?,
                container_bag_xid: number("containerBagXid")?,
                volume_bag_oid: number("volumeBagOid")?,
                volume_bag_xid: number("volumeBagXid")?,
                ..profile.clone()
            })
        };
        let changed = changed().filter(Profile::is_valid).ok_or_else(|| Error::io(UNCERTAIN))?;
        if let Some(held) = self.held().iter_mut().find(|h| h.profile == *profile) {
            (held.profile, held.state, held.locked) = (changed, State::Locked, pin.content_mark());
        }
        Ok(())
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.lifetime.dispose();
        if self.guardian.try_observe_process_exit().0 && self.guardian.is_settled() {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}

#[cfg(test)]
mod drive_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_model::credential::SupervisedCredential;

    /// Started as a mount program or key tool, this very program works slowly: until told to stop.
    #[used]
    #[link_section = ".CRT$XCU"]
    static SLOW_PROGRAM: extern "C" fn() = {
        extern "C" fn work() {
            let arguments: Vec<String> = std::env::args().collect();
            if let Some(at) = arguments.iter().position(|a| a == "--lifetime-file") {
                while Path::new(&arguments[at + 1]).exists() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::process::exit(3);
            }
        }
        work
    };

    #[test]
    fn the_list_answers_while_a_program_works() {
        let root = std::env::temp_dir().join(format!("apfs-slow-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let root = PathBuf::from(root.canonicalize().unwrap().to_string_lossy().trim_start_matches(r"\\?\"));
        let (image, program) = (root.join("a.img"), root.join("slow.exe"));
        std::fs::write(&image, vec![0; 1 << 20]).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        std::fs::copy(&program, root.join(KEY_TOOL)).unwrap();
        let info = files::file_information(std::fs::File::open(&image).unwrap().as_handle()).unwrap();
        let uuid = |n: u8| format!("{n}1111111-1111-4111-8111-111111111111");
        let profile = Profile {
            image_path: image.to_string_lossy().into_owned(),
            source_id: format!("image-writer-v1:{}:{}:{}:0:{}", info.volume_serial_number, info.file_index, 1 << 20, 1 << 20),
            store_size: 1 << 20,
            container_uuid: uuid(1),
            volume_uuid: uuid(2),
            user_uuid: uuid(3),
            volume_object_id: 1026,
            checkpoint_xid: 7,
            bag_length: "entries-only".into(),
            writable: true,
            store_offset: 0,
            container_bag_oid: 5,
            container_bag_xid: 6,
            volume_bag_oid: 8,
            volume_bag_xid: 6,
        };
        let journals = root.join("j").to_string_lossy().into_owned();
        let images = Images::new(Settings {
            mount_program: Some(program.to_string_lossy().into_owned()),
            journals: Some(journals),
            may_write: true,
            start_limit: Duration::from_secs(60),
            stop_limit: Duration::from_secs(10),
        });
        images.register(&profile, &[]).unwrap();
        let password = || {
            let secret: Vec<u16> = "invented".encode_utf16().collect();
            SupervisedCredentialSet::own(SupervisedCredential::from_secret_utf16(&secret).unwrap(), None)
        };
        let unlock = |cancel: &CancelToken| images.unlock(&profile, 'Z', &mut password(), cancel).is_err();
        let change = |cancel: &CancelToken| images.change_password(&profile, &mut password(), cancel).is_err();
        let slow: [&(dyn Fn(&CancelToken) -> bool + Sync); 2] = [&unlock, &change];
        for work in slow {
            let cancel = CancelToken::new();
            std::thread::scope(|scope| {
                let working = scope.spawn(|| work(&cancel));
                while !images.held()[0].busy {
                    assert!(!working.is_finished());
                    std::thread::sleep(Duration::from_millis(1));
                }
                std::thread::sleep(Duration::from_millis(300));
                let clock = Instant::now();
                let mut devices = Vec::new();
                images.show_in(&mut devices);
                assert_eq!(devices[0].volumes[0].registered_image.as_ref(), Some(&profile));
                assert!(images.mounts().is_empty());
                assert!(images.register(&profile, &[]).is_err() && !images.remove(&profile.image_path));
                assert!(unlock(&CancelToken::none()) && change(&CancelToken::none()));
                assert!(clock.elapsed() < Duration::from_secs(2), "{:?}", clock.elapsed());
                assert!(!working.is_finished() && images.held()[0].busy);
                cancel.cancel();
                assert!(working.join().unwrap());
            });
            // It failed, and the image is back for the next attempt.
            let held = images.held();
            assert!(held.len() == 1 && !held[0].busy && held[0].session.is_none());
        }
        let mut left = Vec::new();
        assert!(images.remove(&profile.image_path));
        images.show_in(&mut left);
        assert!(left.is_empty());
        drop(images);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
