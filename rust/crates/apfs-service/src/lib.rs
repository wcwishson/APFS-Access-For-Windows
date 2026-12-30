//! The background part of the app: finds APFS drives, mounts them, carries out commands from the
//! window and the command line, and takes everything down safely at the end.

mod commands;
pub mod config;
pub mod drives;
mod eject;
mod encrypted;
mod engine;
mod inspect;
mod journals;
mod operations;
mod pipe;
mod recovery;
pub mod status;
mod unfinished;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use apfs_backend::sync::ReentrantLock;
use apfs_backend::{CancelToken, Error, Result};
use apfs_ipc::app::{AppAnswer, AppRequest, FoundEncrypted};
use apfs_ipc::constants::{codes, commands as names};
use apfs_ipc::messages::{ControlOperationRequestPayload, DriveLetterPreferenceRequestPayload, OperationResultPayload, StatusChangedPayload};
use apfs_ipc::pipe::NamedPipeMessageServer;
use apfs_ipc::selected_target;
use apfs_json::NetDateTime as DateTime;
use apfs_model::credential::SupervisedCredentialSet;
use apfs_model::drive_letters::{FirstFreeMountPolicy, MountPolicy, VolumeDriveLetterAssignments};
use apfs_model::models::{DeviceInventory, RuntimeState};
use apfs_model::net::{eq_ignore_case, Guid};
use apfs_model::physical_permissions::PhysicalWritePermissions;
use apfs_model::admission;

pub use eject::StopReport;
pub use encrypted::EncryptedVolume;
pub use engine::{Engine, Outcome, Refusal};
use engine::refuse;

/// How long running commands may take to finish when the service ends without being asked to quit.
const COMMANDS_END: Duration = Duration::from_secs(15);

/// Where the service runs and what it is called.
pub struct Setup {
    /// The folder of the program, with `appsettings.json`.
    pub program: PathBuf,
    /// The folder for everything the service writes; see [`config::runtime_root`].
    pub root: PathBuf,
    pub pipe_name: String,
    pub arguments: Vec<String>,
    /// A list of disks that do not exist, for tests; no real one is looked at then.
    pub pretended_drives: Option<PathBuf>,
}

/// Answers what only the window knows.
type Window = Box<dyn Fn(AppRequest) -> AppAnswer + Send + Sync>;

pub struct Service {
    pub engine: Engine,
    window: OnceLock<Window>,
    operations: Arc<operations::Operations>,
    drives: drives::Drives,
    quit_marker: String,
    /// Passwords the window handed over for operations it is about to start, by operation id.
    passwords: Mutex<HashMap<String, SupervisedCredentialSet>>,
    stopped: Mutex<Option<StopReport>>,
    /// One letter change at a time.
    letters: ReentrantLock,
    ended: CancelToken,
}

impl Service {
    /// Starts looking for drives and answering the pipe. [`config::prepare_environment`] must have
    /// run, and the caller holds the instance lock.
    pub fn start(setup: Setup) -> Result<Arc<Service>> {
        let config::Settings { mut options, recovery_root } = config::load(&setup.program, &setup.root, &setup.arguments)?;
        let file = |name: &str| setup.root.join(name).to_string_lossy().into_owned();
        if options.management_journal_root.as_deref().is_none_or(|root| root.trim().is_empty()) {
            let root = file("management-journals");
            std::fs::create_dir_all(&root)?;
            options.management_journal_root = Some(root);
        }
        if let Some(root) = &options.management_journal_root {
            apfs_backend::native_apfs_volume_management::validate_store_root(root)?;
        }
        // The mount programs would find their usual folder by themselves, but `unfinished` reads what they leave there.
        if let Some(root) = config::recovery_root(recovery_root, |name| std::env::var(name).ok()) {
            let root = std::path::absolute(root)?;
            if let Some(spool) = std::env::var_os("APFSACCESS_SPOOL_ROOT") {
                // Without it the app still works; only the leftovers of another copy stay where they are.
                let _ = std::fs::create_dir_all(&root).and_then(|()| journals::gather(&root, std::path::Path::new(&spool)));
            }
            std::env::set_var("APFSACCESS_RECOVERY_ROOT", root);
        }
        let assignments = Arc::new(VolumeDriveLetterAssignments::new(&file("volume-drive-letters.json"))?);
        let policy = FirstFreeMountPolicy::new(Some(&options.mount_letter_pool), Some(assignments));
        let permissions = PhysicalWritePermissions::new(&file("physical-write-permissions.json"))?;
        let marker = setup.root.join("temp").join("ApfsAccess").join("quit-requested");
        let _ = std::fs::remove_file(&marker);
        let service = Arc::new(Service {
            engine: Engine::new(options, permissions, policy)?,
            window: OnceLock::new(),
            operations: Arc::new(operations::Operations::open(setup.root.join("agent-operations"))?),
            drives: drives::Drives::new(setup.pretended_drives),
            quit_marker: marker.to_string_lossy().into_owned(),
            passwords: Mutex::default(),
            stopped: Mutex::default(),
            letters: ReentrantLock::new(),
            ended: CancelToken::new(),
        });
        service.engine.status.publish(StatusChangedPayload {
            state: apfs_ipc::net_enum::NetEnum::from_raw(RuntimeState::Starting as i32),
            timestamp_utc: DateTime::utc_now(),
            ..Default::default()
        });

        let server = NamedPipeMessageServer::new(&setup.pipe_name)?;
        let serving = service.clone();
        spawn("apfs-pipe", move || {
            while !serving.ended.is_cancelled() {
                // A failing pipe must not take the mounts down with it.
                if pipe::serve(serving.clone(), &server).is_err() {
                    let _ = serving.ended.sleep(Duration::from_secs(1));
                }
            }
        })?;
        let polling = service.clone();
        spawn("apfs-poll", move || polling.poll())?;
        if service.engine.options.auto_recover_after_device_loss {
            let watching = service.clone();
            spawn("apfs-recovery", move || {
                let mut recovery = recovery::Recovery::default();
                while watching.ended.sleep(recovery::POLL).is_ok() {
                    if !watching.engine.is_stopping() {
                        let _ = recovery.look(&watching, &watching.ended);
                    }
                }
            })?;
        }
        Ok(service)
    }

    fn poll(self: &Arc<Self>) {
        let pause = Duration::from_secs(self.engine.options.poll_seconds.clamp(1, 60) as u64);
        while !self.ended.is_cancelled() {
            let seen = apfs_win::disk_events::changes();
            if !self.engine.is_stopping() {
                match self.engine.poll(&self.ended) {
                    Err(error) if !error.is_cancelled() => self.engine.publish(&[], Some(error.to_string())),
                    _ => {}
                }
            }
            if self.engine.is_watching() {
                self.drives_changed();
            }
            apfs_win::disk_events::wait(seen, pause);
        }
    }

    /// Carries out one command and waits for its end or its deadline.
    pub fn submit(self: &Arc<Self>, request: ControlOperationRequestPayload) -> OperationResultPayload {
        let service = self.clone();
        self.operations.submit(request, move |request, cancel| service.execute(request, cancel))
    }

    /// [`Self::submit`] for an operation that needs passwords this process already has.
    pub fn submit_with(self: &Arc<Self>, request: ControlOperationRequestPayload, passwords: SupervisedCredentialSet) -> OperationResultPayload {
        let given = || self.passwords.lock().unwrap_or_else(|p| p.into_inner());
        let id = request.operation_id.clone();
        given().insert(id.clone(), passwords);
        let result = self.submit(request);
        given().remove(&id);
        result
    }

    pub fn query(&self, id: &str) -> Option<OperationResultPayload> {
        self.operations.query(id)
    }

    pub fn cancel(&self, id: &str, wait: Duration) -> Option<OperationResultPayload> {
        self.operations.cancel(id, wait)
    }

    /// The encrypted volumes of an image file or a whole drive, to be registered and unlocked.
    pub fn encrypted_volumes(&self, path: &str, cancel: &CancelToken) -> Result<Vec<EncryptedVolume>> {
        encrypted::find_volumes(path, cancel)
    }

    /// Lets the command line reach the window.
    pub fn set_window(&self, window: Window) {
        let _ = self.window.set(window);
    }

    /// Answers a question of the command line that is no operation on a drive.
    pub fn answer_app(&self, request: AppRequest) -> AppAnswer {
        match request {
            AppRequest::InUse { device, container, volume } => {
                let is = |wanted: &Option<String>, found: Option<&str>| wanted.as_deref().is_none_or(|w| found.is_some_and(|f| eq_ignore_case(w, f)));
                let same = |found: Option<&str>| container.is_none() || admission::same_uuid(container.as_deref(), found);
                let used = self.volumes_in_use(|m| is(&device, m.device_id.as_deref()) && is(&volume, Some(&m.volume_id)) && same(m.catalog_container_uuid.as_deref()));
                AppAnswer::of(Ok(used.join(" ")))
            }
            AppRequest::FindEncrypted { path, changes } => {
                let found = self.encrypted_volumes(&path, &CancelToken::with_timeout(Duration::from_secs(60)));
                let found = found.and_then(|all| if changes { all.into_iter().map(EncryptedVolume::writable).collect() } else { Ok(all) });
                match found {
                    Ok(found) => {
                        let encrypted = found.into_iter().map(|v| FoundEncrypted { name: v.name, profile: v.profile }).collect();
                        AppAnswer { success: true, encrypted, ..AppAnswer::default() }
                    }
                    Err(error) => AppAnswer::of(Err(error.to_string())),
                }
            }
            request => match self.window.get() {
                Some(window) => window(request),
                None => AppAnswer::of(Err("APFS Access is still starting. Try again in a moment.".into())),
            },
        }
    }

    /// Takes a locked encrypted image off the list. Its file stays as it is.
    pub fn remove_image(&self, path: &str) -> Outcome<()> {
        let cancel = CancelToken::none();
        let _command = self.engine.command(&cancel)?;
        if !self.engine.images.remove(path) {
            return refuse(codes::OPERATION_CONFLICT, "Lock the image first, then try again.");
        }
        self.engine.discover(&cancel)?;
        self.engine.publish_after(Vec::new());
        Ok(())
    }

    /// The connected drives, looked at just now.
    pub fn inventory(&self, cancel: &CancelToken) -> Result<Vec<DeviceInventory>> {
        let devices = self.engine.discover(cancel)?;
        Ok(self.engine.present(&devices, &self.engine.mounts(cancel)?))
    }

    /// Saves the drive letter a volume should get from now on.
    pub fn prefer_letter(&self, request: &DriveLetterPreferenceRequestPayload, cancel: &CancelToken) -> Outcome<String> {
        let uuid = Guid::parse(&request.volume_uuid).ok().filter(|uuid| *uuid != Guid::default());
        let mut letters = request.letter.chars();
        let letter = letters.next().filter(|c| c.is_ascii_alphabetic() && letters.next().is_none());
        let blank = request.device_id.trim().is_empty() || request.volume_id.trim().is_empty();
        let (Some(uuid), Some(letter), false) = (uuid, letter, blank) else {
            let text = "Supply exact device, volume and actual volume UUID, and one letter A-Z.";
            return refuse(codes::INVALID_ARGUMENTS, text);
        };
        if let Some(target) = &request.target {
            let same = selected_target::is_advertised(target)
                && selected_target::is_well_formed(target)
                && eq_ignore_case(&target.device_id, &request.device_id)
                && eq_ignore_case(&target.volume_id, &request.volume_id)
                && admission::same_uuid(target.volume_uuid.as_deref(), Some(&request.volume_uuid));
            if !same {
                return refuse(codes::AMBIGUOUS_TARGET, "Conflicting selected preference identity.");
            }
        }
        let _one = self.letters.enter();
        let devices = self.engine.discover(cancel).map_err(|error| Refusal {
            code: if error.is_cancelled() { codes::TIMEOUT } else { codes::OPERATION_FAILED },
            message: if error.is_cancelled() {
                "Preference processing was cancelled; refresh to confirm the saved setting before retrying.".into()
            } else {
                error.to_string()
            },
        })?;
        if self.engine.is_stopping() {
            return refuse(codes::SERVICE_UNAVAILABLE, "Service is stopping. Try again after restart.");
        }
        if let Some(target) = &request.target {
            if !selected_target::matches(&devices, target)? {
                return refuse(codes::AMBIGUOUS_TARGET, "Selected preference observation changed.");
            }
        }
        let volumes = devices.iter().flat_map(|d| d.volumes.iter().map(move |v| (d, v)));
        let mut found = volumes.filter(|(_, v)| v.device_id == request.device_id && v.volume_id == request.volume_id);
        let (device, volume) = match (found.next(), found.next()) {
            (Some(found), None) => found,
            (first, _) => {
                let code = if first.is_none() { codes::MISSING_VOLUME } else { codes::AMBIGUOUS_TARGET };
                return refuse(code, "Volume identity is stale or ambiguous. Refresh and try again.");
            }
        };
        if !admission::validate(device) {
            return refuse(codes::AMBIGUOUS_TARGET, "Topology evidence is malformed or contradictory.");
        }
        let saved = self.engine.policy.set_drive_letter_preference(volume, uuid, letter)?;
        self.engine.publish_after(Vec::new());
        if saved.success {
            return Ok(saved.message);
        }
        // The protocol codes are constants; unknown ones of the store are plain failures.
        let known = [codes::INVALID_ARGUMENTS, codes::AMBIGUOUS_TARGET, codes::OPERATION_CONFLICT, codes::SERVICE_UNAVAILABLE];
        let code = known.into_iter().find(|code| *code == saved.code).unwrap_or(codes::OPERATION_FAILED);
        refuse(code, saved.message)
    }

    fn stopped(&self, report: StopReport) {
        *self.stopped.lock().unwrap_or_else(|p| p.into_inner()) = Some(report);
    }

    /// Ends the service after a successful quit; call it once the result has reached the client.
    pub(crate) fn finish_quit(&self, result: &OperationResultPayload) {
        if result.command != names::QUIT || !result.success {
            return;
        }
        if let Some(report) = self.stopped.lock().unwrap_or_else(|p| p.into_inner()).take() {
            self.engine.status.announce_stop(report.announcement());
            self.ended.cancel();
            apfs_win::disk_events::wake();
        }
    }

    /// Quits on behalf of the window. On failure the service goes on and the text says why.
    pub fn quit(self: &Arc<Self>) -> std::result::Result<(), String> {
        let expires = Some(DateTime::utc_now().add_minutes(2));
        let result = self.submit(ControlOperationRequestPayload::new(Guid::new_v4().to_d(), names::QUIT, None, None, expires));
        self.finish_quit(&result);
        if result.success { Ok(()) } else { Err(result.diagnostic.unwrap_or(result.code)) }
    }

    /// Takes everything down when Windows ends the session; nobody is left to answer.
    pub fn shut_down(&self) -> StopReport {
        self.engine.begin_stop();
        self.operations.stop(COMMANDS_END);
        self.drives.end(COMMANDS_END);
        let report = self.engine.shut_down();
        self.engine.status.announce_stop(report.announcement());
        self.ended.cancel();
        apfs_win::disk_events::wake();
        report
    }

}

fn spawn(name: &str, work: impl FnOnce() + Send + 'static) -> Result<()> {
    std::thread::Builder::new().name(name.into()).spawn(work).map(drop).map_err(Error::from)
}
