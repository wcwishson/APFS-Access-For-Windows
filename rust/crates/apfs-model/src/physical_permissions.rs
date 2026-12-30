//! Exact, explicit physical-volume
//! write consent, separate from configured write policy, persisted in a DPAPI (user scope)
//! protected store.
//!
//! The 1.0.7 request in flight (`AsyncLocal<RequestPermission?>`) becomes an ambient slot per
//! permissions instance: inside [`request_scope`] it lives in a tokio task-local (flowing through
//! every `.await` of that future, not into spawned tasks), otherwise in a thread-local. Code that
//! runs on another thread or task without the scope sees no request, like a 1.0.7 continuation with
//! `ExecutionContext.SuppressFlow()`.
//!
//! `Resolve*` return `Cow::Borrowed` when the inputs are returned unchanged (the 1.0.7 callers test
//! `ReferenceEquals(result.Options, options)`), `Cow::Owned` for an admitted overlay.

use crate::admission;
use crate::capabilities;
use crate::drive_letters::open_checked;
use crate::error::{throw_if_cancelled, Error, Result};
use crate::capabilities::ApfsCapabilityDecision;
use crate::models::{ApfsDiscoveryTopology, DeviceInfo, DeviceInventory, NativeWriteReadiness, VolumeInfo};
use crate::net::{eq_ignore_case, is_null_or_empty, is_null_or_white_space, parse_u32_none, utf16_len, Guid};
use crate::options::ServiceHostOptions;
use crate::topology;
use crate::write_gate;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio_util::sync::CancellationToken;

pub type Resolved<'a> = (Cow<'a, ServiceHostOptions>, Cow<'a, VolumeInfo>);

/// `NormalizeDevice`: `\\.\PhysicalDrive<n>` (from `\\?\` or any casing of the prefix), else None.
pub fn normalize_device(value: Option<&str>) -> Option<String> {
    let value = value?;
    let owned;
    let value = match value.strip_prefix(r"\\?\") {
        Some(rest) => {
            owned = format!(r"\\.\{rest}");
            owned.as_str()
        }
        None => value,
    };
    const PREFIX: &str = r"\\.\PhysicalDrive";
    if !crate::net::starts_with_ignore_case(value, PREFIX) {
        return None;
    }
    // The prefix is ASCII, so a case-insensitive match spans exactly PREFIX.len() bytes.
    let index = parse_u32_none(value.get(PREFIX.len()..)?)?;
    Some(format!("{PREFIX}{index}"))
}

/// `HasConfiguredRawPermission`: configured raw writes already admit this device.
pub fn has_configured_raw_permission(options: &ServiceHostOptions, device: &str) -> bool {
    let Some(normalized) = normalize_device(Some(device)) else { return false };
    options.native_write_allow_raw_physical_devices
        && (options.native_write_hardware_pilot_device_allow_list.is_empty()
            || options
                .native_write_hardware_pilot_device_allow_list
                .iter()
                .any(|x| normalize_device(Some(crate::net::trim(x))).as_deref() == Some(normalized.as_str())))
}

/// `PermissionIdentity` (internal in 1.0.7): the persisted exact physical identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct PermissionIdentity {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub device: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub container: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume: String,
    #[serde(default)]
    pub oid: u64,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub recovery: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub source: String,
}

impl PermissionIdentity {
    pub fn is_valid(&self) -> bool {
        let guid_n = |text: &str| Guid::try_parse_exact_n(text).is_some_and(|g| !g.is_empty());
        normalize_device(Some(&self.device)).as_deref() == Some(self.device.as_str())
            && self.oid > 0
            && guid_n(&self.container)
            && guid_n(&self.volume)
            && topology::try_parse_volume_id(Some(&self.volume_id))
                .is_some_and(|(parsed, oid)| parsed == self.container && oid == self.oid)
            && !is_null_or_white_space(Some(&self.recovery))
            && utf16_len(&self.recovery) <= 1024
            && self.source.len() == 64
            && self.source.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

#[derive(Clone)]
struct Observation {
    identity: PermissionIdentity,
    volume: VolumeInfo,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct OwnerIdentity {
    identity: PermissionIdentity,
    pid: i32,
    birth: i64,
    mount_point: String,
}

/// The shared state of one request (`RequestPermission` minus its owner back-reference).
#[derive(Debug)]
struct RequestCore {
    identity: PermissionIdentity,
    pending_id: Option<Guid>,
    active: AtomicBool,
}

impl RequestCore {
    fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct State {
    observations: HashMap<String, Observation>,
    pending_owners: HashMap<OwnerIdentity, Arc<RequestCore>>,
}

struct Shared {
    store: PhysicalWritePermissionStore,
    sync: Mutex<State>,
}

/// Exact physical-volume consent manager. Cloning shares the instance.
#[derive(Clone)]
pub struct PhysicalWritePermissions {
    shared: Arc<Shared>,
}

// ---- ambient request (AsyncLocal) ----

type Ambient = HashMap<usize, Arc<RequestCore>>;

tokio::task_local! {
    static TASK_AMBIENT: RefCell<Ambient>;
}

thread_local! {
    static THREAD_AMBIENT: RefCell<Ambient> = RefCell::new(HashMap::new());
}

fn with_ambient<R>(f: impl FnOnce(&mut Ambient) -> R) -> R {
    let mut f = Some(f);
    match TASK_AMBIENT.try_with(|cell| (f.take().expect("once"))(&mut cell.borrow_mut())) {
        Ok(result) => result,
        Err(_) => THREAD_AMBIENT.with(|cell| (f.take().expect("once"))(&mut cell.borrow_mut())),
    }
}

impl PhysicalWritePermissions {
    pub fn new(path: &str) -> Result<Self> {
        Ok(PhysicalWritePermissions {
            shared: Arc::new(Shared { store: PhysicalWritePermissionStore::new(path)?, sync: Mutex::new(State::default()) }),
        })
    }

    fn key(&self) -> usize {
        Arc::as_ptr(&self.shared) as usize
    }

    fn current_request(&self) -> Option<Arc<RequestCore>> {
        let key = self.key();
        with_ambient(|ambient| ambient.get(&key).cloned())
    }

    fn set_current_request(&self, value: Option<Arc<RequestCore>>) {
        let key = self.key();
        with_ambient(|ambient| match value {
            Some(v) => {
                ambient.insert(key, v);
            }
            None => {
                ambient.remove(&key);
            }
        });
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.shared.sync.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `RetainDiscovery`: drops observations of the device whose volume is no longer present.
    pub fn retain_discovery(&self, device: &str, current_volume_ids: &HashSet<String>) {
        let Some(normalized) = normalize_device(Some(device)) else { return };
        self.state().observations.retain(|_, observation| {
            !(observation.identity.device == normalized && !current_volume_ids.contains(&observation.volume.volume_id))
        });
    }

    /// `Observe`: called only with the backend's catalog-derived row, before source-policy
    /// masking.
    pub fn observe(&self, unmasked: &VolumeInfo, topology: Option<&ApfsDiscoveryTopology>) {
        let Some(device) = normalize_device(Some(&unmasked.device_id)) else { return };
        let key = format!("{device}|{}", unmasked.volume_id);
        let identity = identity(unmasked, topology);
        let mut state = self.state();
        state.observations.remove(&key);
        if let Some(identity) = identity {
            state.observations.insert(key, Observation { identity, volume: unmasked.clone() });
        }
    }

    /// `Resolve(options, volume)`: the admitted overlay when a confirmed (or this request's
    /// pending) permission matches the current observation.
    pub fn resolve<'a>(&self, options: &'a ServiceHostOptions, volume: &'a VolumeInfo) -> Resolved<'a> {
        self.resolve_core(options, volume, true)
    }

    /// `ResolveForDiscovery`: as `resolve`, ignoring the request in flight.
    pub fn resolve_for_discovery<'a>(&self, options: &'a ServiceHostOptions, volume: &'a VolumeInfo) -> Resolved<'a> {
        self.resolve_core(options, volume, false)
    }

    fn resolve_core<'a>(&self, options: &'a ServiceHostOptions, volume: &'a VolumeInfo, include_request: bool) -> Resolved<'a> {
        let unchanged = (Cow::Borrowed(options), Cow::Borrowed(volume));
        let Some(observation) = self.find(volume) else { return unchanged };
        let Some(overlay) = policy_allows(options, &observation) else { return unchanged };
        let request = if include_request { self.current_request() } else { None };
        let pending = request.filter(|r| r.active() && r.identity == observation.identity).and_then(|r| r.pending_id);
        if !self.shared.store.contains(&observation.identity, pending) {
            return unchanged;
        }
        (Cow::Owned(overlay), Cow::Owned(restore(volume, &observation.volume)))
    }

    /// `RetainOwner`: binds the request in flight to the exact host incarnation it launched.
    pub fn retain_owner(&self, volume: &VolumeInfo, pid: i32, birth: i64, mount_point: &str) {
        let request = self.current_request();
        let observation = self.find(volume);
        let Some(request) = request else { return };
        if pid <= 0 || birth <= 0 || mount_point.is_empty() || !request.active() {
            return;
        }
        let Some(observation) = observation.filter(|o| o.identity == request.identity) else { return };
        let key = OwnerIdentity { identity: observation.identity, pid, birth, mount_point: mount_point.to_string() };
        self.state().pending_owners.insert(key, request);
    }

    /// `ResolveCensus`: a dormant peer of an admitted writer participates in the all-volume
    /// checkpoint census, never namespace activation.
    pub fn resolve_census<'a>(
        &self,
        options: &'a ServiceHostOptions,
        selected: &'a VolumeInfo,
        peer: &'a VolumeInfo,
    ) -> Resolved<'a> {
        let admitted = self.resolve(options, selected);
        let a = self.find(selected);
        let b = self.find(peer);
        match (admitted.0, a, b) {
            (Cow::Owned(overlay), Some(a), Some(b))
                if a.identity.source == b.identity.source
                    && a.identity.container == b.identity.container
                    && policy_allows(options, &b).is_some() =>
            {
                (Cow::Owned(overlay), Cow::Owned(restore(peer, &b.volume)))
            }
            _ => self.resolve(options, peer),
        }
    }

    /// `Begin`: records a pending permission for the current exact identity and makes it the
    /// request in flight.
    pub fn begin(&self, options: &ServiceHostOptions, volume: &VolumeInfo, token: &CancellationToken) -> Result<RequestPermission> {
        throw_if_cancelled(token)?;
        let observation = self.find(volume).filter(|o| policy_allows(options, o).is_some()).ok_or_else(|| {
            Error::io(
                "PhysicalWritePermissionRefused: A unique supported current physical catalog identity and configured write policy are required.",
            )
        })?;
        let pending = self.shared.store.begin(&observation.identity, token)?;
        let core = Arc::new(RequestCore { identity: observation.identity, pending_id: pending, active: AtomicBool::new(true) });
        let parent = self.current_request();
        self.set_current_request(Some(core.clone()));
        Ok(RequestPermission { owner: self.clone(), core, parent })
    }

    fn find(&self, volume: &VolumeInfo) -> Option<Observation> {
        let device = normalize_device(Some(&volume.device_id))?;
        let state = self.state();
        let row = state.observations.get(&format!("{device}|{}", volume.volume_id))?;
        same_volume(&row.volume, volume).then(|| row.clone())
    }
}

/// One explicit permission request. Dropping it is `Dispose`: the request stops being active,
/// its retained owners are released and the ambient request returns to its parent. A failed
/// pending record stays inert on disk, including after restart.
pub struct RequestPermission {
    owner: PhysicalWritePermissions,
    core: Arc<RequestCore>,
    parent: Option<Arc<RequestCore>>,
}

impl std::fmt::Debug for RequestPermission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestPermission").field("is_new", &self.is_new()).finish_non_exhaustive()
    }
}

impl RequestPermission {
    /// `IsNew`: a pending record was created (no confirmed permission existed).
    pub fn is_new(&self) -> bool {
        self.core.pending_id.is_some()
    }

    pub fn retains_owner(&self, pid: i32, birth: i64, mount_point: &str) -> bool {
        let state = self.owner.state();
        self.core.active()
            && state
                .pending_owners
                .get(&OwnerIdentity { identity: self.core.identity.clone(), pid, birth, mount_point: mount_point.to_string() })
                .is_some_and(|request| Arc::ptr_eq(request, &self.core))
    }

    /// `Confirm`: commits the pending record once the operation completed.
    pub fn confirm(&self, options: &ServiceHostOptions, current: &VolumeInfo, token: &CancellationToken) -> Result<()> {
        throw_if_cancelled(token)?;
        let observation = self.owner.find(current);
        let same = observation
            .filter(|o| self.core.active() && o.identity == self.core.identity && policy_allows(options, o).is_some());
        if same.is_none() {
            return Err(Error::io("PhysicalWritePermissionIdentityChanged"));
        }
        self.owner.shared.store.confirm(&self.core.identity, self.core.pending_id, token)
    }
}

impl Drop for RequestPermission {
    fn drop(&mut self) {
        self.core.active.store(false, Ordering::SeqCst);
        self.owner.state().pending_owners.retain(|_, request| !Arc::ptr_eq(request, &self.core));
        if self.owner.current_request().is_some_and(|current| Arc::ptr_eq(&current, &self.core)) {
            self.owner.set_current_request(self.parent.take());
        }
    }
}

fn same_volume(a: &VolumeInfo, b: &VolumeInfo) -> bool {
    a.volume_id == b.volume_id
        && a.catalog_volume_id == b.catalog_volume_id
        && uuid(a.catalog_container_uuid.as_deref()) == uuid(b.catalog_container_uuid.as_deref())
        && uuid(a.catalog_volume_uuid.as_deref()) == uuid(b.catalog_volume_uuid.as_deref())
        && a.catalog_volume_object_id == b.catalog_volume_object_id
        && a.recovery_identity == b.recovery_identity
        && a.catalog_decision == b.catalog_decision
        && a.is_encrypted == b.is_encrypted
        && a.catalog_auto_mount_allowed == b.catalog_auto_mount_allowed
        && a.catalog_reasons.as_deref().unwrap_or_default() == b.catalog_reasons.as_deref().unwrap_or_default()
}

fn restore(current: &VolumeInfo, original: &VolumeInfo) -> VolumeInfo {
    VolumeInfo {
        supports_read_write: original.supports_read_write,
        supports_native_write: original.supports_native_write,
        native_write_readiness: original.native_write_readiness,
        native_write_admission_block_reason: original.native_write_admission_block_reason.clone(),
        write_block_reason: original.write_block_reason.clone(),
        write_incompatibilities: original.write_incompatibilities.clone(),
        write_unsupported_features: original.write_unsupported_features.clone(),
        ..current.clone()
    }
}

/// `PolicyAllows`: the one-device overlay when configured policy admits this observation.
fn policy_allows(options: &ServiceHostOptions, observation: &Observation) -> Option<ServiceHostOptions> {
    let overlay = options.with_physical_write_permission(&observation.identity.device);
    let allow_list = &options.native_write_hardware_pilot_device_allow_list;
    if !eq_ignore_case(&options.backend_mode, "Native")
        || !eq_ignore_case(&options.write_backend_mode, "Native")
        || !allow_list.is_empty()
            && !allow_list.iter().any(|x| {
                normalize_device(Some(crate::net::trim(x))).as_deref() == Some(observation.identity.device.as_str())
            })
    {
        return None;
    }
    write_gate::evaluate_for_volume(&overlay, &observation.volume).allow_write.then_some(overlay)
}

/// `Uuid`: any `Guid.TryParse` spelling of a nonzero GUID, as 32 lowercase hex.
fn uuid(value: Option<&str>) -> Option<String> {
    Guid::try_parse(value?).filter(|g| !g.is_empty()).map(|g| g.to_n())
}

/// The anonymous object whose UPPERCASE hex SHA-256 is the permission `Source` (System.Text.Json
/// default options: these exact member names and order).
#[derive(Serialize)]
struct SourceMaterial<'a> {
    device: &'a str,
    #[serde(rename = "diskUuid")]
    disk_uuid: &'a str,
    #[serde(rename = "SizeBytes")]
    size_bytes: i64,
    #[serde(rename = "partitionUuid")]
    partition_uuid: &'a str,
    #[serde(rename = "StartByte")]
    start_byte: i64,
    #[serde(rename = "PartitionSize")]
    partition_size: i64,
    #[serde(rename = "storeUuid")]
    store_uuid: &'a str,
    #[serde(rename = "OffsetBytes")]
    offset_bytes: i64,
    #[serde(rename = "StoreSize")]
    store_size: i64,
    #[serde(rename = "BlockSizeBytes")]
    block_size_bytes: Option<i64>,
    #[serde(rename = "TotalBlocks")]
    total_blocks: Option<u64>,
    #[serde(rename = "containerUuid")]
    container_uuid: &'a str,
}

/// `Identity(v, topology)`: the exact supported physical identity, or None.
pub fn identity(v: &VolumeInfo, topology: Option<&ApfsDiscoveryTopology>) -> Option<PermissionIdentity> {
    let topology = topology?;
    let device = normalize_device(Some(&v.device_id))?;
    if normalize_device(Some(&topology.device_id)).as_deref() != Some(device.as_str())
        || v.registered_image.is_some()
        || v.encryption_state.is_some()
        || v.is_encrypted
        || !v.supports_explorer_mount
        || !v.supports_native_write
        || !v.supports_read_write
        || !matches!(v.native_write_readiness, NativeWriteReadiness::BootstrapReady | NativeWriteReadiness::MutationReady)
        || v.catalog_decision != Some(ApfsCapabilityDecision::Writable)
        || v.catalog_auto_mount_allowed != Some(true)
        || !v.catalog_reasons.as_ref().is_some_and(|r| r.is_empty())
        || !is_null_or_empty(v.native_write_admission_block_reason.as_deref())
        || v.write_incompatibilities.as_ref().is_some_and(|x| !x.is_empty())
        || v.write_unsupported_features.as_ref().is_some_and(|x| !x.is_empty())
        || matches!(v.catalog_volume_object_id, None | Some(0))
        || v.catalog_volume_id.as_deref() != Some(v.volume_id.as_str())
    {
        return None;
    }
    let container_uuid = uuid(v.catalog_container_uuid.as_deref())?;
    let volume_uuid = uuid(v.catalog_volume_uuid.as_deref())?;
    let recovery = v.recovery_identity.as_deref().filter(|r| !is_null_or_white_space(Some(r)) && utf16_len(r) <= 1024)?;
    let (parsed_uuid, oid) = topology::try_parse_volume_id(Some(&v.volume_id))?;
    if parsed_uuid != container_uuid || Some(oid) != v.catalog_volume_object_id {
        return None;
    }
    let inventory = DeviceInventory {
        device: DeviceInfo {
            device_id: v.device_id.clone(),
            display_name: "physical permission observation".into(),
            is_connected: true,
        },
        volumes: vec![v.clone()],
        topology: Some(topology.clone()),
    };
    if !admission::validate(&inventory) {
        return None;
    }
    let s = &topology.snapshot;
    let disks: Vec<_> =
        s.disks.iter().filter(|d| normalize_device(Some(&d.device_identifier)).as_deref() == Some(device.as_str())).collect();
    let volumes: Vec<_> = s.volumes.iter().filter(|x| Some(x.id.as_str()) == v.catalog_volume_id.as_deref()).collect();
    if s.disks.len() != 1
        || disks.len() != 1
        || volumes.len() != 1
        || s.volumes.iter().filter(|x| uuid(Some(&x.uuid)).as_deref() == Some(volume_uuid.as_str())).count() != 1
    {
        return None;
    }
    let (disk, volume) = (disks[0], volumes[0]);
    let containers: Vec<_> = s.containers.iter().filter(|x| x.id == volume.container_id).collect();
    if containers.len() != 1
        || uuid(Some(&volume.uuid)).as_deref() != Some(volume_uuid.as_str())
        || volume.object_id != oid.to_string()
        || volume.locked
        || volume.encryption_mode != "none"
        || !matches!(volume.role_raw, 0 | 64)
        || volume.group_id.is_some()
        || volume.group_uuid.is_some()
    {
        return None;
    }
    let container = containers[0];
    let capability = capabilities::evaluate(volume, container);
    if container.fusion
        || uuid(Some(&container.uuid)).as_deref() != Some(container_uuid.as_str())
        || container.store_ids.len() != 1
        || container.volume_ids.iter().filter(|x| **x == volume.id).count() != 1
        || !(capability.decision == ApfsCapabilityDecision::Writable && capability.auto_mount_allowed)
    {
        return None;
    }
    let stores: Vec<_> =
        s.stores.iter().filter(|x| x.id == container.store_ids[0] && x.container_id == container.id).collect();
    if stores.len() != 1 {
        return None;
    }
    let store = stores[0];
    let partitions: Vec<_> = s.partitions.iter().filter(|x| x.id == store.partition_id && x.disk_id == disk.id).collect();
    let disk_uuid = uuid(disk.uuid.as_deref());
    let store_uuid = uuid(Some(&store.uuid));
    if partitions.len() != 1
        || disk_uuid.is_none()
        || store_uuid.is_none()
        || disk.size_bytes <= 0
        || store.size_bytes <= 0
        || store.offset_bytes < 0
        || !store.block_size_bytes.is_some_and(|b| b > 0)
        || matches!(store.total_blocks, None | Some(0))
        || topology.disk_ids.len() != 1
        || topology.disk_ids[0] != disk.id
    {
        return None;
    }
    let partition = partitions[0];
    let partition_uuid = uuid(Some(&partition.uuid))?;
    if partition.start_byte < 0
        || partition.size_bytes <= 0
        || uuid(Some(&partition.type_guid)).as_deref() != Some("7c3457ef000011aaaa1100306543ecac")
        || partition.start_byte > disk.size_bytes
        || partition.size_bytes > disk.size_bytes - partition.start_byte
        || store.offset_bytes < partition.start_byte
        || store.offset_bytes - partition.start_byte > partition.size_bytes
        || store.size_bytes > partition.size_bytes - (store.offset_bytes - partition.start_byte)
    {
        return None;
    }
    let source = source_hash(&SourceMaterial {
        device: &device,
        disk_uuid: disk_uuid.as_deref().expect("checked"),
        size_bytes: disk.size_bytes,
        partition_uuid: &partition_uuid,
        start_byte: partition.start_byte,
        partition_size: partition.size_bytes,
        store_uuid: store_uuid.as_deref().expect("checked"),
        offset_bytes: store.offset_bytes,
        store_size: store.size_bytes,
        block_size_bytes: store.block_size_bytes,
        total_blocks: store.total_blocks,
        container_uuid: &container_uuid,
    });
    Some(PermissionIdentity {
        device,
        container: container_uuid,
        volume: volume_uuid,
        oid,
        volume_id: v.volume_id.clone(),
        recovery: recovery.to_string(),
        source,
    })
}

fn source_hash(material: &SourceMaterial<'_>) -> String {
    crate::net::hex_upper(&crate::net::sha256(crate::wire::to_json(material).as_bytes()))
}

// ---- PhysicalWritePermissionStore ----

const MAXIMUM_BYTES: usize = 256 * 1024;
const DESCRIPTION: &str = "APFS Access selected physical-volume permission v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Entry {
    #[serde(default)]
    identity: Option<PermissionIdentity>,
    #[serde(default)]
    pending_id: Option<Guid>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Envelope {
    #[serde(default)]
    version: i32,
    #[serde(default)]
    protected: Option<String>,
}

/// One store file per full path; every instance on the same path shares one gate.
pub(crate) struct PhysicalWritePermissionStore {
    path: String,
    gate: Arc<Mutex<()>>,
}

fn store_gate(path: &str) -> Arc<Mutex<()>> {
    static GATES: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let mut gates = GATES.get_or_init(Default::default).lock().unwrap_or_else(|p| p.into_inner());
    gates.entry(crate::net::to_upper_invariant(path)).or_default().clone()
}

impl PhysicalWritePermissionStore {
    pub(crate) fn new(path: &str) -> Result<Self> {
        let path = crate::net::get_full_path(path)?;
        let gate = store_gate(&path);
        Ok(PhysicalWritePermissionStore { path, gate })
    }

    pub(crate) fn contains(&self, identity: &PermissionIdentity, pending_id: Option<Guid>) -> bool {
        let result = self.with_state(
            |rows| {
                Ok((
                    false,
                    rows.iter().any(|r| {
                        r.identity.as_ref() == Some(identity) && (r.pending_id.is_none() || r.pending_id == pending_id)
                    }),
                ))
            },
            &CancellationToken::new(),
        );
        // 1.0.7 catches only store errors here; no other failure can arise on this path.
        result.unwrap_or(false)
    }

    pub(crate) fn begin(&self, identity: &PermissionIdentity, token: &CancellationToken) -> Result<Option<Guid>> {
        self.with_state(
            |rows| {
                if rows.iter().any(|r| r.identity.as_ref() == Some(identity) && r.pending_id.is_none()) {
                    return Ok((false, None));
                }
                rows.retain(|r| !(r.identity.as_ref() == Some(identity) && r.pending_id.is_some()));
                if rows.len() >= 128 {
                    return Err(Error::io("PhysicalWritePermissionStoreFull"));
                }
                let pending = Guid::new_v4();
                rows.push(Entry { identity: Some(identity.clone()), pending_id: Some(pending) });
                Ok((true, Some(pending)))
            },
            token,
        )
    }

    pub(crate) fn confirm(&self, identity: &PermissionIdentity, pending_id: Option<Guid>, token: &CancellationToken) -> Result<()> {
        self.with_state(
            |rows| {
                let index = rows
                    .iter()
                    .position(|r| r.identity.as_ref() == Some(identity) && r.pending_id == pending_id)
                    .ok_or_else(|| Error::io("PhysicalWritePermissionPendingRecordChanged"))?;
                if pending_id.is_none() {
                    return Ok((false, ()));
                }
                rows[index] = Entry { identity: Some(identity.clone()), pending_id: None };
                Ok((true, ()))
            },
            token,
        )
    }

    fn with_state<T>(
        &self,
        action: impl FnOnce(&mut Vec<Entry>) -> Result<(bool, T)>,
        token: &CancellationToken,
    ) -> Result<T> {
        let _gate = self.gate.lock().unwrap_or_else(|p| p.into_inner());
        throw_if_cancelled(token)?;
        let mut temporary: Option<String> = None;
        let result = self.with_state_core(action, token, &mut temporary);
        if let Some(temp) = temporary {
            crate::win::delete_quietly(&temp);
        }
        result
    }

    fn with_state_core<T>(
        &self,
        action: impl FnOnce(&mut Vec<Entry>) -> Result<(bool, T)>,
        token: &CancellationToken,
        temporary: &mut Option<String>,
    ) -> Result<T> {
        let directory = crate::net::get_directory_name(&self.path).unwrap_or_default();
        let mut pinned = Vec::new();
        for ancestor in crate::net::directory_chain(&directory)?.into_iter().rev() {
            throw_if_cancelled(token)?;
            pinned.push(open_checked(&ancestor, true)?);
        }
        let _lease = crate::win::create_lease(&format!("{}.lock", self.path))?;
        let mut rows = match open_checked(&self.path, false) {
            Ok(handle) => read_rows(handle)?,
            Err(Error::FileNotFound(_)) => Vec::new(),
            Err(error) => return Err(error),
        };
        throw_if_cancelled(token)?;
        let (write, result) = action(&mut rows)?;
        if !write {
            return Ok(result);
        }
        let payload = crate::wire::to_json(&rows);
        let protected = crate::win::dpapi(payload.as_bytes(), false, DESCRIPTION)?;
        let output = crate::wire::to_json(&Envelope { version: 1, protected: Some(base64_encode(&protected)) });
        if output.len() > MAXIMUM_BYTES {
            return Err(Error::io("PhysicalWritePermissionStoreTooLarge"));
        }
        let temp = crate::net::path_combine(&[&directory, &format!(".physical-write-permissions-{}.tmp", Guid::new_v4().to_n())]);
        *temporary = Some(temp.clone());
        {
            let mut stream = crate::win::create_new_exclusive(&temp)?;
            crate::win::write_durable(&mut stream, output.as_bytes())?;
        }
        throw_if_cancelled(token)?;
        crate::win::move_file_replace(&temp, &self.path)?;
        *temporary = None;
        drop(pinned);
        Ok(result)
    }
}

fn read_rows(handle: std::os::windows::io::OwnedHandle) -> Result<Vec<Entry>> {
    use std::io::Read;
    let mut stream = std::fs::File::from(handle);
    if stream.metadata()?.len() > MAXIMUM_BYTES as u64 {
        return Err(Error::io("PhysicalWritePermissionStoreTooLarge"));
    }
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    let json = |message: &str| Error::Json(message.to_string());
    let text = std::str::from_utf8(&bytes).map_err(|_| json("Invalid permission envelope."))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let strict = apfs_json::ReadOptions::default();
    let envelope: Envelope = apfs_json::from_str(text, &strict).map_err(|e| Error::Json(e.to_string()))?;
    let protected = match envelope.protected {
        Some(p) if envelope.version == 1 && !p.is_empty() => p,
        _ => return Err(json("Invalid permission envelope.")),
    };
    let encrypted = base64_decode(&protected)?;
    let payload = crate::win::dpapi(&encrypted, true, DESCRIPTION)?;
    if payload.len() > MAXIMUM_BYTES {
        return Err(json("Permission payload too large."));
    }
    let text = std::str::from_utf8(&payload).map_err(|_| json("Missing permission payload."))?;
    let rows: Option<Vec<Entry>> = apfs_json::from_str(text, &strict).map_err(|e| Error::Json(e.to_string()))?;
    let rows = rows.ok_or_else(|| json("Missing permission payload."))?;
    let valid = rows.len() <= 128
        && rows.iter().all(|r| {
            r.identity.as_ref().is_some_and(PermissionIdentity::is_valid) && r.pending_id.is_none_or(|g| !g.is_empty())
        })
        && rows.iter().enumerate().all(|(i, r)| !rows[..i].iter().any(|o| o.identity == r.identity));
    if !valid {
        return Err(json("Invalid or duplicate permission identity."));
    }
    Ok(rows)
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `Convert.ToBase64String`.
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(BASE64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `Convert.FromBase64String`: white space ignored, padding required, else FormatException.
pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let format = || {
        Error::Format(
            "The input is not a valid Base-64 string as it contains a non-base 64 character, more than two padding characters, or an illegal character among the padding characters."
                .into(),
        )
    };
    let symbols: Vec<u8> = text.bytes().filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n')).collect();
    if !symbols.len().is_multiple_of(4) {
        return Err(format());
    }
    let padding = symbols.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return Err(format());
    }
    let mut out = Vec::with_capacity(symbols.len() / 4 * 3);
    let body = &symbols[..symbols.len() - padding];
    let mut bits = 0u32;
    let mut count = 0;
    for &b in body {
        let value = BASE64.iter().position(|c| *c == b).ok_or_else(format)? as u32;
        bits = bits << 6 | value;
        count += 1;
        if count == 4 {
            out.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
            bits = 0;
            count = 0;
        }
    }
    match count {
        0 => {}
        2 => out.push((bits >> 4) as u8),
        3 => out.extend([(bits >> 10) as u8, (bits >> 2) as u8]),
        _ => return Err(format()),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_physical_drive_spellings() {
        assert_eq!(normalize_device(Some(r"\\?\PHYSICALDRIVE007")).as_deref(), Some(r"\\.\PhysicalDrive7"));
        assert_eq!(normalize_device(Some(r"\\.\physicaldrive12")).as_deref(), Some(r"\\.\PhysicalDrive12"));
        assert_eq!(normalize_device(Some(r"\\.\PhysicalDrive-1")), None);
        assert_eq!(normalize_device(Some(r"\\.\PhysicalDrive4294967296")), None);
        assert_eq!(normalize_device(Some(r"\\.\PhysicalDrive")), None);
        assert_eq!(normalize_device(Some(r"D:\image.apfs")), None);
        assert_eq!(normalize_device(None), None);
    }

    #[test]
    fn base64_round_trips_like_convert() {
        for len in 0..10 {
            let bytes: Vec<u8> = (0..len as u8).map(|b| b.wrapping_mul(37)).collect();
            assert_eq!(base64_decode(&base64_encode(&bytes)).unwrap(), bytes);
        }
        assert_eq!(base64_encode(b"Man"), "TWFu");
        assert_eq!(base64_encode(b"Ma"), "TWE=");
        assert!(base64_decode("TWE").is_err());
        assert!(base64_decode("T===").is_err());
        assert_eq!(base64_decode(" TW\r\nE= ").unwrap(), b"Ma");
    }
}
