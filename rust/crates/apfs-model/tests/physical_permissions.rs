//! The DPAPI-protected store is real.
//!
//! `ExecutionContext.SuppressFlow` + `Task.Run` (an unrelated request context) maps to a fresh
//! thread, whose ambient request is empty.

use apfs_model::capabilities::ApfsCapabilityDecision;
use apfs_model::models::{ApfsDiscoveryTopology, NativeWriteReadiness, VolumeInfo};
use apfs_model::net::Guid;
use apfs_model::options::ServiceHostOptions;
use apfs_model::physical_permissions::{PhysicalWritePermissions, Resolved};
use apfs_model::write_gate;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

const DEVICE: &str = r"\\.\PhysicalDrive900";
const CONTAINER: &str = "cdcdcdcdcdcd4dcd8dcdcdcdcdcdcdcd";
const VOLUME_UUID: &str = "abababababab4bab8bababababababab";
const DISK: &str = "apfs-disk:permission-unit";

struct Fixture {
    root: PathBuf,
    options: ServiceHostOptions,
    volume: VolumeInfo,
    topology: ApfsDiscoveryTopology,
}

fn base_options() -> ServiceHostOptions {
    ServiceHostOptions {
        backend_mode: "Native".into(),
        auto_mount_enabled: true,
        enable_native_write: true,
        write_rollout_channel: "Pilot".into(),
        write_backend_mode: "Native".into(),
        native_write_promotion_policy: "CanonicalImage".into(),
        read_write_mode: "RwWithRoFallback".into(),
        native_auto_remount_on_reconnect: false,
        native_write_allow_raw_physical_devices: false,
        ..ServiceHostOptions::default()
    }
}

fn base_volume() -> VolumeInfo {
    let id = format!("apfs-vol:{CONTAINER}:101");
    let mut v = VolumeInfo::new(id.clone(), DEVICE, "Selected", true);
    v.supports_native_write = true;
    v.native_write_readiness = NativeWriteReadiness::BootstrapReady;
    v.recovery_identity = Some("physical-unit-recovery-101".into());
    v.catalog_volume_id = Some(id);
    v.catalog_container_uuid = Some(CONTAINER.into());
    v.catalog_volume_object_id = Some(101);
    v.catalog_decision = Some(ApfsCapabilityDecision::Writable);
    v.catalog_reasons = Some(vec![]);
    v.catalog_auto_mount_allowed = Some(true);
    v.catalog_volume_uuid = Some(VOLUME_UUID.into());
    v
}

fn base_topology(volume_id: &str) -> ApfsDiscoveryTopology {
    let partition_uuid = "12345678-1234-4234-8234-123456789abc";
    let cid = format!("apfs-container:{CONTAINER}");
    let sid = format!("apfs-store:{partition_uuid}");
    let pid = format!("apfs-part:{partition_uuid}");
    let snapshot = json!({
        "disks": [{"id": DISK, "deviceIdentifier": DEVICE, "uuid": "fedcba98-7654-4321-8abc-123456789abc", "sizeBytes": 64i64 << 20}],
        "partitions": [{"id": pid, "uuid": partition_uuid, "diskId": DISK, "index": 1, "startByte": 1i64 << 20,
            "sizeBytes": 32i64 << 20, "typeGuid": "7C3457EF-0000-11AA-AA11-00306543ECAC", "usage": "Apple_APFS"}],
        "stores": [{"id": sid, "uuid": CONTAINER, "partitionId": pid, "containerId": cid, "offsetBytes": 1i64 << 20,
            "sizeBytes": 32i64 << 20, "blockSizeBytes": 4096, "totalBlocks": 8192}],
        "containers": [{"id": cid, "uuid": CONTAINER, "blockSizeBytes": 4096, "storeIds": [sid], "volumeIds": [volume_id],
            "fusion": false, "checkpointXid": "10", "compatibleFeatureBits": [], "unknownFeatureBits": [],
            "incompatibleFeatureBits": [], "readonlyFeatureBits": []}],
        "volumes": [{"id": volume_id, "uuid": VOLUME_UUID, "objectId": "101", "containerId": cid, "name": "Selected",
            "nameUtf8Valid": true, "roles": ["data"], "roleRaw": 0, "groupId": null, "caseMode": "insensitive",
            "encryptionMode": "none", "locked": false, "compatibleFeatureBits": [], "unknownFeatureBits": [],
            "incompatibleFeatureBits": [], "superblockBlock": "22", "superblockXid": "10", "readonlyFeatureBits": []}],
        "groups": []
    });
    serde_json::from_value(json!({"Generation": 1, "DeviceId": DEVICE, "DiskIds": [DISK], "Snapshot": snapshot})).unwrap()
}

impl Fixture {
    fn new() -> Fixture {
        let root = std::env::temp_dir().join(format!("physical-permission-unit-{}", Guid::new_v4().to_n()));
        std::fs::create_dir_all(&root).unwrap();
        let volume = base_volume();
        let topology = base_topology(&volume.volume_id);
        Fixture { root, options: base_options(), volume, topology }
    }

    fn store_path(&self) -> String {
        self.root.join("permissions.json").to_string_lossy().into_owned()
    }

    fn manager(&self) -> PhysicalWritePermissions {
        let manager = PhysicalWritePermissions::new(&self.store_path()).unwrap();
        manager.observe(&self.volume, Some(&self.topology));
        manager
    }

    /// Edits the topology snapshot through its JSON form (1.0.7 `with` expressions).
    fn edit_snapshot(&mut self, edit: impl FnOnce(&mut Value)) {
        let mut value = serde_json::to_value(&self.topology.snapshot).unwrap();
        edit(&mut value);
        self.topology.snapshot = serde_json::from_value(value).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn mask(v: &VolumeInfo) -> VolumeInfo {
    let mut v = v.clone();
    v.supports_read_write = false;
    v.supports_native_write = false;
    v.native_write_readiness = NativeWriteReadiness::Unavailable;
    v.native_write_admission_block_reason = Some("raw source requires explicit permission".into());
    v.write_block_reason = Some("raw source requires explicit permission".into());
    v
}

/// `Assert.Same(f.Options, resolved.Options)`.
fn unchanged(resolved: &Resolved<'_>) -> bool {
    matches!(resolved.0, Cow::Borrowed(_))
}

fn token() -> CancellationToken {
    CancellationToken::new()
}

fn grant(f: &Fixture, manager: &PhysicalWritePermissions) {
    let request = manager.begin(&f.options, &f.volume, &token()).unwrap();
    request.confirm(&f.options, &f.volume, &token()).unwrap();
}

#[test]
fn explicit_permission_commits_only_after_completion_and_survives_restart_without_mutating_options() {
    let f = Fixture::new();
    let manager = f.manager();
    let masked = mask(&f.volume);
    assert!(unchanged(&manager.resolve(&f.options, &masked)));
    assert!(!std::path::Path::new(&f.store_path()).exists());
    {
        let request = manager.begin(&f.options, &masked, &token()).unwrap();
        assert!(std::path::Path::new(&f.store_path()).exists());
        let admitted = manager.resolve(&f.options, &masked);
        assert!(!unchanged(&admitted));
        assert!(write_gate::evaluate_for_volume(&admitted.0, &admitted.1).allow_write);
        assert_eq!(vec![DEVICE.to_string()], admitted.0.native_write_hardware_pilot_device_allow_list);
        assert_eq!(f.options.native_write_pilot_volume_allow_list, admitted.0.native_write_pilot_volume_allow_list);
        assert!(unchanged(&f.manager().resolve(&f.options, &masked)));
        assert!(unchanged(&manager.resolve_for_discovery(&f.options, &masked)));
        let unrelated = std::thread::scope(|scope| scope.spawn(|| unchanged(&manager.resolve(&f.options, &masked))).join().unwrap());
        assert!(unrelated);
        request.confirm(&f.options, &masked, &token()).unwrap();
    }
    assert!(f.manager().resolve(&f.options, &masked).0.native_write_allow_raw_physical_devices);
    assert!(!f.options.native_write_allow_raw_physical_devices);
    assert!(f.options.native_write_hardware_pilot_device_allow_list.is_empty());
    assert!(!std::fs::read_to_string(f.store_path()).unwrap().contains(VOLUME_UUID));
}

#[test]
fn persisted_permission_refuses_changed_identity() {
    for change in ["volume", "oid", "recovery", "disk", "partition", "geometry", "device", "container"] {
        let mut f = Fixture::new();
        grant(&f, &f.manager());
        match change {
            "volume" => {
                f.volume.catalog_volume_uuid = Some("f".repeat(32));
                f.edit_snapshot(|s| s["volumes"][0]["uuid"] = json!("f".repeat(32)));
            }
            "oid" => f.volume.catalog_volume_object_id = Some(102),
            "recovery" => f.volume.recovery_identity = Some("changed".into()),
            "container" => f.volume.catalog_container_uuid = Some("f".repeat(32)),
            "disk" => f.edit_snapshot(|s| s["disks"][0]["uuid"] = json!(Guid::new_v4().to_d())),
            "partition" => f.edit_snapshot(|s| s["partitions"][0]["uuid"] = json!(Guid::new_v4().to_d())),
            "geometry" => f.edit_snapshot(|s| s["stores"][0]["sizeBytes"] = json!((32i64 << 20) - 4096)),
            "device" => f.volume.device_id = r"\\.\PhysicalDrive901".into(),
            _ => unreachable!(),
        }
        let restarted = f.manager();
        assert!(unchanged(&restarted.resolve(&f.options, &mask(&f.volume))), "{change}");
    }
}

#[test]
fn catalog_cannot_be_promoted_by_permission() {
    for refusal in ["system", "backup", "fusion", "encrypted", "unknown", "readonly", "ambiguous", "untrusted"] {
        let mut f = Fixture::new();
        match refusal {
            "system" | "backup" => f.edit_snapshot(|s| s["volumes"][0]["roles"] = json!([refusal])),
            "fusion" => f.edit_snapshot(|s| s["containers"][0]["fusion"] = json!(true)),
            "encrypted" => f.edit_snapshot(|s| s["volumes"][0]["encryptionMode"] = json!("password")),
            "unknown" => f.edit_snapshot(|s| s["volumes"][0]["unknownFeatureBits"] = json!(["0x8000"])),
            "readonly" => f.edit_snapshot(|s| s["volumes"][0]["readonlyFeatureBits"] = json!(["0x8000"])),
            "ambiguous" => f.edit_snapshot(|s| {
                let disk = s["disks"][0].clone();
                s["disks"] = json!([disk.clone(), disk]);
            }),
            "untrusted" => f.volume.catalog_decision = Some(ApfsCapabilityDecision::Readable),
            _ => unreachable!(),
        }
        let manager = f.manager();
        let error = manager.begin(&f.options, &f.volume, &token()).unwrap_err();
        assert!(matches!(error, apfs_model::error::Error::Io(_)), "{refusal}: {error:?}");
        assert!(!std::path::Path::new(&f.store_path()).exists(), "{refusal}");
    }
}

#[test]
fn consent_preserves_administrative_and_pilot_policies() {
    for policy in ["disabled", "rollout", "pilot", "hardware", "backend", "promotion"] {
        let mut f = Fixture::new();
        let manager = f.manager();
        grant(&f, &manager);
        match policy {
            "disabled" => f.options.enable_native_write = false,
            "rollout" => f.options.write_rollout_channel = "Disabled".into(),
            "pilot" => f.options.native_write_pilot_volume_allow_list = vec!["other-volume".into()],
            "hardware" => f.options.native_write_hardware_pilot_device_allow_list = vec![r"\\.\PhysicalDrive901".into()],
            "backend" => f.options.write_backend_mode = "Overlay".into(),
            "promotion" => f.options.native_write_promotion_policy = "ScaffoldOnly".into(),
            _ => unreachable!(),
        }
        assert!(unchanged(&manager.resolve(&f.options, &f.volume)), "{policy}");
        let error = manager.begin(&f.options, &f.volume, &token()).unwrap_err();
        assert!(matches!(error, apfs_model::error::Error::Io(_)), "{policy}");
    }
}

#[test]
fn cancellation_or_abandonment_never_creates_restart_permission() {
    let f = Fixture::new();
    let manager = f.manager();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(manager.begin(&f.options, &f.volume, &cancelled), Err(apfs_model::error::Error::OperationCanceled)));
    assert!(!std::path::Path::new(&f.store_path()).exists());
    {
        let request = manager.begin(&f.options, &f.volume, &token()).unwrap();
        assert!(matches!(
            request.confirm(&f.options, &f.volume, &cancelled),
            Err(apfs_model::error::Error::OperationCanceled)
        ));
    }
    assert!(unchanged(&manager.resolve(&f.options, &f.volume)));
    assert!(unchanged(&f.manager().resolve(&f.options, &f.volume)));
}

#[test]
fn corrupt_or_unavailable_store_does_not_use_previously_loaded_grant() {
    use apfs_model::physical_permissions::{base64_decode, base64_encode};
    let f = Fixture::new();
    let manager = f.manager();
    grant(&f, &manager);
    let original = std::fs::read_to_string(f.store_path()).unwrap();
    let mut tampered: Value = serde_json::from_str(&original).unwrap();
    let mut payload = base64_decode(tampered["Protected"].as_str().unwrap()).unwrap();
    let middle = payload.len() / 2;
    payload[middle] ^= 1;
    tampered["Protected"] = json!(base64_encode(&payload));
    std::fs::write(f.store_path(), tampered.to_string()).unwrap();
    assert!(unchanged(&manager.resolve(&f.options, &f.volume)));
    assert!(manager.begin(&f.options, &f.volume, &token()).is_err());
    std::fs::write(f.store_path(), &original).unwrap();
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    let _blocked = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(format!("{}.lock", f.store_path()))
        .unwrap();
    assert!(unchanged(&manager.resolve(&f.options, &f.volume)));
    assert!(matches!(manager.begin(&f.options, &f.volume, &token()), Err(apfs_model::error::Error::Io(_))));
}

#[test]
fn reparse_store_or_ancestor_refuses_without_changing_destination() {
    let f = Fixture::new();
    let target = f.root.join("target.json");
    std::fs::write(&target, "original").unwrap();
    if std::os::windows::fs::symlink_file(&target, f.store_path()).is_err() {
        eprintln!("symbolic links are unavailable for this account; skipped");
        return;
    }
    assert!(matches!(f.manager().begin(&f.options, &f.volume, &token()), Err(apfs_model::error::Error::Io(_))));
    assert_eq!("original", std::fs::read_to_string(&target).unwrap());
    std::fs::remove_file(f.store_path()).unwrap();
    let link = f.root.join("redirected");
    std::os::windows::fs::symlink_dir(&f.root, &link).unwrap();
    let manager = PhysicalWritePermissions::new(&link.join("new.json").to_string_lossy()).unwrap();
    manager.observe(&f.volume, Some(&f.topology));
    let result = manager.begin(&f.options, &f.volume, &token());
    let created = f.root.join("new.json").exists();
    std::fs::remove_dir(&link).unwrap();
    assert!(matches!(result, Err(apfs_model::error::Error::Io(_))));
    assert!(!created);
}

#[test]
fn checkpoint_changes_keep_permission_and_unrelated_granted_volume_is_preserved() {
    let mut f = Fixture::new();
    let manager = f.manager();
    grant(&f, &manager);
    let other_id = format!("apfs-vol:{CONTAINER}:102");
    let mut other = f.volume.clone();
    other.volume_id = other_id.clone();
    other.catalog_volume_id = Some(other_id.clone());
    other.catalog_volume_object_id = Some(102);
    other.catalog_volume_uuid = Some("e".repeat(32));
    other.recovery_identity = Some("peer-recovery".into());
    let selected_id = f.volume.volume_id.clone();
    f.edit_snapshot(|s| {
        s["containers"][0]["checkpointXid"] = json!("11");
        s["containers"][0]["volumeIds"] = json!([selected_id, other_id]);
        let mut first = s["volumes"][0].clone();
        first["superblockXid"] = json!("11");
        let mut peer = s["volumes"][0].clone();
        peer["id"] = json!(other_id);
        peer["uuid"] = json!("e".repeat(32));
        peer["objectId"] = json!("102");
        s["volumes"] = json!([first, peer]);
    });
    manager.observe(&f.volume, Some(&f.topology));
    manager.observe(&other, Some(&f.topology));
    assert!(manager.resolve(&f.options, &f.volume).0.native_write_allow_raw_physical_devices);
    assert!(unchanged(&manager.resolve(&f.options, &other)));
    assert!(manager.resolve_census(&f.options, &f.volume, &mask(&other)).0.native_write_allow_raw_physical_devices);
    assert!(unchanged(&manager.resolve(&f.options, &other)));
    {
        let request = manager.begin(&f.options, &other, &token()).unwrap();
        request.confirm(&f.options, &other, &token()).unwrap();
    }
    assert!(manager.resolve(&f.options, &f.volume).0.native_write_allow_raw_physical_devices);
    assert!(manager.resolve(&f.options, &other).0.native_write_allow_raw_physical_devices);
}
