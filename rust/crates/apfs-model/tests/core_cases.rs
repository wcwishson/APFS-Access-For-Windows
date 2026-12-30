//! Explicit ports of tests/ApfsAccess.Core.Tests cases that are not covered by a dedicated test
//! file: WriteGatePolicyTests, VerifyScopeDerivationTests, TopologyGraphIndexTests,
//! BoundTopologyActionContractTests, and NativeWriteRecoveryReasonsTests. The golden grids in tests/golden.rs run the same functions over
//! thousands of mutated inputs; these keep the named 1.0.7 scenarios readable on their own.

use apfs_json::ReadOptions;
use apfs_model::graph::{self, TopologyGraphIndex};
use apfs_model::models::*;
use apfs_model::options::ServiceHostOptions;
use apfs_model::topology::{ApfsContainerRecord, ApfsStoreRecord, ApfsTopologySnapshot, ApfsVolumeRecord};
use apfs_model::verify_scope::{self, try_derive};
use apfs_model::write_gate;
use serde::de::DeserializeOwned;
use serde_json::json;

fn rec<T: DeserializeOwned>(v: serde_json::Value) -> T {
    apfs_json::from_str(&v.to_string(), &ReadOptions::default()).unwrap_or_else(|e| panic!("{v}: {e}"))
}

// ------------------------------------------------------------------ WriteGatePolicyTests

fn pilot() -> ServiceHostOptions {
    ServiceHostOptions { enable_native_write: true, write_rollout_channel: "Pilot".into(), ..ServiceHostOptions::default() }
}

fn gate_volume(volume_id: &str, device_id: &str, supports_rw: bool, native_path: Option<&str>, native_write: bool) -> VolumeInfo {
    let mut v = VolumeInfo::new(volume_id, device_id, "Vol", supports_rw);
    v.native_volume_path = native_path.map(Into::into);
    v.supports_native_write = native_write;
    v
}

#[test]
fn evaluate_for_volume_hardware_allow_list_does_not_admit_another_disk_by_prefix() {
    for (device, expected) in [
        (r"\\.\PhysicalDrive1", true),
        (r"\\?\PhysicalDrive1", true),
        (r"\\.\PhysicalDrive10", false),
        (r"\\.\PhysicalDrive12", false),
        (r"\\?\PhysicalDrive12", false),
    ] {
        let options = ServiceHostOptions {
            native_write_allow_raw_physical_devices: true,
            native_write_promotion_policy: "CanonicalImage".into(),
            native_write_hardware_pilot_device_allow_list: vec![r"\\.\PhysicalDrive1".into()],
            ..pilot()
        };
        let decision = write_gate::evaluate_for_volume(&options, &gate_volume("v1", device, true, None, true));
        assert_eq!(decision.allow_write, expected, "{device}");
        assert_eq!(decision.gate_state, if expected { "Enabled" } else { "HardwarePilotAllowListBlocked" }, "{device}");
    }
}

#[test]
fn evaluate_for_request_disabled_feature_returns_disabled_gate() {
    let options = ServiceHostOptions { enable_native_write: false, ..pilot() };
    let decision = write_gate::evaluate_for_request(&options);
    assert!(!decision.allow_write);
    assert_eq!(decision.gate_state, "Disabled");
}

#[test]
fn evaluate_for_volume_gate_states() {
    let mut encrypted = gate_volume("v1", "d1", false, None, false);
    encrypted.is_encrypted = true;
    encrypted.write_block_reason = Some("Encrypted volume.".into());
    let decision = write_gate::evaluate_for_volume(&pilot(), &encrypted);
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (false, "EncryptedUnsupported"));

    let mut missing = gate_volume("v1", "d1", false, None, false);
    missing.write_block_reason = Some("Missing feature support.".into());
    let options = ServiceHostOptions { allow_write_on_unsupported_features: true, ..pilot() };
    let decision = write_gate::evaluate_for_volume(&options, &missing);
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (true, "Override"));

    let options = ServiceHostOptions { native_write_pilot_volume_allow_list: vec!["allowed-volume-id".into()], ..pilot() };
    let decision = write_gate::evaluate_for_volume(&options, &gate_volume("v-missing", "d1", true, Some("/apfs/VolA"), true));
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (false, "PilotAllowListBlocked"));

    for device in [r"\\.\PhysicalDrive3", r"\\?\PhysicalDrive4"] {
        let options = ServiceHostOptions { native_write_allow_raw_physical_devices: false, ..pilot() };
        let decision = write_gate::evaluate_for_volume(&options, &gate_volume("v1", device, true, Some("ApfsAccess_Volumes/Vol"), true));
        assert_eq!((decision.allow_write, decision.gate_state.as_str()), (false, "RawPhysicalWriteBlocked"), "{device}");
    }

    let options = ServiceHostOptions {
        native_write_allow_raw_physical_devices: true,
        native_write_promotion_policy: "ScaffoldOnly".into(),
        ..pilot()
    };
    let decision =
        write_gate::evaluate_for_volume(&options, &gate_volume("v1", r"\\.\PhysicalDrive5", true, Some("ApfsAccess_Volumes/Vol"), true));
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (false, "PromotionPolicyBlocked"));

    let options = ServiceHostOptions {
        native_write_allow_raw_physical_devices: true,
        native_write_promotion_policy: "CanonicalImage".into(),
        ..pilot()
    };
    let mut main = gate_volume(r"\\.\PhysicalDrive5|Main", r"\\.\PhysicalDrive5", true, Some("ApfsAccess_Volumes/Main"), true);
    main.volume_name = "Main".into();
    let decision = write_gate::evaluate_for_volume(&options, &main);
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (true, "Enabled"));

    let mut flags = gate_volume("v1", "d1", false, Some("ApfsAccess_Volumes/Vol"), false);
    flags.write_block_reason = Some("Unsupported APFS flags.".into());
    flags.write_incompatibilities = Some(vec!["Unsupported APFS flags.".into()]);
    let decision = write_gate::evaluate_for_volume(&pilot(), &flags);
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (false, "VolumeIncompatibility"));
}

#[test]
fn stable_promotion_admits_a_raw_drive() {
    let options = ServiceHostOptions {
        enable_native_write: true,
        write_rollout_channel: "Enabled".into(),
        native_write_allow_raw_physical_devices: true,
        native_write_promotion_policy: "Stable".into(),
        ..ServiceHostOptions::default()
    };
    let volume = gate_volume("v1", r"\\.\PhysicalDrive6", true, Some("ApfsAccess_Volumes/Vol"), true);
    let decision = write_gate::evaluate_for_volume(&options, &volume);
    assert_eq!((decision.allow_write, decision.gate_state.as_str()), (true, "Enabled"));
}

// ------------------------------------------------------------------ VerifyScopeDerivationTests

const DEVICE: &str = r"D:\images\disk.apfs.img";
const VOLUME: &str = r"D:\images\disk.apfs.img|Main";
const CONTAINER_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VOLUME_HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PARTITION_UUID: &str = "11111111-2222-3333-4444-555555555555";

fn container_id() -> String {
    format!("apfs-container:{CONTAINER_HEX}")
}

fn volume_id() -> String {
    format!("apfs-vol:{CONTAINER_HEX}:101")
}

fn row(device: &str, container: Option<&str>, volume: Option<&str>, oid: Option<u64>) -> VolumeInfo {
    let mut v = VolumeInfo::new(VOLUME, device, "Main", true);
    v.catalog_volume_id = Some(volume_id());
    v.catalog_container_uuid = container.map(Into::into);
    v.catalog_volume_object_id = oid;
    v.catalog_volume_uuid = volume.map(Into::into);
    v
}

fn default_row() -> VolumeInfo {
    row(DEVICE, Some(CONTAINER_HEX), Some(VOLUME_HEX), Some(101))
}

struct Shape {
    xid: &'static str,
    fusion: bool,
    store_ids: Option<Vec<String>>,
    offset: i64,
    size: i64,
    topology: bool,
}

impl Default for Shape {
    fn default() -> Self {
        Shape { xid: "90", fusion: false, store_ids: None, offset: 1048576, size: 100000000, topology: true }
    }
}

fn inventory(shape: Shape) -> DeviceInventory {
    let device = DeviceInfo { device_id: DEVICE.into(), display_name: "Test image".into(), is_connected: true };
    if !shape.topology {
        return DeviceInventory { device, volumes: vec![default_row()], topology: None };
    }
    let partition_id = format!("apfs-part:{PARTITION_UUID}");
    let store_id = format!("apfs-store:{PARTITION_UUID}");
    let snapshot: ApfsTopologySnapshot = rec(json!({
        "disks": [{ "id": "apfs-disk:test", "deviceIdentifier": DEVICE, "uuid": null, "sizeBytes": 200000000000i64 }],
        "partitions": [{ "id": partition_id, "uuid": PARTITION_UUID, "diskId": "apfs-disk:test", "index": 1, "startByte": 0,
            "sizeBytes": 100000000000i64, "typeGuid": "7C3457EF-0000-11AA-AA11-00306543ECAC", "usage": "Apple_APFS" }],
        "stores": [{ "id": store_id, "uuid": CONTAINER_HEX, "partitionId": partition_id, "containerId": container_id(),
            "offsetBytes": shape.offset, "sizeBytes": shape.size, "blockSizeBytes": 4096 }],
        "containers": [{ "id": container_id(), "uuid": CONTAINER_HEX, "blockSizeBytes": 4096,
            "storeIds": shape.store_ids.clone().unwrap_or_else(|| vec![store_id.clone()]), "volumeIds": [volume_id()],
            "fusion": shape.fusion, "checkpointXid": shape.xid, "compatibleFeatureBits": [], "unknownFeatureBits": [],
            "incompatibleFeatureBits": [] }],
        "volumes": [{ "id": volume_id(), "uuid": VOLUME_HEX, "objectId": "101", "containerId": container_id(), "name": "Main",
            "nameUtf8Valid": true, "roles": ["data"], "roleRaw": 64, "groupId": null, "caseMode": "CaseSensitive",
            "encryptionMode": "none", "locked": false, "compatibleFeatureBits": [], "unknownFeatureBits": [],
            "incompatibleFeatureBits": [], "superblockBlock": "7", "superblockXid": shape.xid }],
        "groups": []
    }));
    DeviceInventory {
        device,
        volumes: vec![default_row()],
        topology: Some(ApfsDiscoveryTopology {
            generation: 1,
            device_id: DEVICE.into(),
            disk_ids: vec!["apfs-disk:test".into()],
            snapshot,
        }),
    }
}

fn derive_code(d: &DeviceInventory, r: &VolumeInfo) -> (bool, String) {
    let verdict = try_derive(d, r);
    assert_eq!(verdict.ok, verdict.scope.is_some());
    (verdict.ok, verdict.code)
}

#[test]
fn derive_rejects_contradictory_source_and_membership() {
    let d = inventory(Shape::default());
    let mut changed = Vec::new();
    let mut c = d.clone();
    c.device.device_id = r"D:\other.apfs".into();
    changed.push(c);
    let mut c = d.clone();
    c.topology.as_mut().unwrap().device_id = r"D:\other.apfs".into();
    changed.push(c);
    let mut c = d.clone();
    c.volumes = vec![default_row(), default_row()];
    changed.push(c);
    let mut c = d.clone();
    let s = &mut c.topology.as_mut().unwrap().snapshot;
    s.containers.push(s.containers[0].clone());
    changed.push(c);
    let mut c = d.clone();
    c.topology.as_mut().unwrap().snapshot.volumes[0].object_id = "102".into();
    changed.push(c);
    let mut c = d.clone();
    c.topology.as_mut().unwrap().snapshot.containers[0].volume_ids.clear();
    changed.push(c);
    for (i, inventory) in changed.iter().enumerate() {
        assert!(!try_derive(inventory, &default_row()).ok, "case {i}");
    }
}

#[test]
fn derive_complete_single_store_binds_every_field() {
    let verdict = try_derive(&inventory(Shape::default()), &default_row());
    assert!(verdict.ok, "{:?}", verdict.detail);
    assert_eq!(verdict.code, verify_scope::DERIVED);
    let scope = verdict.scope.unwrap();
    assert_eq!(scope.image_path, DEVICE);
    assert_eq!(scope.container_id, container_id());
    assert_eq!(scope.volume_uuid, VOLUME_HEX);
    assert_eq!(scope.volume_object_id, "101");
    assert_eq!(scope.checkpoint_xid, "90");
    assert_eq!(scope.store_offset_bytes, "1048576");
    assert_eq!(scope.store_size_bytes, "100000000");

    let verdict = try_derive(&inventory(Shape { offset: 0, ..Shape::default() }), &default_row());
    assert!(verdict.ok, "{:?}", verdict.detail);
    assert_eq!(verdict.scope.unwrap().store_offset_bytes, "0");
}

#[test]
fn derive_refusals_carry_typed_codes() {
    let d = inventory(Shape::default());
    assert_eq!(derive_code(&inventory(Shape { topology: false, ..Shape::default() }), &default_row()), (false, verify_scope::NO_TOPOLOGY.into()));
    for device in [r"\\.\PhysicalDrive2", r"\\?\PhysicalDrive2", r"\\?\GLOBALROOT\Device\HarddiskVolume1"] {
        let r = row(device, Some(CONTAINER_HEX), Some(VOLUME_HEX), Some(101));
        assert_eq!(derive_code(&d, &r), (false, verify_scope::PHYSICAL_TARGET.into()), "{device}");
    }
    for device in ["device-1", r"\\server\share\disk.apfs.img", r"D:\image.apfs.img:stream"] {
        let r = row(device, Some(CONTAINER_HEX), Some(VOLUME_HEX), Some(101));
        assert_eq!(derive_code(&d, &r), (false, verify_scope::NON_IMAGE_TARGET.into()), "{device}");
    }
    // 1.0.7 also passes null here; the Rust row holds the empty string for a missing device id.
    for device in ["", "   "] {
        let r = row(device, Some(CONTAINER_HEX), Some(VOLUME_HEX), Some(101));
        assert_eq!(derive_code(&d, &r), (false, verify_scope::INVALID_TARGET.into()), "{device:?}");
    }
    for uuid in [None, Some("")] {
        let r = row(DEVICE, uuid, uuid, Some(101));
        assert_eq!(derive_code(&d, &r), (false, verify_scope::IDENTITY_INCOMPLETE.into()), "{uuid:?}");
    }
    for uuid in ["not-a-guid", "00000000-0000-0000-0000-000000000000", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"] {
        let r = row(DEVICE, Some(CONTAINER_HEX), Some(uuid), Some(101));
        assert_eq!(derive_code(&d, &r), (false, verify_scope::IDENTITY_INCOMPLETE.into()), "{uuid}");
    }
    let r = row(DEVICE, Some(CONTAINER_HEX), Some(VOLUME_HEX), Some(0));
    assert_eq!(derive_code(&d, &r), (false, verify_scope::IDENTITY_INCOMPLETE.into()));
    let r = row(DEVICE, Some(&"c".repeat(32)), Some(VOLUME_HEX), Some(101));
    assert_eq!(derive_code(&d, &r), (false, verify_scope::CONTAINER_UNRESOLVED.into()));
    assert_eq!(
        derive_code(&inventory(Shape { fusion: true, ..Shape::default() }), &default_row()),
        (false, verify_scope::FUSION_CONTAINER.into())
    );
    for stores in [0, 2] {
        let ids = (0..stores).map(|i| format!("apfs-store:s{i}")).collect();
        let shape = Shape { store_ids: Some(ids), ..Shape::default() };
        assert_eq!(derive_code(&inventory(shape), &default_row()), (false, verify_scope::MULTI_STORE.into()), "{stores}");
    }
    for (offset, size) in [(-4096, 100000000), (1048576, 0)] {
        let shape = Shape { offset, size, ..Shape::default() };
        assert_eq!(derive_code(&inventory(shape), &default_row()), (false, verify_scope::INVALID_GEOMETRY.into()));
    }
    for xid in ["0", "01", "not-a-number", ""] {
        let shape = Shape { xid, ..Shape::default() };
        assert_eq!(derive_code(&inventory(shape), &default_row()), (false, verify_scope::UNOBSERVABLE_CHECKPOINT.into()), "{xid}");
    }
}

#[test]
fn derive_non_canonical_volume_uuid_normalized() {
    for uuid in ["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}"] {
        let verdict = try_derive(&inventory(Shape::default()), &row(DEVICE, Some(CONTAINER_HEX), Some(uuid), Some(101)));
        assert!(verdict.ok, "{uuid}: {:?}", verdict.detail);
        assert_eq!(verdict.scope.unwrap().volume_uuid, VOLUME_HEX);
    }
}

// ------------------------------------------------------------------ TopologyGraphIndexTests

const G_CONTAINER_ID: &str = "apfs-container:c1";
const G_CONTAINER_UUID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const G_STORE_ID: &str = "apfs-store:s1";
const G_DATA_ID: &str = "apfs-vol:v101";
const G_DATA_UUID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const G_GROUP_UUID: &str = "dddddddddddddddddddddddddddddddd";
const G_SYSTEM_ID: &str = "apfs-vol:v100";

fn g_group_id() -> String {
    format!("apfs-group:{G_GROUP_UUID}")
}

fn data_volume(
    id: &str,
    uuid: &str,
    oid: &str,
    roles: &[&str],
    group_id: Option<&str>,
    group_uuid: Option<&str>,
    association: Option<&str>,
) -> ApfsVolumeRecord {
    rec(json!({
        "id": id, "uuid": uuid, "objectId": oid, "containerId": G_CONTAINER_ID, "name": "Data", "nameUtf8Valid": true,
        "roles": roles, "roleRaw": 0, "groupId": group_id, "caseMode": "insensitive", "encryptionMode": "none", "locked": false,
        "compatibleFeatureBits": ["0x1"], "unknownFeatureBits": [], "incompatibleFeatureBits": [], "superblockBlock": "12",
        "superblockXid": "20", "readonlyFeatureBits": null, "roleName": null, "groupUuid": group_uuid, "groupMetadataValid": true,
        "groupAssociationStatus": association
    }))
}

fn store(id: &str, container: &str, offset: i64, size: i64) -> ApfsStoreRecord {
    rec(json!({ "id": id, "uuid": G_CONTAINER_UUID, "partitionId": "apfs-part:d1p1", "containerId": container,
        "offsetBytes": offset, "sizeBytes": size }))
}

fn g_container(store_ids: &[&str], volume_ids: &[String], fusion: bool) -> ApfsContainerRecord {
    rec(json!({ "id": G_CONTAINER_ID, "uuid": G_CONTAINER_UUID, "blockSizeBytes": 4096, "storeIds": store_ids,
        "volumeIds": volume_ids, "fusion": fusion, "checkpointXid": "20", "compatibleFeatureBits": ["0x1"],
        "unknownFeatureBits": [], "incompatibleFeatureBits": [] }))
}

fn group(members: &[&str], status: &str, system: Option<&str>, data: Option<&str>) -> serde_json::Value {
    json!({ "id": g_group_id(), "uuid": G_GROUP_UUID, "volumeIds": members, "containerId": G_CONTAINER_ID,
        "associationStatus": status, "systemVolumeId": system, "dataVolumeId": data })
}

fn baseline(volumes: Option<Vec<ApfsVolumeRecord>>, groups: Vec<serde_json::Value>) -> ApfsTopologySnapshot {
    let volumes = volumes.unwrap_or_else(|| vec![data_volume(G_DATA_ID, G_DATA_UUID, "101", &["data"], None, None, None)]);
    let ids: Vec<String> = volumes.iter().map(|v| v.id.clone()).collect();
    let mut snapshot: ApfsTopologySnapshot = rec(json!({
        "disks": [{ "id": "apfs-disk:d1", "deviceIdentifier": "dev1", "uuid": null, "sizeBytes": 16777216 }],
        "partitions": [{ "id": "apfs-part:d1p1", "uuid": "cccccccccccccccccccccccccccccccc", "diskId": "apfs-disk:d1", "index": 1,
            "startByte": 20480, "sizeBytes": 8388608, "typeGuid": "7C3457EF-0000-11AA-AA11-00306543ECAC", "usage": "apfs" }],
        "stores": [], "containers": [], "volumes": [], "groups": groups
    }));
    snapshot.stores = vec![store(G_STORE_ID, G_CONTAINER_ID, 0, 8388608)];
    snapshot.containers = vec![g_container(&[G_STORE_ID], &ids, false)];
    snapshot.volumes = volumes;
    snapshot
}

fn system_data_pair(system_roles: &[&str]) -> ApfsTopologySnapshot {
    let gid = g_group_id();
    baseline(
        Some(vec![
            data_volume(G_SYSTEM_ID, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "100", system_roles, Some(&gid), Some(G_GROUP_UUID), Some("valid-system-data")),
            data_volume(G_DATA_ID, G_DATA_UUID, "101", &["data"], Some(&gid), Some(G_GROUP_UUID), Some("valid-system-data")),
        ]),
        vec![group(&[G_SYSTEM_ID, G_DATA_ID], "valid-system-data", Some(G_SYSTEM_ID), Some(G_DATA_ID))],
    )
}

#[test]
fn graph_valid_ordinary_topology_is_complete() {
    let index = TopologyGraphIndex::create(Some(&baseline(None, vec![]))).expect("index");
    assert!(index.complete);
    assert!(index.stores.contains_key(G_STORE_ID));
}

#[test]
fn graph_valid_system_data_group_pair_is_complete_and_cycles_terminate() {
    let index = TopologyGraphIndex::create(Some(&system_data_pair(&["system"]))).expect("index");
    assert!(index.complete);
    assert_eq!(index.stores.len(), 1);
}

#[test]
fn graph_group_refusals_and_incomplete_groups() {
    let gid = g_group_id();
    for status in ["ambiguous", "malformed"] {
        let snapshot = baseline(
            Some(vec![data_volume(G_DATA_ID, G_DATA_UUID, "101", &["data"], Some(&gid), Some(G_GROUP_UUID), Some(status))]),
            vec![group(&[G_DATA_ID], status, None, None)],
        );
        assert!(TopologyGraphIndex::create(Some(&snapshot)).is_none(), "{status}");
    }
    let snapshot = baseline(
        Some(vec![data_volume(G_DATA_ID, G_DATA_UUID, "101", &["data"], Some(&gid), Some(G_GROUP_UUID), Some("incomplete"))]),
        vec![group(&[G_DATA_ID], "incomplete", None, None)],
    );
    assert!(!TopologyGraphIndex::create(Some(&snapshot)).expect("incomplete index").complete);
    assert!(TopologyGraphIndex::create(Some(&system_data_pair(&["data"]))).is_none(), "role mismatch");
    let snapshot = baseline(
        Some(vec![data_volume(
            G_DATA_ID,
            G_DATA_UUID,
            "101",
            &["data"],
            Some(&gid),
            Some("ffffffffffffffffffffffffffffffff"),
            Some("valid-system-data"),
        )]),
        vec![group(&[G_DATA_ID], "valid-system-data", None, None)],
    );
    assert!(TopologyGraphIndex::create(Some(&snapshot)).is_none(), "group uuid mismatch");
}

#[test]
fn graph_dangling_duplicate_oversized_and_null_inputs() {
    let mut snapshot = baseline(None, vec![]);
    snapshot.stores.push(store("apfs-store:orphan", "apfs-container:ghost", 0, 4096));
    assert!(!TopologyGraphIndex::create(Some(&snapshot)).expect("dangling index").complete);

    let mut snapshot = baseline(None, vec![]);
    let mut duplicate = snapshot.disks[0].clone();
    duplicate.device_identifier = "dev-duplicate".into();
    snapshot.disks.push(duplicate);
    assert!(TopologyGraphIndex::create(Some(&snapshot)).is_none());

    let mut snapshot = baseline(None, vec![]);
    snapshot.stores = (0..=graph::LIMIT).map(|i| store(&format!("apfs-store:overflow-{i}"), G_CONTAINER_ID, 0, 4096)).collect();
    assert!(TopologyGraphIndex::create(Some(&snapshot)).is_none());

    assert!(TopologyGraphIndex::create(None).is_none());
}

#[test]
fn graph_fusion_two_store_container_is_complete() {
    let mut snapshot = baseline(None, vec![]);
    snapshot.stores.push(store("apfs-store:s2", G_CONTAINER_ID, 8388608, 4194304));
    snapshot.containers = vec![g_container(&[G_STORE_ID, "apfs-store:s2"], &[G_DATA_ID.to_string()], true)];
    assert!(TopologyGraphIndex::create(Some(&snapshot)).expect("fusion index").complete);
}
