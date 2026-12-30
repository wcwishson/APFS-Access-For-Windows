
use apfs_model::drive_letters::{FirstFreeMountPolicy, MountPolicy, VolumeDriveLetterAssignments};
use apfs_model::models::VolumeInfo;
use apfs_model::net::Guid;
use apfs_model::topology::{self, ApfsVolumeRecord};
use std::collections::HashSet;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

struct Fixture {
    directory: PathBuf,
    first: Guid,
    second: Guid,
}

/// Discovery reports these volumes, each with its lasting identity.
fn update_catalog(store: &VolumeDriveLetterAssignments, records: &[ApfsVolumeRecord]) {
    let volumes: Vec<VolumeInfo> = records
        .iter()
        .map(|r| {
            let mut v = VolumeInfo::new(r.id.clone(), "disk", "Name", false);
            (v.catalog_volume_id, v.catalog_volume_uuid) = (Some(r.id.clone()), Some(r.uuid.clone()));
            v
        })
        .collect();
    store.update_discovery(&volumes);
}

impl Fixture {
    fn new() -> Fixture {
        let directory = std::env::temp_dir().join(format!("drive-letter-tests-{}", Guid::new_v4().to_n()));
        std::fs::create_dir_all(&directory).unwrap();
        Fixture { directory, first: uuid_of(1), second: uuid_of(2) }
    }

    fn state_path(&self) -> String {
        self.directory.join("letters.json").to_string_lossy().into_owned()
    }

    fn store_with(&self, records: &[ApfsVolumeRecord]) -> Arc<VolumeDriveLetterAssignments> {
        let store = VolumeDriveLetterAssignments::new(&self.state_path()).unwrap();
        if records.is_empty() {
            update_catalog(&store, &[record(1, &self.first.to_d()), record(2, &self.second.to_d())]);
        } else {
            update_catalog(&store, records);
        }
        Arc::new(store)
    }

    fn store(&self) -> Arc<VolumeDriveLetterAssignments> {
        self.store_with(&[])
    }

    fn tmp_files(&self) -> usize {
        std::fs::read_dir(&self.directory)
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp"))
            .count()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // All test paths are unique children of the TEMP directory.
        let redirected = self.directory.join("redirected");
        if redirected.symlink_metadata().is_ok() {
            let _ = std::fs::remove_dir(&redirected);
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn id(oid: u64) -> String {
    topology::build_volume_id(&"a".repeat(32), oid).unwrap()
}

/// Volumes 1 and 3 are the same volume at different places.
fn uuid_of(oid: u64) -> Guid {
    Guid::parse(if oid == 2 { "22222222-2222-4222-8222-222222222222" } else { "11111111-1111-4111-8111-111111111111" }).unwrap()
}

fn volume(oid: u64) -> VolumeInfo {
    let mut v = VolumeInfo::new(format!("opaque-{oid}"), "disk", "Same name", false);
    v.catalog_volume_id = Some(id(oid));
    v.catalog_volume_uuid = Some(uuid_of(oid).to_n());
    v
}

fn with_uuid(mut v: VolumeInfo, uuid: Option<&str>) -> VolumeInfo {
    v.catalog_volume_uuid = uuid.map(str::to_string);
    v
}

fn record(oid: u64, uuid: &str) -> ApfsVolumeRecord {
    serde_json::from_value(serde_json::json!({
        "id": id(oid), "uuid": uuid, "objectId": oid.to_string(),
        "containerId": format!("apfs-container:{}", "a".repeat(32)), "name": "Same name",
        "nameUtf8Valid": true, "roles": [], "roleRaw": 0, "groupId": null, "caseMode": "sensitive",
        "encryptionMode": "none", "locked": false, "compatibleFeatureBits": [], "unknownFeatureBits": [],
        "incompatibleFeatureBits": [], "superblockBlock": "1", "superblockXid": "1"
    }))
    .unwrap()
}

fn policy(store: &Arc<VolumeDriveLetterAssignments>, pool: &[&str]) -> FirstFreeMountPolicy {
    let pool: Vec<String> = if pool.is_empty() { vec!["P".into(), "Q".into(), "R".into()] } else { pool.iter().map(|s| s.to_string()).collect() };
    FirstFreeMountPolicy::new(Some(&pool), Some(store.clone()))
}

fn set(letters: &[char]) -> HashSet<char> {
    letters.iter().copied().collect()
}

fn none() -> HashSet<char> {
    HashSet::new()
}

fn token() -> CancellationToken {
    CancellationToken::new()
}

fn upper_n(g: Guid) -> String {
    g.to_n().to_uppercase()
}

#[test]
fn runtime_snapshot_replaces_associations_and_requires_exact_uuid() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'R', &token()).unwrap());
    let policy = policy(&store, &[]);
    let v = with_uuid(volume(1), Some(&f.first.to_d()));
    policy.update_discovery(std::slice::from_ref(&v));
    assert_eq!('R', policy.select_drive_letter(&v, &none()).unwrap());
    assert_eq!('P', policy.select_drive_letter(&with_uuid(v.clone(), Some(&f.second.to_d())), &none()).unwrap());
    assert_eq!('P', policy.select_drive_letter(&with_uuid(v.clone(), None), &none()).unwrap());
    policy.update_discovery(&[]);
    assert_eq!('P', policy.select_drive_letter(&v, &none()).unwrap());
}

#[test]
fn runtime_invalid_uuid_and_catalog_identity_never_persist() {
    for uuid in [None, Some(""), Some("invalid"), Some("00000000-0000-0000-0000-000000000000")] {
        let f = Fixture::new();
        let store = Arc::new(VolumeDriveLetterAssignments::new(&f.state_path()).unwrap());
        let policy = policy(&store, &[]);
        let mut v = with_uuid(volume(1), uuid);
        policy.update_discovery(std::slice::from_ref(&v));
        assert_eq!('P', policy.select_drive_letter(&v, &none()).unwrap());
        for catalog_id in [None, Some("opaque".to_string()), Some(f.first.to_d()), Some(id(0))] {
            v.catalog_volume_id = catalog_id;
            v.catalog_volume_uuid = Some(f.first.to_d());
            policy.update_discovery(std::slice::from_ref(&v));
            assert_eq!('P', policy.select_drive_letter(&v, &none()).unwrap());
        }
        assert!(!Path::new(&f.state_path()).exists(), "{uuid:?}");
    }
}

#[test]
fn runtime_duplicates_disable_all_rows_even_when_other_member_is_ineligible() {
    for duplicate_uuid in [true, false] {
        let f = Fixture::new();
        let store = f.store();
        assert!(store.set_preference(f.first, 'R', &token()).unwrap());
        let before = std::fs::read(f.state_path()).unwrap();
        let policy = policy(&store, &[]);
        let first = with_uuid(volume(1), Some(&f.first.to_d()));
        let mut second = volume(2);
        second.device_id = "other-device".into();
        second.catalog_volume_id = if duplicate_uuid { None } else { first.catalog_volume_id.clone() };
        second.catalog_volume_uuid = Some(if duplicate_uuid { upper_n(f.first) } else { "invalid".into() });
        policy.update_discovery(&[first.clone(), second.clone()]);
        assert_eq!('P', policy.select_drive_letter(&first, &none()).unwrap());
        assert_eq!('Q', policy.select_drive_letter(&second, &set(&['P'])).unwrap());
        assert_eq!(before, std::fs::read(f.state_path()).unwrap());
    }
}

#[test]
fn fresh_preferences_survive_reload_reorder_and_replug_with_same_names() {
    let f = Fixture::new();
    let policy1 = policy(&f.store(), &[]);
    assert_eq!('P', policy1.select_drive_letter(&volume(1), &none()).unwrap());
    assert_eq!('Q', policy1.select_drive_letter(&volume(2), &set(&['p'])).unwrap());
    let reloaded = f.store_with(&[record(2, &upper_n(f.second)), record(1, &f.first.to_d())]);
    let reordered = policy(&reloaded, &[]);
    let mut replugged = volume(2);
    replugged.device_id = "replugged".into();
    replugged.volume_id = "changed".into();
    assert_eq!('Q', reordered.select_drive_letter(&replugged, &none()).unwrap());
    assert_eq!('P', reordered.select_drive_letter(&volume(1), &set(&['Q'])).unwrap());
    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(f.state_path()).unwrap()).unwrap();
    assert_eq!(2, json.as_object().unwrap().len());
}

#[test]
fn occupied_preference_uses_temporary_letter_and_retries_without_displacement() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'q', &token()).unwrap());
    let before = std::fs::read(f.state_path()).unwrap();
    let occupied = set(&['q', 'p']);
    assert_eq!('R', policy(&store, &[]).select_drive_letter(&volume(1), &occupied).unwrap());
    assert_eq!(set(&['q', 'p']), occupied);
    assert_eq!(before, std::fs::read(f.state_path()).unwrap());
    assert_eq!('Q', policy(&f.store(), &[]).select_drive_letter(&volume(1), &none()).unwrap());
}

#[test]
fn catalog_routing_id_can_change_while_actual_uuid_keeps_preference() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'R', &token()).unwrap());
    update_catalog(&store, &[record(3, &f.first.to_n())]);
    assert_eq!('R', policy(&store, &[]).select_drive_letter(&volume(3), &none()).unwrap());
    assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap());
    update_catalog(&store, &[]);
    assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(3), &none()).unwrap());
}

#[test]
fn pool_bounds_and_exhaustion_preserve_original_preference() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'Z', &token()).unwrap());
    let before = std::fs::read(f.state_path()).unwrap();
    let p = policy(&store, &["P", "Q"]);
    assert_eq!('Q', p.select_drive_letter(&volume(1), &set(&['p'])).unwrap());
    let error = p.select_drive_letter(&volume(1), &set(&['p', 'q'])).unwrap_err();
    assert_eq!("No available drive letters remain in configured pool 'PQ'.", error.to_string());
    assert_eq!(before, std::fs::read(f.state_path()).unwrap());
    assert_eq!('Z', policy(&f.store(), &["Z"]).select_drive_letter(&volume(1), &none()).unwrap());
}

#[test]
fn two_volumes_may_share_preference_but_never_an_occupied_letter() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'Q', &token()).unwrap());
    assert!(store.set_preference(f.second, 'Q', &token()).unwrap());
    let p = policy(&store, &[]);
    assert_eq!('Q', p.select_drive_letter(&volume(1), &none()).unwrap());
    assert_eq!('P', p.select_drive_letter(&volume(2), &set(&['Q'])).unwrap());
    assert_eq!('Q', policy(&f.store(), &[]).select_drive_letter(&volume(2), &none()).unwrap());
}

#[test]
fn missing_or_invalid_actual_uuid_does_not_persist() {
    for uuid in ["", "not-a-uuid", "00000000-0000-0000-0000-000000000000"] {
        let f = Fixture::new();
        let store = f.store_with(&[record(1, uuid)]);
        assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap());
        assert!(!Path::new(&f.state_path()).exists(), "{uuid}");
    }
}

#[test]
fn legacy_and_opaque_ids_are_never_reinterpreted_as_volume_uuids() {
    let f = Fixture::new();
    let p = policy(&f.store(), &[]);
    for volume_id in [f.first.to_d(), id(1), "disk|Same name".to_string()] {
        assert_eq!('P', p.select_drive_letter(&VolumeInfo::new(volume_id, "disk", "Same name", false), &none()).unwrap());
        let mut v = volume(1);
        v.catalog_volume_id = Some(f.first.to_d());
        assert_eq!('P', p.select_drive_letter(&v, &none()).unwrap());
    }
    assert!(!Path::new(&f.state_path()).exists());
}

#[test]
fn duplicate_uuid_or_catalog_id_disables_every_ambiguous_member() {
    let f = Fixture::new();
    let store = f.store_with(&[record(1, &f.first.to_d()), record(2, &f.first.to_n())]);
    assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap());
    assert_eq!('Q', policy(&store, &[]).select_drive_letter(&volume(2), &set(&['P'])).unwrap());
    update_catalog(&store, &[record(1, &f.first.to_d()), record(1, &f.second.to_d())]);
    assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap());
    assert!(!Path::new(&f.state_path()).exists());
}

#[test]
fn malformed_persistence_is_left_byte_for_byte_intact() {
    for json in [
        "{",
        "null",
        "[]",
        "{\"bad-id\":\"P\"}",
        "{\"11111111-1111-1111-1111-111111111111\":\"PP\"}",
        "{\"11111111-1111-1111-1111-111111111111\":\"P\",\"11111111111111111111111111111111\":\"Q\"}",
    ] {
        let f = Fixture::new();
        std::fs::write(f.state_path(), json).unwrap();
        let store = f.store();
        assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap(), "{json}");
        assert!(!store.set_preference(f.first, 'Q', &token()).unwrap(), "{json}");
        assert_eq!(json, std::fs::read_to_string(f.state_path()).unwrap());
    }
}

#[test]
fn independently_loaded_stores_merge_latest_preferences() {
    let f = Fixture::new();
    let (first, second) = (f.store(), f.store());
    assert!(first.set_preference(f.first, 'Q', &token()).unwrap());
    assert!(second.set_preference(f.second, 'R', &token()).unwrap());
    assert!(first.set_preference(f.first, 'P', &token()).unwrap());
    let p = policy(&f.store(), &[]);
    assert_eq!('P', p.select_drive_letter(&volume(1), &none()).unwrap());
    assert_eq!('R', p.select_drive_letter(&volume(2), &none()).unwrap());
}

#[test]
fn concurrent_writers_do_not_lose_successful_updates() {
    let f = Fixture::new();
    let path = f.state_path();
    let ids: Vec<Guid> = (0..12).map(|_| Guid::new_v4()).collect();
    let results: Vec<(Guid, bool)> = std::thread::scope(|scope| {
        let handles: Vec<_> = ids
            .iter()
            .map(|&id| {
                let path = path.clone();
                scope.spawn(move || {
                    (id, VolumeDriveLetterAssignments::new(&path).unwrap().set_preference(id, 'Q', &token()).unwrap())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(results.iter().any(|(_, saved)| *saved));
    for (id, _) in results.iter().filter(|(_, saved)| *saved) {
        assert_eq!("Q", json[id.to_d()].as_str().unwrap());
    }
}

#[test]
fn locked_destination_fails_without_damage_and_mounting_falls_back() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'Q', &token()).unwrap());
    let before = std::fs::read(f.state_path()).unwrap();
    {
        let _held = std::fs::OpenOptions::new().read(true).share_mode(0).open(f.state_path()).unwrap();
        assert!(!store.set_preference(f.second, 'R', &token()).unwrap());
        assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap());
    }
    assert_eq!(before, std::fs::read(f.state_path()).unwrap());
    assert!(store.set_preference(f.second, 'R', &token()).unwrap());
    assert_eq!(0, f.tmp_files());
}

#[test]
fn replacement_after_prior_selection_is_reloaded_instead_of_overwritten() {
    let f = Fixture::new();
    let store = f.store();
    assert_eq!('P', policy(&store, &[]).select_drive_letter(&volume(1), &none()).unwrap());
    let replacement = f.directory.join("replacement.json");
    std::fs::write(&replacement, format!("{{\"{}\":\"R\"}}", f.second.to_d())).unwrap();
    std::fs::rename(&replacement, f.state_path()).unwrap();
    assert!(store.set_preference(f.first, 'Q', &token()).unwrap());
    assert_eq!('R', policy(&store, &[]).select_drive_letter(&volume(2), &none()).unwrap());
}

#[test]
fn failed_atomic_replacement_preserves_file_and_removes_temporary_file() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'Q', &token()).unwrap());
    let before = std::fs::read(f.state_path()).unwrap();
    {
        // FileShare.Read: readers allowed, but the replacing rename is refused.
        let _reader = std::fs::OpenOptions::new().read(true).share_mode(1).open(f.state_path()).unwrap();
        assert!(!store.set_preference(f.second, 'R', &token()).unwrap());
    }
    assert_eq!(before, std::fs::read(f.state_path()).unwrap());
    assert_eq!(0, f.tmp_files());
    assert!(!Path::new(&format!("{}.lock", f.state_path())).exists());
}

#[test]
fn replacing_hard_linked_state_does_not_modify_other_link() {
    let f = Fixture::new();
    let store = f.store();
    assert!(store.set_preference(f.first, 'Q', &token()).unwrap());
    let other_link = f.directory.join("other-link.json");
    std::fs::hard_link(f.state_path(), &other_link).unwrap();
    let before = std::fs::read(&other_link).unwrap();
    assert!(store.set_preference(f.second, 'R', &token()).unwrap());
    assert_eq!(before, std::fs::read(&other_link).unwrap());
    assert_eq!('R', policy(&f.store(), &[]).select_drive_letter(&volume(2), &none()).unwrap());
}

#[test]
fn redirected_destination_and_ancestor_are_refused() {
    let f = Fixture::new();
    let target = f.directory.join("target.json");
    std::fs::write(&target, "{}").unwrap();
    if std::os::windows::fs::symlink_file(&target, f.state_path()).is_err() {
        eprintln!("symbolic links are unavailable for this account; skipped");
        return;
    }
    assert!(!f.store().set_preference(f.first, 'Q', &token()).unwrap());
    assert_eq!("{}", std::fs::read_to_string(&target).unwrap());
    assert!(std::fs::read_link(f.state_path()).is_ok());
    let redirected = f.directory.join("redirected");
    std::os::windows::fs::symlink_dir(&f.directory, &redirected).unwrap();
    let other = redirected.join("other.json").to_string_lossy().into_owned();
    assert!(!VolumeDriveLetterAssignments::new(&other).unwrap().set_preference(f.first, 'Q', &token()).unwrap());
    assert!(!f.directory.join("other.json").exists());
}

#[test]
fn missing_directory_and_preexisting_lock_fail_conservatively() {
    let f = Fixture::new();
    let missing = f.directory.join("missing").join("letters.json").to_string_lossy().into_owned();
    assert!(!VolumeDriveLetterAssignments::new(&missing).unwrap().set_preference(f.first, 'P', &token()).unwrap());
    let lock = format!("{}.lock", f.state_path());
    std::fs::write(&lock, "existing").unwrap();
    assert_eq!('P', policy(&f.store(), &[]).select_drive_letter(&volume(1), &none()).unwrap());
    assert!(!Path::new(&f.state_path()).exists());
    assert_eq!("existing", std::fs::read_to_string(&lock).unwrap());
}
