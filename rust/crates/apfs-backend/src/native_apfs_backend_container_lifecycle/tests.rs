//! Container-group lifecycle: poisoning, reaping only with proven cleanup and absent mount
//! namespaces, the owner-exit reaper, live-group lookup and disposal of container owners.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use apfs_json::NetDateTime;
use apfs_model::models::{MountAccessMode, MountedVolumeState, NativeWriteSafetyState};

use crate::native_apfs_backend::{BackendSeams, NativeApfsBackend};
use crate::native_apfs_backend_host::tests::{exited, host, host_files, sidecar, spawn, HostFiles};
use crate::native_apfs_backend_host::HostLifecycleHooks;
use crate::state::{ContainerGroupMember, ContainerGroupState, HostProcessState, IgnoreCaseKey};
use crate::test_support::TempDir;

const UUID: &str = "11111111111141118111111111111111";

struct Fixture {
    dir: TempDir,
    backend: Arc<NativeApfsBackend>,
    visible: Arc<AtomicBool>,
    stages: Arc<Mutex<Vec<String>>>,
}

fn fixture(name: &str) -> Fixture {
    let dir = TempDir::new(name);
    let visible = Arc::new(AtomicBool::new(false));
    let stages = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&visible);
    let recorded = Arc::clone(&stages);
    let options = apfs_model::options::ServiceHostOptions {
        native_auto_discover_physical_drives: false,
        native_host_stop_timeout_seconds: 1,
        ..Default::default()
    };
    let seams = BackendSeams {
        write_diagnostics_root: Some(dir.join("diag")),
        on_lifecycle_diagnostic: Some(Arc::new(move |stage: &str| recorded.lock().unwrap().push(stage.to_string()))),
        lifecycle_hooks: Some(HostLifecycleHooks {
            probe_system_process_presence: Some(Arc::new(|_| Some(false))),
            is_mount_visible: Some(Arc::new(move |_| seen.load(Ordering::SeqCst))),
            ..Default::default()
        }),
        ..Default::default()
    };
    let backend = NativeApfsBackend::with_seams(options, seams).expect("backend");
    Fixture { dir, backend, visible, stages }
}

fn member(mount_point: &str, attached: bool) -> ContainerGroupMember {
    ContainerGroupMember {
        volume_id: format!("vol-{mount_point}"),
        mount_point: mount_point.to_string(),
        object_id: 1024,
        requested_write: true,
        recovery_identity: String::new(),
        launched_with_owner: true,
        attached,
        joined_at_utc: NetDateTime::utc_now(),
    }
}

/// A group owned by `owner` with the given members; registered in the backend.
fn group(fixture: &Fixture, owner: Arc<HostProcessState>, members: &[(&str, bool)]) -> Arc<ContainerGroupState> {
    let manifest = fixture.dir.join("container.manifest.json");
    std::fs::write(&manifest, b"{}").unwrap();
    let group = Arc::new(ContainerGroupState::new(UUID.to_string(), r"\\.\PhysicalDrive9".to_string(), 0, manifest, owner, true));
    {
        let mut map = group.members.lock().unwrap();
        for (mount_point, attached) in members {
            map.insert(IgnoreCaseKey(mount_point.to_string()), member(mount_point, *attached));
        }
    }
    fixture.backend.container_groups.insert(UUID, Arc::clone(&group));
    group
}

fn ready_mount(mount_point: &str) -> MountedVolumeState {
    let mut state = MountedVolumeState::new(format!("vol-{mount_point}"), mount_point, MountAccessMode::ReadWrite);
    state.mount_ready = true;
    state.write_backend = "Native".to_string();
    state.host_process_creation_time_file_time_utc = 42;
    state
}

/// An exited owner whose sidecar proves a durable terminal state.
fn released_owner(fixture: &Fixture) -> (Arc<HostProcessState>, HostFiles) {
    let files = host_files(&fixture.dir, "owner");
    let owner = Arc::new(host(exited(0), &files, MountAccessMode::ReadWrite, None).with_tracked_mount_point("Q:"));
    std::fs::write(&files.status, sidecar(owner.process_id, 0)).unwrap();
    (owner, files)
}

#[test]
fn poisoning_shows_members_read_only_and_is_diagnosed_once() {
    let f = fixture("group-poison");
    let (owner, _files) = released_owner(&f);
    let group = group(&f, owner, &[("Q:", true), ("R:", true)]);
    f.backend.mounts.insert("Q:", ready_mount("Q:"));
    let version = f.backend.mount_state_version.load(Ordering::SeqCst);

    f.backend.poison_container_group_no_lock(&group, "OwnerExitedWithMountNamespace");
    assert!(group.is_poisoned());
    let q = f.backend.mounts.get("Q:").unwrap();
    assert!(!q.mount_ready);
    assert_eq!(q.access_mode, MountAccessMode::ReadOnly);
    assert_eq!(q.write_backend, "Disabled");
    assert_eq!(q.native_write_safety_state, NativeWriteSafetyState::ReadOnlyFallback);
    assert_eq!(q.host_process_creation_time_file_time_utc, 0);
    assert!(!f.backend.mounts.contains_key("R:"), "an untracked member is not invented");
    assert_eq!(f.backend.mount_state_version.load(Ordering::SeqCst), version + 1);

    f.backend.poison_container_group_no_lock(&group, "again");
    assert_eq!(f.backend.mount_state_version.load(Ordering::SeqCst), version + 1, "already in fallback");
    let poisoned = f.stages.lock().unwrap().iter().filter(|s| *s == "container-owner-poisoned").count();
    assert_eq!(poisoned, 1);
    assert_eq!(group.poison_reason(), Some("OwnerExitedWithMountNamespace"));
}

#[test]
fn reaping_needs_absent_namespaces_and_proven_cleanup() {
    let f = fixture("group-reap");
    let (owner, files) = released_owner(&f);
    let group = group(&f, owner, &[("Q:", true)]);
    f.backend.mounts.insert("Q:", ready_mount("Q:"));

    f.visible.store(true, Ordering::SeqCst);
    assert!(!f.backend.reap_container_group_no_lock(&group, "test"), "a visible member mount keeps the group");
    assert!(f.backend.container_groups.contains_key(UUID));
    assert!(std::path::Path::new(&files.gate).exists());

    f.visible.store(false, Ordering::SeqCst);
    let _sync = f.backend.finalization_lock();
    assert!(f.backend.reap_container_group_no_lock(&group, "test"));
    assert!(!f.backend.container_groups.contains_key(UUID));
    assert!(!f.backend.mounts.contains_key("Q:"));
    assert!(!std::path::Path::new(&group.manifest_path).exists());
    assert!(!std::path::Path::new(&files.gate).exists(), "the owner's resources were released");
    assert!(f.stages.lock().unwrap().iter().any(|s| s == "container-group-reaped"));
}

#[test]
fn the_owner_exit_reaper_poisons_while_a_mount_is_still_visible() {
    let f = fixture("group-owner-exit");
    let (owner, _files) = released_owner(&f);
    let group = group(&f, Arc::clone(&owner), &[("Q:", true)]);

    f.visible.store(true, Ordering::SeqCst);
    assert_eq!(f.backend.try_reap_exited_container_group_by_owner_no_lock(&owner), (false, true));
    assert!(group.is_poisoned());

    f.visible.store(false, Ordering::SeqCst);
    assert_eq!(f.backend.try_reap_exited_container_group_by_owner_no_lock(&owner), (true, false));
    assert!(f.backend.container_groups.is_empty());

    let (stranger, _other) = released_owner(&f);
    assert_eq!(f.backend.try_reap_exited_container_group_by_owner_no_lock(&stranger), (false, false), "no group");
}

#[test]
fn group_lookup_finds_only_attached_members_ignoring_case() {
    let f = fixture("group-lookup");
    let (owner, _files) = released_owner(&f);
    group(&f, owner, &[("Q:", true), ("R:", false)]);
    let hit = f.backend.find_container_group_by_mount_point("q:").expect("attached member");
    assert_eq!(hit.group.container_uuid, UUID);
    assert_eq!(hit.mount_point, "q:");
    assert!(!f.backend.is_container_group_mount_no_lock("R:"), "a detached member is not owned");
    assert!(!f.backend.is_container_group_mount_no_lock("S:"));
}

#[test]
fn a_live_group_is_kept_and_an_exited_one_is_reaped() {
    let f = fixture("group-live");
    let files = host_files(&f.dir, "running");
    let running = Arc::new(host(spawn("ping -n 30 127.0.0.1"), &files, MountAccessMode::ReadWrite, None));
    group(&f, Arc::clone(&running), &[("Q:", true)]);
    assert!(f.backend.try_get_live_container_group_no_lock(UUID).is_some());
    assert!(running.process.kill());
    assert!(running.process.wait_for_exit(Some(Duration::from_secs(10))));
    f.backend.container_groups.clear();

    let (owner, _files) = released_owner(&f);
    group(&f, owner, &[("Q:", true)]);
    let _sync = f.backend.finalization_lock();
    assert!(f.backend.try_get_live_container_group_no_lock(UUID).is_none(), "exit proven and mounts gone");
    assert!(f.backend.container_groups.is_empty());
    assert!(f.backend.try_get_live_container_group_no_lock("ffffffffffffffffffffffffffffffff").is_none());
}
