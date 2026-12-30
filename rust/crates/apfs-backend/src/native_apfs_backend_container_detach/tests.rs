//! Container eject: a quarantined or exited owner is reaped only once every namespace is gone;
//! a sibling detach must be acknowledged; the last volume stops the owner (never forced).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use apfs_json::NetDateTime;
use apfs_model::models::{MountAccessMode, MountedVolumeState};

use crate::apfs_container_status::{ContainerMountStatus, ContainerVolumeDrainStatus, ContainerVolumeStatus};
use crate::cancel::CancelToken;
use crate::native_apfs_backend::{BackendSeams, NativeApfsBackend};
use crate::native_apfs_backend_host::tests::{exited, host, host_files, sidecar, spawn};
use crate::native_apfs_backend_host::HostLifecycleHooks;
use crate::state::{ContainerGroupHit, ContainerGroupMember, ContainerGroupState, HostProcessState, IgnoreCaseKey};
use crate::test_support::TempDir;

use super::{is_quiesced, single_volume};

const UUID: &str = "11111111111141118111111111111111";
const Q: &str = "Q:\\";
const R: &str = "R:\\";

struct Fixture {
    dir: TempDir,
    backend: Arc<NativeApfsBackend>,
    visible: Arc<AtomicBool>,
}

fn fixture(name: &str) -> Fixture {
    let dir = TempDir::new(name);
    let visible = Arc::new(AtomicBool::new(false));
    let (mount_seen, drive_seen) = (Arc::clone(&visible), Arc::clone(&visible));
    let options = apfs_model::options::ServiceHostOptions {
        native_auto_discover_physical_drives: false,
        native_host_stop_timeout_seconds: 1,
        ..Default::default()
    };
    let seams = BackendSeams {
        write_diagnostics_root: Some(dir.join("diag")),
        lifecycle_hooks: Some(HostLifecycleHooks {
            probe_system_process_presence: Some(Arc::new(|_| Some(false))),
            is_mount_visible: Some(Arc::new(move |_| mount_seen.load(Ordering::SeqCst))),
            is_drive_visible: Some(Arc::new(move |_| drive_seen.load(Ordering::SeqCst))),
            ..Default::default()
        }),
        ..Default::default()
    };
    Fixture { backend: NativeApfsBackend::with_seams(options, seams).expect("backend"), dir, visible }
}

fn member(mount_point: &str, object_id: u64, attached: bool) -> ContainerGroupMember {
    ContainerGroupMember {
        volume_id: format!("vol-{object_id}"),
        mount_point: mount_point.to_string(),
        object_id,
        requested_write: true,
        recovery_identity: format!("identity-{object_id}"),
        launched_with_owner: true,
        attached,
        joined_at_utc: NetDateTime::utc_now(),
    }
}

fn group(f: &Fixture, owner: Arc<HostProcessState>, members: &[ContainerGroupMember]) -> Arc<ContainerGroupState> {
    let manifest = f.dir.join("container.manifest.json");
    std::fs::write(&manifest, b"{}").unwrap();
    let group = Arc::new(ContainerGroupState::new(UUID.to_string(), r"\\.\PhysicalDrive9".to_string(), 0, manifest, owner, true));
    {
        let mut map = group.members.lock().unwrap();
        for m in members {
            map.insert(IgnoreCaseKey(m.mount_point.clone()), m.clone());
            f.backend.mounts.insert(&m.mount_point, MountedVolumeState::new(m.volume_id.clone(), &m.mount_point, MountAccessMode::ReadWrite));
        }
    }
    f.backend.container_groups.insert(UUID, Arc::clone(&group));
    group
}

fn exited_owner(f: &Fixture, proven: bool) -> Arc<HostProcessState> {
    let files = host_files(&f.dir, "owner");
    let owner = Arc::new(host(exited(0), &files, MountAccessMode::ReadWrite, None).with_tracked_mount_point(Q));
    if proven {
        std::fs::write(&files.status, sidecar(owner.process_id, 0)).unwrap();
    }
    owner
}

fn hit(group: &Arc<ContainerGroupState>, mount_point: &str) -> ContainerGroupHit {
    ContainerGroupHit { group: Arc::clone(group), mount_point: mount_point.to_string() }
}

fn error(result: &apfs_model::models::UnmountResult) -> String {
    result.error.clone().unwrap_or_default()
}

#[test]
fn a_detached_member_is_not_mounted() {
    let f = fixture("detach-not-attached");
    let group = group(&f, exited_owner(&f, true), &[member(Q, 1024, true), member(R, 1025, false)]);
    let result = f.backend.detach_container_volume(&hit(&group, R), &CancelToken::none()).unwrap();
    assert!(!result.success);
    assert_eq!(error(&result), "Mount point 'R:\\' is not mounted.");
}

#[test]
fn an_exited_owner_is_reaped_once_every_namespace_is_gone() {
    let f = fixture("detach-owner-exited");
    let group = group(&f, exited_owner(&f, true), &[member(Q, 1024, true), member(R, 1025, true)]);
    f.visible.store(true, Ordering::SeqCst);
    let held = f.backend.detach_container_volume(&hit(&group, Q), &CancelToken::none()).unwrap();
    assert!(!held.success);
    assert!(error(&held).contains("ownership is quarantined"));
    assert_eq!(group.poison_reason(), Some("OwnerExitedBeforeEject"));
    let quarantined = f.backend.detach_container_volume(&hit(&group, Q), &CancelToken::none()).unwrap();
    assert!(error(&quarantined).contains("Container owner is quarantined (OwnerExitedBeforeEject)"));

    f.visible.store(false, Ordering::SeqCst);
    let reaped = f.backend.detach_container_volume(&hit(&group, Q), &CancelToken::none()).unwrap();
    assert!(reaped.success, "{:?}", reaped.error);
    assert!(f.backend.container_groups.is_empty());
    assert!(!f.backend.mounts.contains_key(Q) && !f.backend.mounts.contains_key(R));
}

#[test]
fn a_sibling_detach_without_a_control_endpoint_contains_the_owner() {
    let f = fixture("detach-no-endpoint");
    let files = host_files(&f.dir, "running");
    let owner = Arc::new(host(spawn("ping -n 30 127.0.0.1"), &files, MountAccessMode::ReadOnly, None).with_tracked_mount_point(Q));
    let group = group(&f, Arc::clone(&owner), &[member(Q, 1024, true), member(R, 1025, true)]);
    let result = f.backend.detach_container_volume(&hit(&group, Q), &CancelToken::none()).unwrap();
    assert!(!result.success);
    assert_eq!(
        error(&result),
        "FsHost could not detach 'Q:\\' (ControlEndpointUnavailable); the shared owner was quarantined and contained."
    );
    assert_eq!(group.poison_reason(), Some("Detach:ControlEndpointUnavailable"));
    assert!(owner.process.wait_for_exit(Some(Duration::from_secs(10))), "a read-only owner is stopped");
    // The exit watcher still writes its record: wait for it, so the folder can go.
    let started = std::time::Instant::now();
    while !std::path::Path::new(&f.dir.join("diag")).exists() && started.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_last_volume_waits_for_a_graceful_owner_and_says_what_is_not_proven() {
    let f = fixture("detach-last-graceful");
    let files = host_files(&f.dir, "running");
    // A native writer is asked to stop and waited for (never killed); this one exits by itself.
    let owner = Arc::new(host(spawn("ping -n 3 127.0.0.1"), &files, MountAccessMode::ReadWrite, Some("Native")).with_tracked_mount_point(Q));
    let group = group(&f, Arc::clone(&owner), &[member(Q, 1024, true)]);
    let result = f.backend.detach_container_volume(&hit(&group, Q), &CancelToken::none()).unwrap();
    assert!(owner.process.has_exited());
    assert!(!f.backend.capture_host_stop_result(&owner).forced_kill, "a graceful owner is never forced");
    // It left no last word: the drive is free again, but not everything was proven to be saved.
    assert!(!result.success && !result.pending_durability_cleared);
    assert!(result.host_ownership_released && f.backend.container_groups.is_empty());
}

#[test]
fn a_drive_whose_owner_ended_by_itself_is_free_again() {
    let f = fixture("group-owner-crashed");
    let group = group(&f, exited_owner(&f, false), &[member(Q, 1024, true), member(R, 1025, true)]);
    f.visible.store(true, Ordering::SeqCst);
    let mounts = f.backend.mount_states(&CancelToken::none()).unwrap();
    assert!(group.is_poisoned() && mounts.iter().all(|m| m.access_mode == MountAccessMode::ReadOnly), "a letter is still there");
    f.visible.store(false, Ordering::SeqCst);
    assert!(f.backend.mount_states(&CancelToken::none()).unwrap().is_empty(), "free to be mounted again");
    assert!(f.backend.container_groups.is_empty());
}

#[test]
fn the_last_volume_releases_a_proven_owner() {
    let f = fixture("detach-last-proven");
    let files = host_files(&f.dir, "running");
    let owner = Arc::new(host(spawn("ping -n 2 127.0.0.1"), &files, MountAccessMode::ReadWrite, Some("Native")).with_tracked_mount_point(Q));
    std::fs::write(&files.status, sidecar(owner.process_id, 0)).unwrap();
    let group = group(&f, Arc::clone(&owner), &[member(Q, 1024, true)]);
    let result = f.backend.detach_container_volume(&hit(&group, Q), &CancelToken::none()).unwrap();
    assert!(result.success, "{:?}", result.error);
    assert!(result.host_ownership_released && result.pending_durability_cleared);
    assert!(f.backend.container_groups.is_empty());
    assert!(f.backend.completed_host_stops.contains_key(Q), "the proven stop is remembered per member");
}

fn quiet_row(object_id: u64, identity: &str) -> ContainerVolumeStatus {
    ContainerVolumeStatus {
        object_id,
        recovery_identity: identity.to_string(),
        drain: Some(ContainerVolumeDrainStatus { accepted: 9, durable: 9, cleanup: 9, ..Default::default() }),
        ..Default::default()
    }
}

#[test]
fn a_detached_row_must_be_fully_quiesced() {
    assert!(is_quiesced(&quiet_row(1024, "a")));
    let mut pending = quiet_row(1024, "a");
    pending.drain.as_mut().unwrap().pending = true;
    assert!(!is_quiesced(&pending));
    let mut lagging = quiet_row(1024, "a");
    lagging.drain.as_mut().unwrap().cleanup = 8;
    assert!(!is_quiesced(&lagging));
    let mut served = quiet_row(1024, "a");
    served.mounted = true;
    assert!(!is_quiesced(&served));
    let mut no_drain = quiet_row(1024, "a");
    no_drain.drain = None;
    assert!(!is_quiesced(&no_drain));
}

#[test]
fn a_duplicate_status_row_is_no_row() {
    let status = ContainerMountStatus { volumes: vec![quiet_row(1024, "a"), quiet_row(1024, "b")], ..Default::default() };
    assert!(single_volume(&status, 1024).is_none());
    let status = ContainerMountStatus { volumes: vec![quiet_row(1024, "a"), quiet_row(1025, "b")], ..Default::default() };
    assert_eq!(single_volume(&status, 1025).unwrap().recovery_identity, "b");
    assert!(single_volume(&status, 7).is_none());
}
