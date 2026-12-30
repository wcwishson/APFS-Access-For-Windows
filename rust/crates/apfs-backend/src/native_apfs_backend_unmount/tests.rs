//! Single-host eject: refusals keep ownership and say what to do; a proven stop releases the
//! owner and forgets the mount.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use apfs_model::models::{MountAccessMode, MountedVolumeState};

use crate::cancel::CancelToken;
use crate::native_apfs_backend::NativeApfsBackend;
use crate::native_apfs_backend_host::tests::{backend, exited, host, host_files, proving_hooks, sidecar};
use crate::native_apfs_backend_host::HostLifecycleHooks;
use crate::state::HostStopResult;
use crate::test_support::TempDir;

const Q: &str = "Q:\\";

fn with_drive(dir: &TempDir) -> (Arc<NativeApfsBackend>, Arc<AtomicBool>) {
    let visible = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&visible);
    let hooks = HostLifecycleHooks { is_drive_visible: Some(Arc::new(move |_| seen.load(Ordering::SeqCst))), ..proving_hooks() };
    (backend(dir, hooks), visible)
}

fn listed(mount_point: &str) -> MountedVolumeState {
    let mut mount = MountedVolumeState::new("vol", mount_point, MountAccessMode::ReadWrite);
    mount.mount_ready = true;
    mount
}

fn error(result: &apfs_model::models::UnmountResult) -> &str {
    result.error.as_deref().unwrap_or_default()
}

#[test]
fn a_blank_or_unknown_mount_point_is_refused() {
    let dir = TempDir::new("unmount-unknown");
    let (backend, _) = with_drive(&dir);
    let blank = backend.unmount("  ", &CancelToken::none()).unwrap();
    assert!(!blank.success);
    assert_eq!(error(&blank), "Mount point was not provided.");
    let unknown = backend.unmount("q:", &CancelToken::none()).unwrap();
    assert_eq!(unknown.mount_point, Q, "mount points are normalized to the drive root");
    assert_eq!(error(&unknown), "Mount point 'Q:\\' is not mounted.");
}

#[test]
fn a_listed_mount_without_an_owner_waits_for_its_drive_letter() {
    let dir = TempDir::new("unmount-orphan");
    let (backend, visible) = with_drive(&dir);
    backend.mounts.insert(Q, listed(Q));
    visible.store(true, Ordering::SeqCst);
    let held = backend.unmount("Q:", &CancelToken::none()).unwrap();
    assert!(!held.success && !held.mount_removed);
    assert!(error(&held).contains("remained visible after FsHost stopped"));
    assert!(backend.mounts.contains_key(Q));

    visible.store(false, Ordering::SeqCst);
    // The sweep at the start of eject forgets a mount nothing owns once its letter is gone.
    let gone = backend.unmount("Q:", &CancelToken::none()).unwrap();
    assert!(!backend.mounts.contains_key(Q));
    assert_eq!(error(&gone), "Mount point 'Q:\\' is not mounted.");
}

#[test]
fn a_completed_stop_is_reported_once_its_drive_is_gone() {
    let dir = TempDir::new("unmount-completed");
    let (backend, _) = with_drive(&dir);
    let completed = HostStopResult {
        process_exited: true,
        exit_code: Some(0),
        guardian_settled: true,
        mount_absent: true,
        ownership_released: true,
        pending_durability_cleared: true,
        ..Default::default()
    };
    backend.completed_host_stops.insert(Q, completed);
    backend.mounts.insert(Q, listed(Q));
    let result = backend.unmount("Q:", &CancelToken::none()).unwrap();
    assert!(result.success, "{:?}", result.error);
    assert!(result.host_ownership_released && result.pending_durability_cleared);
    assert!(!backend.mounts.contains_key(Q));
    assert!(!backend.completed_host_stops.contains_key(Q), "the stored result is single-use");
}

#[test]
fn ejecting_an_exited_host_releases_it_when_its_release_is_proven() {
    let dir = TempDir::new("unmount-proven");
    let (backend, _) = with_drive(&dir);
    let files = host_files(&dir, "h");
    let owner = Arc::new(host(exited(0), &files, MountAccessMode::ReadOnly, None).with_tracked_mount_point(Q));
    std::fs::write(&files.status, sidecar(owner.process_id, 0)).unwrap();
    backend.hosts.insert(Q, Arc::clone(&owner));
    backend.mounts.insert(Q, listed(Q));
    // The sweep at the start of eject already proves this exit; eject then reports it.
    let result = backend.unmount(Q, &CancelToken::none()).unwrap();
    assert!(result.success, "{:?}", result.error);
    assert!(result.host_ownership_released);
    assert!(backend.hosts.is_empty());
    assert!(!backend.mounts.contains_key(Q));
    assert!(!std::path::Path::new(&files.gate).exists());
}

#[test]
fn ejecting_a_host_that_ended_by_itself_says_what_is_not_proven() {
    let dir = TempDir::new("unmount-unproven");
    let (backend, _) = with_drive(&dir);
    let files = host_files(&dir, "h");
    let owner = Arc::new(host(exited(3), &files, MountAccessMode::ReadWrite, None).with_tracked_mount_point(Q));
    backend.hosts.insert(Q, Arc::clone(&owner));
    backend.mounts.insert(Q, listed(Q));
    let result = backend.unmount(Q, &CancelToken::none()).unwrap();
    assert!(!result.success && !result.pending_durability_cleared, "{result:?}");
    assert!(result.mount_removed && result.host_ownership_released, "nothing can write any more: {result:?}");
    assert!(backend.hosts.is_empty());
}
