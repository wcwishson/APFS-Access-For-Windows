//! Device discovery: observer snapshot rows (canonical ids, provenance cap, bound topology), the
//! fingerprint cache, the legacy fallback for images, and the fail-closed source binding.

use std::sync::Arc;

use apfs_model::capabilities::ApfsCapabilityDecision;
use apfs_model::models::{MountAccessMode, MountedVolumeState, NativeWriteReadiness};
use apfs_model::options::ServiceHostOptions;
use apfs_model::topology::ApfsObserverEvidence;

use super::bind_discovery_topology;
use crate::apfs_device_layout::tests::nxsb;
use crate::cancel::CancelToken;
use crate::native_apfs_backend::{BackendSeams, NativeApfsBackend};
use crate::native_apfs_backend_host::HostLifecycleHooks;
use crate::native_apfs_observer::{build_device_slug, parse_and_validate_evidence, UNTRUSTED_OBSERVER_SOURCE_REASON};
use crate::platform::Platform;
use crate::test_support::{ScriptRunner, TempDir};

const VOLUME_ID: &str = "apfs-vol:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:101";

/// The `legacy1` golden seed: one container, one writable data volume, on `device`.
fn evidence_json(device: &str) -> String {
    let seeds = include_str!("../../tests/golden/observer-seeds.tsv");
    let seed = seeds.lines().find_map(|line| line.strip_prefix("legacy1\t")).expect("legacy1 seed");
    let escaped = device.replace('\\', "\\\\");
    let slug = build_device_slug(device).unwrap();
    seed.replace("\"path\":\"given-path\"", &format!("\"path\":\"{escaped}\""))
        .replace("\"apfs-disk:test-image\"", &format!("\"apfs-disk:{slug}\""))
        .replace("\"deviceIdentifier\":\"test-image\"", &format!("\"deviceIdentifier\":\"{escaped}\""))
}

/// An image file holding one container superblock (so legacy reads find it) at offset zero.
fn image(dir: &TempDir, name: &str) -> String {
    let path = dir.join(name);
    let mut bytes = nxsb(4096, 5, [0xAA; 16], 1026);
    bytes.extend(vec![0u8; 4096]);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn backend(dir: &TempDir, runner: Option<Arc<ScriptRunner>>, options: ServiceHostOptions, hooks: HostLifecycleHooks) -> Arc<NativeApfsBackend> {
    // Without a runner there is no observer: its path does not exist.
    let observer = dir.join("ApfsObserver.exe");
    if runner.is_some() {
        std::fs::write(&observer, b"stub").unwrap();
    }
    let options = ServiceHostOptions {
        native_auto_discover_physical_drives: false,
        ..options
    };
    let seams = BackendSeams {
        platform: runner.map(|tools| Platform { tools, ..Platform::system() }),
        observer_path_override: Some(observer),
        write_diagnostics_root: Some(dir.join("diag")),
        lifecycle_hooks: Some(hooks),
        ..Default::default()
    };
    NativeApfsBackend::with_seams(options, seams).expect("backend")
}

#[test]
fn snapshot_rows_are_canonical_capped_and_bound_to_this_device() {
    let dir = TempDir::new("discovery-snapshot");
    let device = image(&dir, "disk.img");
    let runner = ScriptRunner::new(&[(0, &evidence_json(&device), "")]);
    let backend = backend(&dir, Some(Arc::clone(&runner)), ServiceHostOptions::default(), HostLifecycleHooks::default());

    let found = backend.discover_device(&device, false, &CancelToken::none()).unwrap().expect("device");
    assert_eq!(found.display_name, "APFS Image (disk.img)");
    assert_eq!(found.volumes.len(), 1);
    let volume = &found.volumes[0];
    assert_eq!(volume.volume_name, "Main");
    let catalog = volume.catalog.as_ref().unwrap();
    assert_eq!(catalog.catalog_volume_id, VOLUME_ID);
    // Override-sourced evidence never stays Writable.
    assert_eq!(catalog.decision, ApfsCapabilityDecision::Readable);
    assert_eq!(catalog.reasons.first().map(String::as_str), Some(UNTRUSTED_OBSERVER_SOURCE_REASON));
    assert_eq!(volume.mount_target.volume_object_id, Some(101));
    assert_eq!(volume.mount_target.store_id.as_deref(), Some("apfs-store:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(volume.mount_target.recovery_identity.is_some());
    let topology = found.topology.as_ref().unwrap();
    let disk = format!("apfs-disk:{}", build_device_slug(&device).unwrap());
    assert_eq!(topology.disk_ids, [disk]);

    let row = backend.volume_cache.get(VOLUME_ID).expect("cached row");
    assert_eq!(row.catalog_decision, Some(ApfsCapabilityDecision::Readable));
    assert!(row.write_block_reason.as_deref().unwrap().starts_with("Observer catalog decision 'Readable' disallows write"));
    assert_eq!(backend.container_device_index.get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").as_deref(), Some(device.as_str()));
    assert!(backend.mount_targets_by_volume_id.contains_key(VOLUME_ID));

    // Unchanged fingerprint: served from the cache without running the observer again.
    let again = backend.discover_device(&device, false, &CancelToken::none()).unwrap().unwrap();
    assert_eq!(again, found);
    assert_eq!(runner.calls().len(), 1);
    assert_eq!(runner.calls()[0][..2], ["--image".to_string(), device.clone()]);
}

#[test]
fn an_authoritative_scan_reruns_the_observer_and_drops_vanished_rows() {
    let dir = TempDir::new("discovery-authoritative");
    let device = image(&dir, "disk.img");
    let runner = ScriptRunner::new(&[(0, &evidence_json(&device), ""), (0, "{}", "")]);
    let backend = backend(&dir, Some(Arc::clone(&runner)), ServiceHostOptions::default(), HostLifecycleHooks::default());
    backend.discover_device(&device, false, &CancelToken::none()).unwrap().unwrap();
    assert!(backend.volume_cache.contains_key(VOLUME_ID));

    // Malformed evidence on an image falls back to the legacy row; the canonical row is gone.
    let rescanned = backend.discover_device(&device, true, &CancelToken::none()).unwrap().unwrap();
    assert_eq!(runner.calls().len(), 2);
    assert!(rescanned.topology.is_none());
    assert_eq!(rescanned.volumes[0].volume_name, "Main");
    assert!(!backend.volume_cache.contains_key(VOLUME_ID));
    assert!(backend.volume_cache.contains_key(&format!("{device}|Main")));
}

#[test]
fn evidence_for_another_source_fails_closed_with_a_diagnostic() {
    let dir = TempDir::new("discovery-foreign");
    let device = image(&dir, "disk.img");
    let other = dir.join("other.img");
    let runner = ScriptRunner::new(&[(0, &evidence_json(&other), "")]);
    let backend = backend(&dir, Some(runner), ServiceHostOptions::default(), HostLifecycleHooks::default());

    assert!(backend.discover_device(&device, false, &CancelToken::none()).unwrap().is_none());
    assert_eq!(backend.discovery_diagnostics.get(&device).as_deref(), Some("Observer source identity could not be verified."));
    assert!(backend.volume_cache.is_empty());
}

#[test]
fn without_an_observer_an_image_gets_its_legacy_row() {
    let dir = TempDir::new("discovery-legacy");
    let device = image(&dir, "plain.img");
    let backend = backend(&dir, None, ServiceHostOptions::default(), HostLifecycleHooks::default());

    let found = backend.discover_device(&device, false, &CancelToken::none()).unwrap().unwrap();
    assert!(found.topology.is_none());
    let volume = &found.volumes[0];
    assert_eq!((volume.volume_name.as_str(), volume.catalog.is_none()), ("Main", true));
    assert_eq!(volume.native_volume_path, format!(r"{device}\ApfsAccess_Volumes\Main"));
    // Trusted container metadata gives a recovery identity even without a catalog.
    assert!(volume.mount_target.recovery_identity.is_some());
    let row = backend.volume_cache.get(&format!("{device}|Main")).unwrap();
    assert_eq!(row.native_write_readiness, NativeWriteReadiness::Unavailable);
}

#[test]
fn a_native_row_on_an_unadmitted_source_is_published_read_only() {
    let dir = TempDir::new("discovery-admission");
    let device = image(&dir, "disk.img");
    let options = ServiceHostOptions {
        enable_native_write: true,
        write_backend_mode: "Native".into(),
        ..Default::default()
    };
    let hooks = HostLifecycleHooks { source_admission: Some(Arc::new(|_, _| Some("source refused".into()))), ..Default::default() };
    let backend = backend(&dir, None, options, hooks);
    backend.discover_device(&device, false, &CancelToken::none()).unwrap().unwrap();
    let row = backend.volume_cache.get(&format!("{device}|Main")).unwrap();
    assert!(!row.supports_native_write && !row.supports_read_write);
    assert_eq!(row.native_write_readiness, NativeWriteReadiness::Unavailable);
    assert_eq!(row.native_write_admission_block_reason.as_deref(), Some("source refused"));
}

#[test]
fn topology_binds_only_this_exact_single_source() {
    let device = r"D:\images\disk.img";
    let evidence: ApfsObserverEvidence = parse_and_validate_evidence(&evidence_json(device)).unwrap();
    let bound = bind_discovery_topology(device, 7, &evidence).unwrap();
    assert_eq!((bound.generation, bound.device_id.as_str()), (7, device));
    assert!(bind_discovery_topology(r"D:\images\other.img", 7, &evidence).is_none());
    let mut with_secondary = evidence.clone();
    with_secondary.secondary_sources = None;
    assert!(bind_discovery_topology(device, 7, &with_secondary).is_none());
}

#[test]
fn no_ordinary_image_registrations_needs_no_roots() {
    let dir = TempDir::new("discovery-ordinary");
    let backend = backend(&dir, None, ServiceHostOptions::default(), HostLifecycleHooks::default());
    backend.ensure_ordinary_image_registrations(&CancelToken::none()).unwrap();
}

/// The mount program cannot check a container of which one volume is encrypted.
#[test]
fn a_volume_beside_an_encrypted_one_is_shown_but_not_mounted() {
    let dir = TempDir::new("discovery-beside");
    let device = image(&dir, "two.img");
    let seeds = include_str!("../../tests/golden/observer-seeds.tsv");
    let seed = seeds.lines().find_map(|line| line.strip_prefix("legacy2\t")).unwrap();
    let evidence = seed
        .replace(r"D:\\\\img\\\\two.img", &device.replace('\\', r"\\"))
        .replace("apfs-disk:two.img", &format!("apfs-disk:{}", build_device_slug(&device).unwrap()));
    let runner = ScriptRunner::new(&[(0, &evidence, "")]);
    let backend = backend(&dir, Some(runner), ServiceHostOptions::default(), HostLifecycleHooks::default());
    let found = backend.discover_device(&device, false, &CancelToken::none()).unwrap().expect("device");
    let named = |name: &str| found.volumes.iter().find(|v| v.volume_name == name).unwrap();
    let catalog = named("Alpha").catalog.as_ref().unwrap();
    assert_eq!((catalog.decision, catalog.reasons.as_slice()), (ApfsCapabilityDecision::Unsupported, ["beside-encrypted".to_string()].as_slice()));
    assert!(!catalog.auto_mount_allowed && !named("Alpha").is_encrypted && named("Beta").is_encrypted);
    assert_ne!(named("Beta").catalog.as_ref().unwrap().reasons, catalog.reasons);
}

/// The window asks about open files with this name, so it must not be the one before a renaming.
#[test]
fn a_new_name_reaches_the_mounted_volume() {
    let dir = TempDir::new("discovery-renamed");
    let device = image(&dir, "named.img");
    let backend = backend(&dir, None, ServiceHostOptions::default(), HostLifecycleHooks::default());
    backend.discover_device(&device, false, &CancelToken::none()).unwrap();
    for (id, letter) in [(VOLUME_ID, "Q:"), ("another", "R:")] {
        backend.mounts.insert(letter, MountedVolumeState::new(id, letter, MountAccessMode::ReadWrite));
    }
    backend.renamed(&device, VOLUME_ID, "New");
    assert_eq!(backend.mounts.get("Q:").unwrap().volume_name.as_deref(), Some("New"));
    assert_eq!(backend.mounts.get("R:").unwrap().volume_name, None);
}
