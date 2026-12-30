use super::*;
use crate::native_recovery_storage::canonical_wal;
use crate::test_support::TempDir;
use apfs_model::capabilities::ApfsCapabilityDecision;
use apfs_model::models::NativeWriteReadiness;
use apfs_model::topology::{build_container_id, build_volume_id};
use sha2::{Digest, Sha256};

const CONTAINER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VOLUME: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn identity() -> String {
    format!("apfs-recovery-v1-{}", "A".repeat(43))
}

/// The writable volume row of `NativeRecoveryStorageTests.Inventory(image)`.
fn volume(image: &str) -> VolumeInfo {
    let _ = build_container_id(CONTAINER).expect("container id");
    let vid = build_volume_id(CONTAINER, 101).expect("volume id");
    let mut row = VolumeInfo::new(vid.clone(), image, "Main", true);
    row.supports_native_write = true;
    row.native_write_readiness = NativeWriteReadiness::Unavailable;
    row.recovery_identity = Some(identity());
    row.catalog_volume_id = Some(vid);
    row.catalog_container_uuid = Some(CONTAINER.to_string());
    row.catalog_volume_object_id = Some(101);
    row.catalog_volume_uuid = Some(VOLUME.to_string());
    row.catalog_decision = Some(ApfsCapabilityDecision::Writable);
    row.catalog_reasons = Some(Vec::new());
    row.catalog_auto_mount_allowed = Some(true);
    row
}

fn registration(source: &str, destination: &str) -> OrdinaryManagementImageRegistration {
    OrdinaryManagementImageRegistration { source_image: source.to_string(), destination_image: destination.to_string() }
}

fn dirs(temp: &TempDir) -> (String, String, String) {
    let (root, spool, recovery) = (temp.join("journals"), temp.join("spool"), temp.join("recovery"));
    for dir in [&root, &spool, &recovery] {
        std::fs::create_dir_all(dir).unwrap();
    }
    (root, spool, recovery)
}

/// `Assert.ThrowsAny<IOException>`: IOException or any of its subclasses.
fn is_io_family(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Io | ErrorKind::FileNotFound | ErrorKind::DirectoryNotFound | ErrorKind::PathTooLong | ErrorKind::EndOfStream
    )
}

fn ordinary_records(dir: &str) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("ordinary-image-"))
        .count()
}

#[test]
fn busy_source_cannot_publish_fresh_destination_or_provenance() {
    let temp = TempDir::new("ordinary-busy-source");
    let (source, image) = (temp.join("source.apfs"), temp.join("fresh.apfs"));
    std::fs::write(&source, vec![0u8; 1_048_576]).unwrap();
    // FileShare.Read with a writer open: the copy needs the source unwritten.
    let _writer = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).write(true).share_mode(1 /* FILE_SHARE_READ */).open(&source).unwrap()
    };
    let error = register_fresh_copy(&registration(&source, &image), temp.path(), temp.path(), temp.path()).unwrap_err();
    assert!(is_io_family(&error), "{error:?}");
    assert!(!std::path::Path::new(&image).exists());
    assert_eq!(ordinary_records(temp.path()), 0);
}

#[test]
fn fresh_copy_and_exact_original_launch_roots_survive_reload() {
    let temp = TempDir::new("ordinary-image-provenance");
    let (root, spool, recovery) = dirs(&temp);
    let (source, image) = (temp.join("source.apfs"), temp.join("fresh.apfs"));
    std::fs::write(&source, vec![0u8; 2_097_152]).unwrap();
    let reg = registration(&source, &image);
    register_fresh_copy(&reg, &root, &spool, &recovery).unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), std::fs::read(&image).unwrap());

    let row = volume(&image);
    let mut start = EnvironmentVariables::new();
    start.set("APFSACCESS_SPOOL_ROOT", Some(&spool));
    start.set("APFSACCESS_RECOVERY_ROOT", Some(&recovery));
    capture_launch(&mut start, &root, &image, "0", std::slice::from_ref(&row)).unwrap();

    let record = read(&root, &image, "0").unwrap();
    assert!(record.fresh_copy);
    assert_eq!(record.copied_from.as_deref(), Some(source.as_str()));
    let digest: String = Sha256::digest(std::fs::read(&image).unwrap()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(record.original_digest.as_deref(), Some(digest.as_str()));
    assert_eq!(record.launch_bindings().len(), 1);
    let binding = record.launch_bindings()[0].clone();
    assert_eq!(binding.wal, Some(canonical_wal(&spool, &identity()).unwrap()));

    // Registering the same pair again is idempotent.
    register_fresh_copy(&reg, &root, &spool, &recovery).unwrap();

    // A launch with a different spool root is refused and the record keeps the original roots.
    let other = temp.join("other-spool");
    std::fs::create_dir_all(&other).unwrap();
    start.set("APFSACCESS_SPOOL_ROOT", Some(&other));
    let drift = capture_launch(&mut start, &root, &image, "0", std::slice::from_ref(&row)).unwrap_err();
    assert_eq!(drift.kind(), ErrorKind::Io);
    assert_eq!(read(&root, &image, "0").unwrap().spool_root(), spool);

    // Replacing the image file breaks the binding to the record.
    let original = format!("{image}.original");
    std::fs::rename(&image, &original).unwrap();
    std::fs::copy(&original, &image).unwrap();
    let replaced = read(&root, &image, "0").unwrap_err();
    assert!(is_io_family(&replaced), "{replaced:?}");
}

#[test]
fn historical_image_cannot_be_relabelled_as_fresh() {
    let temp = TempDir::new("ordinary-historical");
    let (source, existing) = (temp.join("source.apfs"), temp.join("existing.apfs"));
    std::fs::write(&source, vec![0u8; 1_048_576]).unwrap();
    std::fs::write(&existing, vec![0u8; 1_048_576]).unwrap();
    let error = register_fresh_copy(&registration(&source, &existing), temp.path(), temp.path(), temp.path()).unwrap_err();
    assert!(is_io_family(&error), "{error:?}");
    assert_eq!(std::fs::metadata(&existing).unwrap().len(), 1_048_576);
}
