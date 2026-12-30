use apfs_model::drive_letters::{FirstFreeMountPolicy, MountPolicy};
use apfs_model::models::VolumeInfo;
use apfs_model::capabilities::ApfsCapabilityDecision;
use apfs_model::net::Guid;
use apfs_model::quit_marker;
use std::collections::HashSet;

fn sample_volume() -> VolumeInfo {
    let mut v = VolumeInfo::new("vol-1", "dev-1", "Sample", true);
    v.native_volume_path = Some(r"\\.\PhysicalDrive1\ApfsAccess_Volumes\Sample".into());
    v
}

fn pool(letters: &[&str]) -> Vec<String> {
    letters.iter().map(|s| s.to_string()).collect()
}

#[test]
fn select_drive_letter_uses_configured_pool() {
    let policy = FirstFreeMountPolicy::new(Some(&pool(&["P", "Q", "R"])), None);
    assert_eq!('R', policy.select_drive_letter(&sample_volume(), &HashSet::from(['P', 'Q'])).unwrap());
}

#[test]
fn select_drive_letter_throws_when_no_letters_remain_in_pool() {
    let policy = FirstFreeMountPolicy::new(Some(&pool(&["X"])), None);
    let error = policy.select_drive_letter(&sample_volume(), &HashSet::from(['X'])).unwrap_err();
    assert!(matches!(error, apfs_model::error::Error::InvalidOperation(_)));
}

#[test]
fn select_drive_letter_normalizes_occupied_letters_without_persistence() {
    let policy = FirstFreeMountPolicy::new(Some(&pool(&["p", "Q"])), None);
    assert_eq!('Q', policy.select_drive_letter(&sample_volume(), &HashSet::from(['p'])).unwrap());
    assert!(policy.select_drive_letter(&sample_volume(), &HashSet::from(['p', 'q'])).is_err());
}

#[test]
fn should_auto_mount_returns_true_for_legacy_volume() {
    assert!(FirstFreeMountPolicy::default().should_auto_mount(&sample_volume()));
}

fn with_verdict(decision: ApfsCapabilityDecision, reasons: &[&str], auto: bool) -> VolumeInfo {
    let mut v = sample_volume();
    v.catalog_decision = Some(decision);
    v.catalog_reasons = Some(reasons.iter().map(|s| s.to_string()).collect());
    v.catalog_auto_mount_allowed = Some(auto);
    v
}

#[test]
fn should_auto_mount_allows_ordinary_eligible_data_volume() {
    assert!(FirstFreeMountPolicy::default().should_auto_mount(&with_verdict(ApfsCapabilityDecision::Writable, &[], true)));
}

#[test]
fn should_auto_mount_refuses_special_role_volumes() {
    for role in ["system", "recovery", "preboot", "vm", "update", "backup"] {
        let reason = format!("special-role:{role}");
        let v = with_verdict(ApfsCapabilityDecision::Readable, &[&reason], false);
        assert!(!FirstFreeMountPolicy::default().should_auto_mount(&v), "{role}");
    }
}

#[test]
fn should_auto_mount_refuses_non_writable_decisions() {
    for decision in [ApfsCapabilityDecision::Locked, ApfsCapabilityDecision::Unsupported, ApfsCapabilityDecision::ReadOnlyFeature] {
        let v = with_verdict(decision, &["locked-encrypted"], false);
        assert!(!FirstFreeMountPolicy::default().should_auto_mount(&v), "{decision:?}");
    }
}

#[test]
fn should_auto_mount_refuses_writable_decision_with_reasons() {
    let v = with_verdict(ApfsCapabilityDecision::Writable, &["special-role:system"], true);
    assert!(!FirstFreeMountPolicy::default().should_auto_mount(&v));
}

// ---- DriveLetterCommitBoundaryTests ----


// ---- QuitRequestMarkerTests ----

fn utc(text: &str) -> apfs_json::NetDateTime {
    apfs_json::NetDateTime::parse(text).expect("valid timestamp")
}

fn marker_path() -> String {
    std::env::temp_dir()
        .join("apfsaccess-quit-marker-tests")
        .join(Guid::new_v4().to_n())
        .join("temp")
        .join("ApfsAccess")
        .join("quit-requested")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn write_marker_overwrites_existing_marker_atomically() {
    let path = marker_path();
    let (first, second) = (utc("2026-08-13T05:00:00Z"), utc("2026-08-13T05:01:00Z"));
    assert!(quit_marker::write_marker(first, Some(&path)));
    assert!(quit_marker::write_marker(second, Some(&path)));
    assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), "2026-08-13T05:01:00.0000000Z");
    let directory = std::path::Path::new(&path).parent().unwrap();
    let temporaries =
        std::fs::read_dir(directory).unwrap().filter(|e| e.as_ref().unwrap().path().extension().is_some_and(|x| x == "tmp")).count();
    assert_eq!(0, temporaries);
    std::fs::remove_file(&path).unwrap();
}
