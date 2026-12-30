//! Unit tests for the argv, slug and provenance seams (`ObserverCliBehaviorTests`,
//! `ObserverCatalogAttachTests`); the validator is covered by `tests/golden_observer.rs`.

use super::*;

#[test]
fn slug_keeps_safe_ascii_and_falls_back_to_device() {
    assert_eq!(build_device_slug(r"D:\images\My Disk.img").unwrap(), "My-Disk.img");
    assert_eq!(build_device_slug(r"\\.\PhysicalDrive2").unwrap(), "PhysicalDrive2");
    assert_eq!(build_device_slug("a/b/--x").unwrap(), "x");
    assert_eq!(build_device_slug("---").unwrap(), "device");
    assert_eq!(build_device_slug(&"x".repeat(129)).unwrap(), "device");
    assert_eq!(build_device_slug(&"x".repeat(128)).unwrap(), "x".repeat(128));
    assert_eq!(build_device_slug("disk\u{e9}.img").unwrap(), "disk-.img");
    assert!(build_device_slug("  ").unwrap_err().is_argument_exception());
}

#[test]
fn arguments_select_device_or_image_source() {
    let device = build_observer_arguments(r"\\?\physicaldrive3", DISCOVERY_PROFILE, "PhysicalDrive3").unwrap();
    assert_eq!(device, ["--device", r"\\?\physicaldrive3", "--profile", "managed-discovery", "--mode", "collect", "--device-id", "PhysicalDrive3"]);
    let image = build_observer_arguments(r"D:\a.img", DISCOVERY_PROFILE, "a.img").unwrap();
    assert_eq!(image[0], "--image");
    assert!(build_observer_arguments(r"D:\a.img", " ", "a.img").unwrap_err().message().ends_with("(Parameter 'profile')"));
}

#[test]
fn provenance_cap_only_lowers_writable() {
    let writable = ApfsVolumeCapability { decision: ApfsCapabilityDecision::Writable, reasons: vec!["r".into()], auto_mount_allowed: true };
    assert_eq!(apply_observer_provenance_cap(writable.clone(), true), writable);
    let capped = apply_observer_provenance_cap(writable, false);
    assert_eq!(capped.decision, ApfsCapabilityDecision::Readable);
    assert_eq!(capped.reasons, ["untrusted-observer-source", "r"]);
    assert!(!capped.auto_mount_allowed);
    let locked = ApfsVolumeCapability { decision: ApfsCapabilityDecision::Locked, reasons: vec![], auto_mount_allowed: false };
    assert_eq!(apply_observer_provenance_cap(locked.clone(), false), locked);
}

#[test]
fn observer_version_follows_the_dotnet_regex() {
    for ok in ["1.0.0", "1.12.345", "1.0.0\n"] {
        assert!(is_valid_observer_version(ok), "{ok:?}");
    }
    for bad in ["1.0", "2.0.0", "1.0.0.0", "1.0.0\n\n", "1.0.0 ", "1..0", "1.\u{661}.0", " 1.0.0"] {
        assert!(!is_valid_observer_version(bad), "{bad:?}");
    }
}

#[test]
fn blank_stdout_is_an_argument_error() {
    let error = parse_and_validate_evidence(" \n").unwrap_err();
    assert!(error.is_argument_exception());
    assert!(error.message().ends_with("(Parameter 'stdout')"));
}
