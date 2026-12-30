//! Live checks of the device helpers (the pure spelling rules are in `golden_parity.rs`).
//! Nothing here needs elevation; opening a physical drive for its descriptor does, so those
//! checks only assert the shape of a result when one is returned.

use std::cell::RefCell;

use apfs_win::drives::{
    display_name_from_descriptor, enumerate_physical_drives, has_dos_device, logical_drive_mask, probe_mount_point,
    query_dos_device, try_get_physical_drive_display_name, try_get_physical_drive_layout_fingerprint, try_parse_physical_drive_number,
    MountNamespaceObservation, MountProbeHooks,
};

#[test]
fn physical_drive_enumeration_returns_sorted_canonical_paths() {
    let drives = enumerate_physical_drives();
    assert!(!drives.is_empty(), "this machine has at least one disk");
    let numbers: Vec<i32> = drives.iter().map(|path| try_parse_physical_drive_number(Some(path)).expect("canonical spelling")).collect();
    let mut sorted = numbers.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(numbers, sorted);
    for (path, number) in drives.iter().zip(&numbers) {
        assert_eq!(path, &format!(r"\\.\PhysicalDrive{number}"));
    }
}

#[test]
fn descriptor_queries_return_well_formed_values_when_permitted() {
    let first = enumerate_physical_drives().into_iter().next().unwrap();
    if let Some(name) = try_get_physical_drive_display_name(&first) {
        assert!(!name.trim().is_empty());
        assert_eq!(name, name.trim());
    }
    // `\\?\` spells the same device.
    let respelled = first.replacen(r"\\.\", r"\\?\", 1);
    assert_eq!(try_get_physical_drive_display_name(&first), try_get_physical_drive_display_name(&respelled));
    if let Some(fingerprint) = try_get_physical_drive_layout_fingerprint(&first) {
        assert_eq!(fingerprint.kind, "layout");
        assert_eq!(fingerprint.value.len(), 64);
        assert!(fingerprint.value.bytes().all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)));
    }
    assert_eq!(try_get_physical_drive_display_name("   "), None);
    assert_eq!(try_get_physical_drive_layout_fingerprint(r"\\.\PhysicalDrive987654"), None);
}

fn descriptor(vendor: Option<&[u8]>, product: Option<&[u8]>, length: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; length.max(64)];
    let mut next = 40usize;
    for (field, value) in [(12usize, vendor), (16usize, product)] {
        if let Some(value) = value {
            buffer[field..field + 4].copy_from_slice(&(next as u32).to_le_bytes());
            buffer[next..next + value.len()].copy_from_slice(value);
            next += value.len() + 1;
        }
    }
    buffer
}

#[test]
fn storage_descriptor_names_follow_the_csharp_decoding() {
    let buffer = descriptor(Some(b"  ACME   "), Some(b"Disk 9\xE9 "), 128);
    assert_eq!(display_name_from_descriptor(&buffer, 128).as_deref(), Some("ACME Disk 9?"));
    let buffer = descriptor(None, Some(b"OnlyProduct"), 128);
    assert_eq!(display_name_from_descriptor(&buffer, 128).as_deref(), Some("OnlyProduct"));
    let buffer = descriptor(Some(b"   "), Some(b"\t"), 128);
    assert_eq!(display_name_from_descriptor(&buffer, 128), None);
    let buffer = descriptor(Some(b"ACME"), Some(b"Disk"), 128);
    assert_eq!(display_name_from_descriptor(&buffer, 35), None, "fewer than 36 bytes returned");
}

#[test]
fn dos_device_and_logical_drive_helpers_see_the_system_drive() {
    let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let letter = system.chars().next().unwrap().to_ascii_uppercase();
    assert_ne!(logical_drive_mask() & (1 << (letter as u32 - 'A' as u32)), 0);
    assert!(query_dos_device(&format!("{letter}:"), 4096).unwrap().starts_with(r"\Device\"));
    assert!(has_dos_device(&format!("{}:\\", letter.to_ascii_lowercase())));
    assert_eq!(query_dos_device("APFSWIN_NO_SUCH_DEVICE", 4096), Err(2));
    assert_eq!(probe_mount_point(&format!("{letter}:"), &MountProbeHooks::default()), MountNamespaceObservation::Present);
}

#[test]
fn mount_probe_follows_the_csharp_decision_table() {
    let calls = RefCell::new(Vec::<(String, usize)>::new());
    let calls_ref = &calls;
    let dos = |answers: Vec<(u32, u32)>| {
        let answers = RefCell::new(answers.into_iter());
        let calls = calls_ref;
        move |name: &str, capacity: usize| {
            calls.borrow_mut().push((name.to_string(), capacity));
            answers.borrow_mut().next().unwrap_or((0, 122))
        }
    };
    let none = MountProbeHooks::default();
    for bad in ["", "  ", "1:", "C", "CC", "C:x", r"\\?\C:\", "ü:"] {
        assert_eq!(probe_mount_point(bad, &none), MountNamespaceObservation::Unknown, "{bad:?}");
    }

    let present = dos(vec![(5, 0)]);
    let hooks = MountProbeHooks { query_dos_device: Some(&present), ..Default::default() };
    assert_eq!(probe_mount_point(r"q:\", &hooks), MountNamespaceObservation::Present);
    assert_eq!(calls.borrow().last().cloned(), Some(("Q:".to_string(), 4096)));

    let absent = dos(vec![(0, 2)]);
    let hooks = MountProbeHooks { query_dos_device: Some(&absent), ..Default::default() };
    assert_eq!(probe_mount_point("Q:", &hooks), MountNamespaceObservation::Absent);

    calls.borrow_mut().clear();
    let growing = dos(vec![(0, 122), (0, 122), (0, 122), (0, 122)]);
    let hooks = MountProbeHooks { query_dos_device: Some(&growing), ..Default::default() };
    assert_eq!(probe_mount_point("Q:", &hooks), MountNamespaceObservation::Unknown);
    let capacities: Vec<usize> = calls.borrow().iter().map(|(_, capacity)| *capacity).collect();
    assert_eq!(capacities, vec![4096, 8192, 16384, 32768]);

    let other = dos(vec![(0, 5)]);
    let hooks = MountProbeHooks { query_dos_device: Some(&other), ..Default::default() };
    assert_eq!(probe_mount_point("Q:", &hooks), MountNamespaceObservation::Unknown);

    let attributes = |answer: (u32, u32)| move |_: &str| answer;
    for (answer, expected) in [
        ((u32::MAX, 2), MountNamespaceObservation::Absent),
        ((u32::MAX, 3), MountNamespaceObservation::Absent),
        ((u32::MAX, 5), MountNamespaceObservation::Unknown),
        ((0x410, 0), MountNamespaceObservation::Present),
        ((0x10, 0), MountNamespaceObservation::Absent),
        ((0x20, 0), MountNamespaceObservation::Unknown),
    ] {
        let query = attributes(answer);
        let hooks = MountProbeHooks { query_mount_attributes: Some(&query), ..Default::default() };
        assert_eq!(probe_mount_point(r"C:\mnt\apfs", &hooks), expected, "{answer:?}");
    }
    let real = tempdir_path();
    assert_eq!(probe_mount_point(&real, &none), MountNamespaceObservation::Absent, "a plain directory is not a mount");
    std::fs::remove_dir(&real).unwrap();
    assert_eq!(probe_mount_point(&real, &none), MountNamespaceObservation::Absent);
}

fn tempdir_path() -> String {
    let path = std::env::temp_dir().join(format!("apfs-win-mount-{}", apfs_win::sentinels::new_guid_n()));
    std::fs::create_dir_all(&path).unwrap();
    apfs_win::dotnet::get_full_path(&path.display().to_string()).unwrap().trim_end_matches('\\').to_string()
}
