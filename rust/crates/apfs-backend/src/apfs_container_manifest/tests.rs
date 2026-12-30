use super::*;
use crate::test_support::TempDir;

const CONTAINER_HEX: &str = "a9cb92d28b7c4b599eab633c7625f491";
const DEVICE: &str = r"D:\test-device.apfs.img";

fn volume(oid: u64, container: &str, name: Option<&str>, mount: &str, write: bool, recovery: Option<&str>) -> ContainerManifestVolume {
    ContainerManifestVolume::new(oid, container, name.map(str::to_string), mount, write, recovery.map(str::to_string))
}

fn sha_hex(text: &str) -> String {
    apfs_model::net::hex_lower(&apfs_model::net::sha256(text.as_bytes()))
}

#[test]
fn checksum_matches_independent_recompute_and_file_round_trips() {
    let volumes = [
        volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, Some("rec-101")),
        volume(102, CONTAINER_HEX, Some("Backup"), "F:\\", false, Some("rec-102")),
    ];
    let actual = compute_manifest_sha256(CONTAINER_HEX, DEVICE, 20480, &volumes).unwrap();
    let expected = sha_hex(concat!(
        "manifest-check-v1\n",
        "a9cb92d28b7c4b599eab633c7625f491\n",
        "D:\\test-device.apfs.img\n",
        "20480\n",
        "101\n",
        "a9cb92d28b7c4b599eab633c7625f491\n",
        "Data\n",
        "E:\\\n",
        "W\n",
        "rec-101\n",
        "102\n",
        "a9cb92d28b7c4b599eab633c7625f491\n",
        "Backup\n",
        "F:\\\n",
        "R\n",
        "rec-102\n"
    ));
    assert_eq!(actual, expected);

    let temp = TempDir::new("manifest-roundtrip");
    let written = write_manifest(CONTAINER_HEX, DEVICE, 20480, &volumes, Some(temp.path())).unwrap();
    assert_eq!(written.manifest_sha256, expected);
    let bytes = std::fs::read(&written.manifest_path).unwrap();
    let root = JsonElement::parse_bytes(&bytes, Default::default(), true).unwrap();
    assert_eq!(root.get_property("format").unwrap().get_string().unwrap(), Some(MANIFEST_FORMAT));
    assert_eq!(root.get_property("version").unwrap().get_i32().unwrap(), 1);
    assert_eq!(root.get_property("manifestSha256").unwrap().get_string().unwrap(), Some(expected.as_str()));
    assert_eq!(root.get_property("volumes").unwrap().array_length().unwrap(), 2);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("{\r\n  \"format\": \"apfs-access-container-manifest\",\r\n  \"version\": 1,"));
    assert!(text.contains("\"mount\": \"E:\\\\\""));
    assert!(!text.ends_with('\n'));
}

#[test]
fn missing_optionals_serialize_as_empty() {
    let missing = [volume(101, CONTAINER_HEX, None, "E:\\", true, None)];
    let empty = [volume(101, CONTAINER_HEX, Some(""), "E:\\", true, Some(""))];
    assert_eq!(
        compute_manifest_sha256(CONTAINER_HEX, DEVICE, 0, &empty).unwrap(),
        compute_manifest_sha256(CONTAINER_HEX, DEVICE, 0, &missing).unwrap()
    );
}

#[test]
fn volume_order_is_significant() {
    let forward = [
        volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, Some("r1")),
        volume(102, CONTAINER_HEX, Some("Backup"), "F:\\", false, Some("r2")),
    ];
    let reversed = [forward[1].clone(), forward[0].clone()];
    assert_ne!(
        compute_manifest_sha256(CONTAINER_HEX, DEVICE, 0, &forward).unwrap(),
        compute_manifest_sha256(CONTAINER_HEX, DEVICE, 0, &reversed).unwrap()
    );
}

#[test]
fn container_uuid_normalized_to_lowercase() {
    let volumes = [volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, Some("r1"))];
    let upper = CONTAINER_HEX.to_uppercase();
    assert_eq!(
        compute_manifest_sha256(CONTAINER_HEX, DEVICE, 0, &volumes).unwrap(),
        compute_manifest_sha256(&upper, DEVICE, 0, &volumes).unwrap()
    );
    let temp = TempDir::new("manifest-upper");
    let written = write_manifest(&upper, DEVICE, 0, &volumes, Some(temp.path())).unwrap();
    assert_eq!(written.container_uuid, CONTAINER_HEX);
}

#[test]
fn dormant_members_select_v2() {
    let mut dormant = volume(102, CONTAINER_HEX, Some("Backup"), "", true, Some("r2"));
    dormant.initially_active = false;
    let volumes = [volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, Some("r1")), dormant];
    let expected = sha_hex(concat!(
        "manifest-check-v2\n",
        "a9cb92d28b7c4b599eab633c7625f491\n",
        "D:\\test-device.apfs.img\n",
        "0\n",
        "101\na9cb92d28b7c4b599eab633c7625f491\nData\nE:\\\nW\nr1\nA\n",
        "102\na9cb92d28b7c4b599eab633c7625f491\nBackup\n\nW\nr2\nI\n"
    ));
    assert_eq!(compute_manifest_sha256(CONTAINER_HEX, DEVICE, 0, &volumes).unwrap(), expected);
    let temp = TempDir::new("manifest-v2");
    let written = write_manifest(CONTAINER_HEX, DEVICE, 0, &volumes, Some(temp.path())).unwrap();
    let text = std::fs::read_to_string(&written.manifest_path).unwrap();
    assert!(text.contains("\"version\": 2"));
    assert!(text.contains("\"initiallyActive\": false"));
}

#[test]
fn resolve_manifest_directory_uses_the_supplied_root() {
    let resolved = resolve_manifest_directory(Some(r"C:\ApfsAccess-Runtime-Contract")).unwrap();
    assert_eq!(resolved, r"C:\ApfsAccess-Runtime-Contract\ApfsAccess\manifests");
}

#[test]
fn rejects_invalid_inputs() {
    let temp = TempDir::new("manifest-invalid");
    let cases: [(&str, u64, &str, &str); 5] = [
        ("not-hex", 101, CONTAINER_HEX, "E:\\"),
        ("", 101, CONTAINER_HEX, "E:\\"),
        (CONTAINER_HEX, 0, CONTAINER_HEX, "E:\\"),
        (CONTAINER_HEX, 101, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "E:\\"),
        (CONTAINER_HEX, 101, CONTAINER_HEX, ""),
    ];
    for (container, oid, member, mount) in cases {
        let volumes = [volume(oid, member, Some("Data"), mount, true, Some("r"))];
        let error = write_manifest(container, DEVICE, 0, &volumes, Some(temp.path())).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ContainerManifest, "{container} {oid} {member} {mount}");
    }
    assert_eq!(
        write_manifest("not-hex", DEVICE, 0, &[], Some(temp.path())).unwrap_err().message(),
        "Container UUID 'not-hex' is not 32 lowercase hex digits."
    );
}

#[test]
fn rejects_duplicates_and_empty_lists() {
    let temp = TempDir::new("manifest-dupes");
    let duplicates = [
        volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, Some("r1")),
        volume(101, CONTAINER_HEX, Some("Backup"), "F:\\", false, Some("r2")),
    ];
    assert_eq!(
        write_manifest(CONTAINER_HEX, DEVICE, 0, &duplicates, Some(temp.path())).unwrap_err().message(),
        "Duplicate manifest volume object ID 101."
    );
    assert_eq!(write_manifest(CONTAINER_HEX, DEVICE, 0, &[], Some(temp.path())).unwrap_err().message(), AT_LEAST_ONE_VOLUME);
    let mounts = [
        volume(101, CONTAINER_HEX, Some("Data"), r"E:\Data\", true, Some("rec-101")),
        volume(102, CONTAINER_HEX, Some("Backup"), "e:/data", false, Some("rec-102")),
    ];
    assert_eq!(
        write_manifest(CONTAINER_HEX, DEVICE, 0, &mounts, Some(temp.path())).unwrap_err().message(),
        "Duplicate manifest mount target 'e:/data'."
    );
    let shared = [
        volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, Some("rec-shared")),
        volume(102, CONTAINER_HEX, Some("Backup"), "F:\\", false, Some("rec-shared")),
    ];
    assert_eq!(
        write_manifest(CONTAINER_HEX, DEVICE, 0, &shared, Some(temp.path())).unwrap_err().message(),
        "Duplicate manifest recovery identity 'rec-shared'."
    );
    let missing = [volume(101, CONTAINER_HEX, Some("Data"), "E:\\", true, None)];
    assert_eq!(
        write_manifest(CONTAINER_HEX, DEVICE, 0, &missing, Some(temp.path())).unwrap_err().message(),
        "Writable manifest volume object ID 101 is missing its recovery identity."
    );
}

#[test]
fn blank_device_is_an_argument_exception() {
    let volumes = [volume(101, CONTAINER_HEX, None, "E:\\", false, None)];
    assert_eq!(compute_manifest_sha256(CONTAINER_HEX, " ", 0, &volumes).unwrap_err().kind(), ErrorKind::Argument);
    assert_eq!(
        compute_manifest_sha256("x", " ", 0, &volumes).unwrap_err().kind(),
        ErrorKind::ContainerManifest
    );
}

#[test]
fn mount_target_normalization() {
    assert_eq!(normalize_mount_target_for_comparison(" e:/data/ ").unwrap(), r"e:\data");
    assert_eq!(normalize_mount_target_for_comparison(r"E:\").unwrap(), r"E:\");
    assert_eq!(normalize_mount_target_for_comparison("relative\\").unwrap(), "relative");
}
