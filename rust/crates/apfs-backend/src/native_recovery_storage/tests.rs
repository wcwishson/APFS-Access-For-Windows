use super::*;
use crate::test_support::TempDir;

const CONTAINER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PARTITION: &str = "ad5417e5-775b-4ea1-bc68-2c794301dc6d";

fn partition() -> Guid {
    Guid::parse(PARTITION).unwrap()
}

fn partition_id(guid: Guid) -> String {
    format!("apfs-part:{}", guid.to_d())
}

fn identity(partition: Option<Guid>, container: &str, oid: u64, partitionless: bool) -> String {
    namespace_recovery_identity(&build_namespace_material(partition, Some(container), Some(oid), partitionless).unwrap()).unwrap()
}

#[test]
fn namespace_material_matches_preserved_physical_guid_byte_order_and_hash() {
    let bytes = build_namespace_material(Some(partition()), Some("055066cd975a4448954c4eab521a5263"), Some(1026), false).unwrap();
    assert_eq!(
        apfs_model::net::hex_lower(&bytes),
        "01e51754ad5b77a14ebc682c794301dc6d055066cd975a4448954c4eab521a5263010204000000000000"
    );
    assert_eq!(
        namespace_recovery_identity(&bytes).unwrap(),
        "apfs-recovery-v1-qVfof8h5-2GLuP800FeVYdLgAHTeLmPFYW_3wubt61Q"
    );
    assert!(build_namespace_material(None, Some(CONTAINER), Some(101), false).is_none());
    assert!(build_namespace_material(None, Some(&"0".repeat(32)), Some(101), true).is_none());
    assert!(build_namespace_material(None, Some(CONTAINER), Some(0), true).is_none());
    assert!(build_namespace_material(None, Some(CONTAINER), None, true).is_none());
    assert!(build_namespace_material(None, None, Some(101), true).is_none());
    assert!(build_namespace_material(Some(Guid::default()), Some(CONTAINER), Some(101), false).is_none());
    // Mixed-case hex is accepted and decodes to the same container bytes.
    assert_eq!(
        build_namespace_material(None, Some("AAAAAAAAAAAAAAAAaaaaaaaaaaaaaaaa"), Some(101), true),
        build_namespace_material(None, Some(CONTAINER), Some(101), true)
    );
    assert!(build_namespace_material(None, Some("gaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), Some(101), true).is_none());
    assert!(build_namespace_material(None, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), Some(101), true).is_none());
    // A non-ASCII digit look-alike is not an ASCII hex digit.
    assert!(build_namespace_material(None, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\u{ff11}"), Some(101), true).is_none());
}

#[test]
fn decode_rejects_every_malformed_field() {
    let good = build_namespace_material(Some(partition()), Some(CONTAINER), Some(101), false).unwrap();
    assert_eq!(decode_namespace(&good).unwrap(), NamespaceIdentity { partition_guid: partition(), container_uuid: CONTAINER.into(), oid: 101 });
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = good.to_vec();
        f(&mut bytes);
        decode_namespace(&bytes).unwrap_err()
    };
    for error in [
        mutate(&|b| b.truncate(41)),
        mutate(&|b| b.push(0)),
        mutate(&|b| b[0] = 2),
        mutate(&|b| b[0] = 0),
        mutate(&|b| b[33] = 2),
        mutate(&|b| b[17..33].fill(0)),
        mutate(&|b| b[34..42].fill(0)),
    ] {
        assert_eq!(error.kind(), ErrorKind::Io);
        assert_eq!(error.message(), NAMESPACE_WITNESS_INVALID);
    }
    let partitionless = build_namespace_material(None, Some(CONTAINER), Some(101), true).unwrap();
    let mut flagged = partitionless.to_vec();
    flagged[0] = 1;
    assert!(decode_namespace(&flagged).is_err());
    assert!(namespace_recovery_identity(&flagged).is_err());
}

#[test]
fn storage_key_requires_canonical_identity() {
    let id = format!("{IDENTITY_PREFIX}{}", "A".repeat(43));
    assert_eq!(build_recovery_storage_key(&id).unwrap(), format!("apfs_recovery_v1_{}", "A".repeat(43)));
    assert_eq!(canonical_wal(r"D:\spool", &id).unwrap(), format!(r"D:\spool\apfs_recovery_v1_{}\write-ahead.wal", "A".repeat(43)));
    for bad in [
        format!("{IDENTITY_PREFIX}{}B", "A".repeat(42)),
        format!("{IDENTITY_PREFIX}{}", "A".repeat(42)),
        format!("{IDENTITY_PREFIX}{}", "A".repeat(44)),
        format!("APFS-recovery-v1-{}", "A".repeat(43)),
        format!("{IDENTITY_PREFIX}{}+A", "A".repeat(41)),
        format!("{IDENTITY_PREFIX}{}\u{e9}A", "A".repeat(41)),
    ] {
        let error = build_recovery_storage_key(&bad).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(error.message(), CANONICAL_RECOVERY_IDENTITY_REQUIRED);
    }
    for last in "AEIMQUYcgkosw048".chars() {
        assert!(build_recovery_storage_key(&format!("{IDENTITY_PREFIX}{}{last}", "-_".repeat(21))).is_ok());
    }
}

#[test]
fn recovery_identity_components() {
    let physical = identity(Some(partition()), CONTAINER, 101, false);
    assert_eq!(physical, identity(Some(partition()), &CONTAINER.to_uppercase(), 101, false));
    assert_ne!(physical, identity(Some(partition()), CONTAINER, 102, false));
    assert_ne!(physical, identity(Some(partition()), &"b".repeat(32), 101, false));
    assert_ne!(physical, identity(Some(Guid::parse("11111111-2222-3333-4444-555555555555").unwrap()), CONTAINER, 101, false));
    let partitionless = identity(None, CONTAINER, 101, true);
    assert_ne!(physical, partitionless);
    // An empty partition with partitionless allowed is the partitionless namespace.
    assert_eq!(partitionless, identity(Some(Guid::default()), CONTAINER, 101, true));
    for id in [&physical, &partitionless] {
        assert_eq!(apfs_model::net::utf16_len(id), 60);
        build_recovery_storage_key(id).unwrap();
    }
}

#[test]
fn namespace_publication_is_immutable_and_refuses_torn_or_conflicting_final() {
    for torn in [false, true] {
        let temp = TempDir::new("namespace-publication");
        let id = identity(Some(partition()), CONTAINER, 101, false);
        let part = partition_id(partition());
        let publish = || ensure_namespace_witness(temp.path(), Some(&part), Some(CONTAINER), Some(101), Some(&id), false);
        publish().unwrap();
        let path = namespace_witness_path(temp.path(), &id).unwrap();
        let before = std::fs::read(&path).unwrap();
        let stamp = std::fs::metadata(&path).unwrap().modified().unwrap();
        publish().unwrap();
        assert_eq!(before, std::fs::read(&path).unwrap());
        assert_eq!(stamp, std::fs::metadata(&path).unwrap().modified().unwrap());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
        let mut corrupt = if torn { before[..41].to_vec() } else { before.clone() };
        if !torn {
            corrupt[17] ^= 1;
        }
        std::fs::write(&path, &corrupt).unwrap();
        let error = publish().unwrap_err();
        assert!(error.is_io_exception(), "{error}");
        assert_eq!(corrupt, std::fs::read(&path).unwrap());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }
}

#[test]
fn namespace_emitter_requires_exact_target_and_canonical_physical_partition() {
    let temp = TempDir::new("namespace-target");
    let id = identity(Some(partition()), CONTAINER, 101, false);
    let part = partition_id(partition());
    let ensure = |pid: Option<&str>, oid: u64, partitionless: bool| {
        ensure_namespace_witness(temp.path(), pid, Some(CONTAINER), Some(oid), Some(&id), partitionless).unwrap_err()
    };
    assert_eq!(ensure(None, 101, false).message(), NAMESPACE_MATERIAL_UNPROVED);
    assert_eq!(ensure(Some(PARTITION), 101, false).message(), NAMESPACE_PARTITION_UNPROVED);
    let empty = format!("apfs-part:{}", Guid::default().to_d());
    assert_eq!(ensure(Some(&empty), 101, true).message(), NAMESPACE_PARTITION_UNPROVED);
    assert_eq!(ensure(Some(&part), 102, false).message(), NAMESPACE_IDENTITY_MISMATCH);
    let error = namespace_witness_path(temp.path(), &format!("{}B", &id[..id.len() - 1])).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
}
