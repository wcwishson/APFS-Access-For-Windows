use super::*;
use crate::test_support::TempDir;
use apfs_win::tool_runner::{ToolRunError, ToolRunResult};
use apfs_win::CancellationSignal;
use std::sync::Mutex;

const CONTAINER: &str = "apfs-container:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Fixture {
    _dir: TempDir,
    image: String,
}

fn fixture() -> Fixture {
    let dir = TempDir::new("snapshot");
    let image = dir.join("literal~\u{fffd}.raw");
    std::fs::write(&image, vec![0u8; 4096]).unwrap();
    Fixture { _dir: dir, image }
}

fn hash_of(path: &str) -> String {
    Sha256::digest(std::fs::read(path).unwrap()).iter().map(|b| format!("{b:02x}")).collect()
}

fn evidence(image: &str) -> serde_json::Value {
    let snapshots: Vec<serde_json::Value> = ["backup", "second"]
        .iter()
        .enumerate()
        .map(|(i, name)| {
            serde_json::json!({
                "xid": (10 + i).to_string(), "name": name, "createTimeNs": "0", "superblockPhysicalBlock": "1",
                "omapPhysicalBlock": "0", "omapTreePhysicalBlock": "0", "rootOid": "0", "rootPhysicalBlock": "0",
                "extentrefPhysicalBlock": "6"
            })
        })
        .collect();
    serde_json::json!({
        "format": "apfs-access-snapshot-inventory", "version": 1, "readOnly": true,
        "source": { "kind": "image", "path": image, "sizeBytes": 4096, "hashScope": "full", "sha256": hash_of(image) },
        "containerUuid": "a".repeat(32), "volumeUuid": "b".repeat(32),
        "volumeId": format!("apfs-vol:{}:101", "a".repeat(32)), "volumeOid": "101", "checkpointXid": "20",
        "storeOffsetBytes": "0", "storeSizeBytes": "4096",
        "snapshots": snapshots
    })
}

fn parse(f: &Fixture, node: &serde_json::Value) -> Result<Value> {
    parse_inventory(&node.to_string(), &f.image, CONTAINER, "101", 4096, &hash_of(&f.image))
}

fn assert_invalid_data(result: Result<Value>) {
    let error = result.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData, "{error:?}");
}

#[test]
fn accepts_the_baseline_inventory() {
    let f = fixture();
    let parsed = parse(&f, &evidence(&f.image)).unwrap();
    assert_eq!(parsed.get("snapshots").and_then(Value::as_array).unwrap().len(), 2);
}

#[test]
fn rejects_invalid_identifiers() {
    let f = fixture();
    for value in ["0", "01", "+1", " 1", "18446744073709551616", "\u{661}"] {
        let mut node = evidence(&f.image);
        node["snapshots"][0]["xid"] = value.into();
        assert_invalid_data(parse(&f, &node));
    }
}

/// A named edit of the observer report.
type Mutation = (&'static str, Box<dyn Fn(&mut serde_json::Value)>);

#[test]
fn rejects_contradictory_or_incomplete_evidence() {
    let f = fixture();
    let mutations: Vec<Mutation> = vec![
        ("readOnly", Box::new(|n| n["readOnly"] = false.into())),
        ("containerUuid", Box::new(|n| n["containerUuid"] = "c".repeat(32).into())),
        ("volumeOid", Box::new(|n| n["volumeOid"] = "102".into())),
        ("volumeId", Box::new(|n| n["volumeId"] = "apfs-vol:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:102".into())),
        ("source", Box::new(|n| n["source"]["path"] = r"D:\wrong.raw".into())),
        ("hash", Box::new(|n| n["source"]["sha256"] = "0".repeat(64).into())),
        ("duplicateXid", Box::new(|n| n["snapshots"][1]["xid"] = "10".into())),
        ("duplicateName", Box::new(|n| n["snapshots"][1]["name"] = "backup".into())),
        (
            "duplicateUuid",
            Box::new(|n| {
                for s in n["snapshots"].as_array_mut().unwrap() {
                    s["uuid"] = "c".repeat(32).into();
                }
            }),
        ),
        ("numericOid", Box::new(|n| n["volumeOid"] = 101.into())),
        ("missingRoot", Box::new(|n| {
            n["snapshots"][0].as_object_mut().unwrap().remove("rootOid");
        })),
        ("unknownWriteFlag", Box::new(|n| n["writeEnabled"] = true.into())),
    ];
    for (name, mutate) in mutations {
        let mut node = evidence(&f.image);
        mutate(&mut node);
        let error = parse(&f, &node).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData, "{name}: {error:?}");
    }
}

#[test]
fn a_null_required_string_is_its_own_refusal() {
    let f = fixture();
    let mut node = evidence(&f.image);
    node["format"] = serde_json::Value::Null;
    assert_eq!(parse(&f, &node).unwrap_err().message(), NULL_INVENTORY_STRING);
    let mut node = evidence(&f.image);
    node["snapshots"][0]["uuid"] = serde_json::Value::Null;
    parse(&f, &node).unwrap();
}

#[test]
fn rejects_malformed_json() {
    let f = fixture();
    let json = evidence(&f.image).to_string();
    let hash = hash_of(&f.image);
    for bad in [
        format!("{json}{{}}"),
        json.replace("\"readOnly\":true", "\"readOnly\":true,\"readOnly\":false"),
        json.replace("backup", "\\uD800"),
    ] {
        assert_invalid_data(parse_inventory(&bad, &f.image, CONTAINER, "101", 4096, &hash));
    }
}

#[test]
fn preserves_unicode_and_maximum_u64_without_rounding() {
    let f = fixture();
    let mut node = evidence(&f.image);
    node["snapshots"][0]["name"] = "\u{5907}\u{4efd}\u{1f600}\u{e9}~\u{fffd}".into();
    node["snapshots"][0]["xid"] = "18446744073709551615".into();
    let parsed = parse(&f, &node).unwrap();
    let first = &parsed.get("snapshots").and_then(Value::as_array).unwrap()[0];
    assert_eq!(first.get("name").and_then(Value::as_str), Some("\u{5907}\u{4efd}\u{1f600}\u{e9}~\u{fffd}"));
    assert_eq!(first.get("xid").and_then(Value::as_str), Some("18446744073709551615"));
}

struct SyntheticRunner {
    json: String,
    arguments: Mutex<Option<Vec<String>>>,
}

impl ToolRunner for SyntheticRunner {
    fn run(&self, _tool: &str, arguments: &[String], cancel: &dyn CancellationSignal) -> std::result::Result<ToolRunResult, ToolRunError> {
        // IObserverRunner's default three-argument Run checks cancellation around the call.
        if cancel.is_cancelled() {
            return Err(ToolRunError::Canceled("The operation was canceled.".into()));
        }
        *self.arguments.lock().unwrap() = Some(arguments.to_vec());
        Ok(ToolRunResult { exit_code: 0, stdout: self.json.clone(), stderr: String::new() })
    }
}

#[test]
fn reader_preserves_names_arguments_and_hash_agreement() {
    let f = fixture();
    let runner = Arc::new(SyntheticRunner { json: evidence(&f.image).to_string(), arguments: Mutex::new(None) });
    let reader = NativeApfsSnapshotReader::with(runner.clone(), Some(f.image.clone()));
    let inventory = reader.read(&f.image, CONTAINER, "101", &CancelToken::none()).unwrap();
    assert_eq!(inventory.get("snapshots").and_then(Value::as_array).unwrap().len(), 2);
    assert_eq!(
        runner.arguments.lock().unwrap().clone().unwrap(),
        ["--image", f.image.as_str(), "--mode", "snapshots", "--container-uuid", &CONTAINER[15..], "--volume-oid", "101"]
    );
    let mut bad = evidence(&f.image);
    bad["source"]["sha256"] = "0".repeat(64).into();
    let bad_reader = NativeApfsSnapshotReader::with(
        Arc::new(SyntheticRunner { json: bad.to_string(), arguments: Mutex::new(None) }),
        Some(f.image.clone()),
    );
    assert_eq!(bad_reader.read(&f.image, CONTAINER, "101", &CancelToken::none()).unwrap_err().kind(), ErrorKind::InvalidData);
    let cancelled = CancelToken::new();
    cancelled.cancel();
    assert!(reader.read(&f.image, CONTAINER, "101", &cancelled).unwrap_err().is_cancelled());
}

#[test]
fn requests_need_canonical_container_and_nonzero_oid() {
    let f = fixture();
    for (container, oid) in [
        ("apfs-container:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "101"),
        ("apfs-container:00000000000000000000000000000000", "101"),
        (CONTAINER, "0"),
        (CONTAINER, "0101"),
    ] {
        let error = validate_request(&f.image, container, oid).unwrap_err();
        assert_eq!(error.message(), REQUEST_INVALID);
    }
    validate_request(&f.image, CONTAINER, "101").unwrap();
    assert!(NativeApfsSnapshotReader::with(Arc::new(ProcessToolRunner::new()), None)
        .read(&f.image, CONTAINER, "101", &CancelToken::none())
        .unwrap_err()
        .message()
        .starts_with("Package ApfsObserver.exe"));
}
