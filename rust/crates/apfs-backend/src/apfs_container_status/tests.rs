//! The parse decisions are also covered by the golden
//! corpus (`tests/golden.rs`).

use super::*;
use crate::test_support::TempDir;

const CONTAINER_HEX: &str = "a9cb92d28b7c4b599eab633c7625f491";

fn current_start() -> i64 {
    apfs_win::process::observe_creation_time(std::process::id()).expect("own creation time")
}

fn valid_status_json(owner_pid: u32, start: i64) -> String {
    format!(
        r#"{{
  "containerUuid": "{c}",
  "ownerPid": {owner_pid},
  "ownerStartFileTimeUtc": {start},
  "leaseHeld": true,
  "checkpointXid": 7,
  "recoveryRequired": true,
  "recoveryVolumeObjectId": 102,
  "recoveryReason": "SessionCommitRecoveryRequired",
  "volumes": [
    {{"objectId": 101, "canonicalId": "apfs-vol:{c}:101", "volumeLabel": "Photos", "mounted": true, "ready": true, "writable": false, "recoveryIdentity": "rec-101", "recoveryActive": false, "writeDegraded": false, "recoveryReason": ""}},
    {{"objectId": 102, "canonicalId": "apfs-vol:{c}:102", "mounted": true, "ready": false, "writable": false, "recoveryActive": true, "writeDegraded": true, "recoveryReason": "CommitPersistFailed"}}
  ]
}}"#,
        c = CONTAINER_HEX
    )
}

fn write(temp: &TempDir, text: &str) -> String {
    let path = temp.join("container.status.json");
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn valid_file_is_known_with_per_volume_states() {
    let temp = TempDir::new("container-status-valid");
    let path = write(&temp, &valid_status_json(std::process::id(), current_start()));
    let status = try_read(Some(&path), Some(CONTAINER_HEX), None);
    assert!(status.is_known, "{status:?}");
    assert_eq!(status.unknown_reason, None);
    assert_eq!(status.container_uuid, CONTAINER_HEX);
    assert_eq!(status.owner_pid as u32, std::process::id());
    assert_eq!(status.owner_start_file_time_utc, current_start());
    assert!(status.lease_held);
    assert_eq!(status.checkpoint_xid, 7);
    assert!(status.recovery_required);
    assert_eq!(status.recovery_volume_object_id, Some(102));
    assert_eq!(status.recovery_reason, "SessionCommitRecoveryRequired");
    assert_eq!(status.volumes.len(), 2);
    assert_eq!([status.volumes[0].name.as_deref(), status.volumes[1].name.as_deref()], [Some("Photos"), None]);
    assert_eq!(status.volumes[0].canonical_id, format!("apfs-vol:{CONTAINER_HEX}:101"));
    assert_eq!(status.volumes[0].recovery_identity, "rec-101");
    assert!(!status.volumes[1].ready);
    assert!(status.volumes[1].recovery_active);
    assert_eq!(status.volumes[1].recovery_reason, "CommitPersistFailed");
    assert!(status.observed_utc.is_some());
}

#[test]
fn checkpoint_xid_accepts_decimal_string() {
    let temp = TempDir::new("container-status-xid");
    let text = valid_status_json(std::process::id(), current_start()).replace("\"checkpointXid\": 7", "\"checkpointXid\": \"9\"");
    let path = write(&temp, &text);
    let status = try_read(Some(&path), Some(CONTAINER_HEX), None);
    assert!(status.is_known);
    assert_eq!(status.checkpoint_xid, 9);
}

#[test]
fn missing_and_stale_files_are_unknown() {
    let temp = TempDir::new("container-status-missing");
    let missing = try_read(Some(&temp.join("absent.status.json")), Some(CONTAINER_HEX), None);
    assert!(!missing.is_known);
    assert_eq!(missing.unknown_reason.as_deref(), Some(unknown_reasons::MISSING));
    assert!(missing.volumes.is_empty());
    assert_eq!(missing.container_uuid, CONTAINER_HEX);
    assert_eq!(try_read(None, Some("not hex"), None).container_uuid, "");

    let path = write(&temp, &valid_status_json(std::process::id(), current_start()));
    struct Later;
    impl Clock for Later {
        fn utc_now(&self) -> std::time::SystemTime {
            std::time::SystemTime::now() + Duration::from_secs(3600)
        }
    }
    let old = try_read_with(Some(&path), Some(CONTAINER_HEX), None, &Later, &SystemOwnerProbe);
    assert_eq!(old.unknown_reason.as_deref(), Some(unknown_reasons::STALE));
}

#[test]
fn schema_violations_are_unknown() {
    let temp = TempDir::new("container-status-schema");
    let bodies = [
        "not json at all",
        "[]",
        r#"{"containerUuid": "zzz", "ownerPid": 1, "leaseHeld": true, "checkpointXid": 1, "volumes": []}"#,
        r#"{"ownerPid": 1, "leaseHeld": true, "checkpointXid": 1, "volumes": []}"#,
        r#"{"containerUuid": "a9cb92d28b7c4b599eab633c7625f491", "leaseHeld": true, "checkpointXid": 1, "volumes": []}"#,
        r#"{"containerUuid": "a9cb92d28b7c4b599eab633c7625f491", "ownerPid": 1, "checkpointXid": 1, "volumes": []}"#,
        r#"{"containerUuid": "a9cb92d28b7c4b599eab633c7625f491", "ownerPid": 1, "leaseHeld": "yes", "checkpointXid": 1, "volumes": []}"#,
        r#"{"containerUuid": "a9cb92d28b7c4b599eab633c7625f491", "ownerPid": 1, "leaseHeld": true, "volumes": []}"#,
        r#"{"containerUuid": "a9cb92d28b7c4b599eab633c7625f491", "ownerPid": 1, "leaseHeld": true, "checkpointXid": 1}"#,
        r#"{"containerUuid": "a9cb92d28b7c4b599eab633c7625f491", "ownerPid": 1, "leaseHeld": true, "checkpointXid": 1, "volumes": [{}]}"#,
    ];
    for body in bodies {
        let path = write(&temp, body);
        let status = try_read(Some(&path), Some(CONTAINER_HEX), None);
        assert_eq!(status.unknown_reason.as_deref(), Some(unknown_reasons::SCHEMA_VIOLATION), "{body}");
    }
}

#[test]
fn container_mismatch_and_owner_checks() {
    let temp = TempDir::new("container-status-owner");
    let path = write(&temp, &valid_status_json(std::process::id(), current_start()));
    let mismatch = try_read(Some(&path), Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), None);
    assert_eq!(mismatch.unknown_reason.as_deref(), Some(unknown_reasons::CONTAINER_MISMATCH));
    let upper = try_read(Some(&path), Some(&format!(" {} ", CONTAINER_HEX.to_uppercase())), None);
    assert!(upper.is_known);

    let mut child = std::process::Command::new("cmd.exe").args(["/c", "exit 0"]).spawn().unwrap();
    let dead_pid = child.id();
    child.wait().unwrap();
    drop(child);
    let path = write(&temp, &valid_status_json(dead_pid, current_start()));
    let dead = try_read(Some(&path), Some(CONTAINER_HEX), None);
    assert_eq!(dead.unknown_reason.as_deref(), Some(unknown_reasons::OWNER_NOT_ALIVE));
    assert_eq!(dead.volumes.len(), 2, "owner failures keep the parsed rows");

    let path = write(&temp, &valid_status_json(std::process::id(), current_start() + 1));
    let reused = try_read(Some(&path), Some(CONTAINER_HEX), None);
    assert_eq!(reused.unknown_reason.as_deref(), Some(unknown_reasons::OWNER_IDENTITY_MISMATCH));

    let text = valid_status_json(std::process::id(), current_start()).replace("\"leaseHeld\": true", "\"leaseHeld\": false");
    let path = write(&temp, &text);
    let dropped = try_read(Some(&path), Some(CONTAINER_HEX), None);
    assert!(dropped.is_known);
    assert!(!dropped.lease_held);
}

#[test]
fn drain_status_is_all_or_none() {
    let base = r#"{"containerUuid":"a9cb92d28b7c4b599eab633c7625f491","ownerPid":1,"ownerStartFileTimeUtc":5,"leaseHeld":true,"checkpointXid":3,"recoveryRequired":false,"recoveryVolumeObjectId":null,"recoveryReason":"","volumes":[{"objectId":"101","canonicalId":"APFS-VOL:A9CB92D28B7C4B599EAB633C7625F491:101","mounted":true,"ready":true,"writable":true,"recoveryActive":false,"writeDegraded":false,"recoveryReason":""DRAIN}]}"#;
    let full = r#","dirtyTransactionCount":0,"inFlightMutationCallbacks":0,"closeCommitDeferred":false,"deferredCommitRequested":false,"deferredCommitInFlight":false,"shutdownDrainActive":false,"walAcceptedSequence":9,"walApfsDurableSequence":"9","walCleanupSequence":9,"walRecoveryStateValid":true,"payloadSpoolDirtyRangeCount":0,"payloadSpoolIndexDirty":false,"payloadSpoolRecoveryRequired":false"#;
    let parsed = parse(&base.replace("DRAIN", full)).unwrap();
    let drain = parsed.volumes[0].drain.unwrap();
    assert!(!drain.pending);
    assert_eq!((drain.accepted, drain.durable, drain.cleanup), (9, 9, 9));
    assert!(parse(&base.replace("DRAIN", "")).unwrap().volumes[0].drain.is_none());
    let partial = parse(&base.replace("DRAIN", r#","dirtyTransactionCount":0"#)).unwrap_err();
    assert_eq!(partial.message(), "Incomplete container child durability status.");
    let behind = parse(&base.replace("DRAIN", &full.replace(r#""walCleanupSequence":9"#, r#""walCleanupSequence":10"#))).unwrap_err();
    assert_eq!(behind.message(), "Invalid container child durability watermarks.");
    let pending = parse(&base.replace("DRAIN", &full.replace(r#""walCleanupSequence":9"#, r#""walCleanupSequence":8"#))).unwrap();
    assert!(pending.volumes[0].drain.unwrap().pending);
}
