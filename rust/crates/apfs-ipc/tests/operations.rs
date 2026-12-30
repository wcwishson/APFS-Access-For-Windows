//! What a request and a result may say: every command in its proper form, and what is refused.

use apfs_ipc::constants::{codes, commands, message_types, modes, schema, states};
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload, OperationResultPayload};
use apfs_ipc::{codec, fingerprint, for_tests};
use apfs_json::NetDateTime;
use serde_json::{json, Value};

const ID: &str = "11111111-2222-4333-8444-555555555555";
const COMMANDS: [&str; 7] = [
    commands::MOUNT, commands::EJECT, commands::FIX, commands::CONTAINER_MOUNT, commands::CONTAINER_UNMOUNT, commands::DEVICE_EJECT, commands::QUIT,
];

fn request(command: &str) -> ControlOperationRequestPayload {
    let mut target = ApfsControlTarget::new("D:\\disk.img", "D:\\disk.img|1");
    if command.starts_with("container-") {
        target.container_uuid = Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into());
    }
    if command.starts_with("container-") || command == commands::DEVICE_EJECT {
        target.volume_id = String::new();
    }
    let mode = command.ends_with("mount") && command != commands::CONTAINER_UNMOUNT;
    let expires = Some(NetDateTime::utc_now().add_minutes(2));
    ControlOperationRequestPayload::new(ID, command, (command != commands::QUIT).then_some(target), mode.then(|| modes::READ_WRITE.into()), expires)
}

fn result(command: &str) -> OperationResultPayload {
    let request = request(command);
    let now = NetDateTime::utc_now();
    let (status, proofs) = match command {
        commands::MOUNT => ("healthy-rw", ["present", "not-applicable", "not-applicable"]),
        commands::FIX => ("healthy-rw", ["present", "not-applicable", "not-applicable"]),
        commands::EJECT => ("absent", ["absent", "proven", "proven"]),
        commands::QUIT => ("shutdown-complete", ["no-mounts", "proven", "proven"]),
        commands::CONTAINER_MOUNT => ("container-mounted", ["present", "not-applicable", "not-applicable"]),
        commands::CONTAINER_UNMOUNT => ("container-unmounted", ["absent", "proven", "proven"]),
        _ => ("device-ejected", ["absent", "proven", "proven"]),
    };
    let [mount, ownership, durability] = proofs.map(|p| Some(p.to_string()));
    OperationResultPayload {
        operation_id: ID.into(), command: command.into(), fingerprint: fingerprint::compute(&request).ok(),
        target: request.target, requested_mode: request.requested_mode.clone(), expires_at_utc: request.expires_at_utc,
        effective_mode: if command == commands::FIX { Some(modes::READ_WRITE.into()) } else { request.requested_mode },
        state: states::SUCCEEDED.into(), code: codes::OPERATION_SUCCEEDED.into(), success: true, final_status: Some(status.into()),
        requested_at_utc: now, started_at_utc: Some(now), completed_at_utc: Some(now), quit_marker_written: command == commands::QUIT,
        mount_proof: mount, ownership_proof: ownership, durability_proof: durability, ..Default::default()
    }
}

/// The message with `change` made to its payload, and the code it is judged with.
fn judge<T: serde::Serialize>(kind: &str, payload: &T, change: impl Fn(&mut Value)) -> String {
    let message = codec::create(kind, Some(payload), Some(ID), schema::SCHEMA2).unwrap();
    let mut message: Value = serde_json::from_str(&codec::serialize(&message)).unwrap();
    change(&mut message["payload"]);
    let read = for_tests::try_deserialize(&message.to_string());
    if read.ok() { "fine".into() } else { read.code }
}

#[test]
fn every_command_has_one_proper_form() {
    for command in COMMANDS {
        let ask = |change: &dyn Fn(&mut Value)| judge(message_types::CONTROL_OPERATION_REQUEST, &request(command), change);
        assert_eq!(ask(&|_| {}), "fine", "{command}");
        assert_eq!(ask(&|p| p["expiresAtUtc"] = Value::Null), codes::INVALID_ARGUMENTS, "{command}");
        assert_eq!(ask(&|p| p["expiresAtUtc"] = json!("2026-12-24T10:00:00+02:00")), codes::INVALID_ARGUMENTS, "{command}");
        assert_eq!(ask(&|p| p["somethingElse"] = json!(1)), codes::INVALID_ARGUMENTS, "{command}");
        assert_eq!(ask(&|p| p["requestedMode"] = json!("maybe")), codes::INVALID_ARGUMENTS, "{command}");
        assert_ne!(ask(&|p| p["target"] = if p["target"].is_null() { json!({"deviceId": "D:\\x", "volumeId": "v"}) } else { Value::Null }), "fine", "{command}");
        assert_eq!(ask(&|p| p["command"] = json!(command.to_uppercase())), codes::UNKNOWN_COMMAND, "{command}");
        assert_eq!(ask(&|p| p["operationId"] = json!("99999999-2222-4333-8444-555555555555")), codes::INVALID_OPERATION_ID, "{command}");
    }
    for gone in ["volume-verify", "snapshot-list", "snapshot-create", "management-plan", "volume-resize-plan", "register-fusion"] {
        assert_eq!(judge(message_types::CONTROL_OPERATION_REQUEST, &request(commands::EJECT), |p| p["command"] = json!(gone)), codes::UNKNOWN_COMMAND);
    }
}

#[test]
fn a_success_needs_its_proof() {
    for command in COMMANDS {
        let tell = |change: &dyn Fn(&mut Value)| judge(message_types::OPERATION_RESULT, &result(command), change);
        assert_eq!(tell(&|_| {}), "fine", "{command}");
        for (name, value) in [
            ("finalStatus", Value::Null), ("mountProof", json!("not-proven")), ("pendingDurability", json!(true)), ("success", json!(false)),
            ("completedAtUtc", Value::Null), ("fingerprint", json!("sha256:0")), ("state", json!("done")), ("dirtyTransactionCount", json!(-1)),
        ] {
            assert_eq!(tell(&|p| p[name] = value.clone()), codes::MALFORMED_MESSAGE, "{command} {name}");
        }
    }
}

/// Whatever arrives, it is judged and nothing falls over.
#[test]
fn damaged_messages_are_refused() {
    for (kind, payload) in [
        (message_types::CONTROL_OPERATION_REQUEST, serde_json::to_value(request(commands::MOUNT)).unwrap()),
        (message_types::OPERATION_RESULT, serde_json::to_value(result(commands::FIX)).unwrap()),
    ] {
        let message = codec::create(kind, Some(&payload), Some(ID), schema::SCHEMA2).unwrap();
        let text = codec::serialize(&message);
        for at in 0..text.len() {
            if text.is_char_boundary(at) {
                assert!(!for_tests::try_deserialize(&text[..at]).ok(), "cut at {at}");
                for other in ["\"", "}", "[", "0", "null"] {
                    let _ = for_tests::try_deserialize(&format!("{}{other}{}", &text[..at], &text[at..]));
                }
            }
        }
    }
}
