//! drive-letter: the letter a volume gets at its next mount.

use crate::devices::reconnect;
use crate::object;
use crate::options::Options;
use crate::output::{new_operation_id, Outcome};
use crate::service::Deadline;
use apfs_ipc::codec;
use apfs_ipc::constants::{codes, message_types, schema};
use apfs_ipc::messages::{AckPayload, DriveLetterPreferenceRequestPayload};
use apfs_model::error::{Error, Result};
use apfs_model::net::Guid;
use std::time::Duration;

const USAGE: &str = "drive-letter --device-id <exact-id> --volume-id <exact-id> --volume-uuid <actual-uuid> --letter <A-Z> [--human]";

pub fn run(args: &[String]) -> Outcome {
    if matches!(args, [one] if one == "--help" || one == "help") {
        let text = "Use list to find the actual volume UUID and allowed letters. Saves for the next clean mount; the service must be running.";
        return Outcome::text(format!("{USAGE}\n{text}"), 0);
    }
    let (success, code, message, exit) = match parse(args).ok_or_else(|| Error::argument(USAGE)).and_then(send) {
        Ok(ack) => {
            let exit = if ack.success { 0 } else if ack.code == codes::INVALID_ARGUMENTS { 2 } else { 1 };
            (ack.success, ack.code, ack.message.unwrap_or_default(), exit)
        }
        Err(Error::Argument(message)) => (false, codes::INVALID_ARGUMENTS.into(), message, 2),
        Err(Error::OperationCanceled) => {
            (false, codes::TIMEOUT.into(), "Preference request timed out; refresh before retrying.".into(), 3)
        }
        Err(error) => (false, codes::SERVICE_UNAVAILABLE.into(), error.message().into(), 1),
    };
    if args.iter().any(|a| a == "--human") {
        return Outcome::text(message, exit);
    }
    let reply = object! {
        "schemaVersion" => 2, "command" => "drive-letter", "operationId" => new_operation_id(), "success" => success, "code" => code,
        "message" => message, "exitCode" => exit, "appliesOn" => "next-clean-mount",
    };
    Outcome::json_line(&reply, exit)
}

fn parse(args: &[String]) -> Option<DriveLetterPreferenceRequestPayload> {
    let args: Vec<String> = args.iter().filter(|a| *a != "--human").cloned().collect();
    let options = Options::scan(&args, &["--device-id", "--volume-id", "--volume-uuid", "--letter"], &[]).ok()?;
    let uuid = options.text("--volume-uuid")?;
    let uuid = Guid::try_parse_exact_d(uuid).or_else(|| Guid::try_parse_exact_n(uuid)).filter(|id| !id.is_empty())?;
    let letter = options.text("--letter").filter(|l| l.len() == 1 && l.as_bytes()[0].is_ascii_alphabetic())?;
    Some(DriveLetterPreferenceRequestPayload {
        device_id: options.text("--device-id")?.into(),
        volume_id: options.text("--volume-id")?.into(),
        volume_uuid: uuid.to_d(),
        letter: letter.to_ascii_uppercase(),
        target: None,
    })
}

fn send(request: DriveLetterPreferenceRequestPayload) -> Result<AckPayload> {
    let service = reconnect(Deadline::after(Duration::from_secs(15)))?;
    let id = new_operation_id();
    service.send(message_types::DRIVE_LETTER_PREFERENCE_REQUESTED, &request, &id, schema::SCHEMA1)?;
    while let Some(reply) = service.read()? {
        if reply.message_type == message_types::ACK && reply.request_id.as_deref() == Some(&id) {
            return codec::try_get_payload(&reply).ok_or_else(|| Error::invalid_data("Malformed preference response."));
        }
    }
    Err(Error::io("The service disconnected before acknowledging the preference."))
}
