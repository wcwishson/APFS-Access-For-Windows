//! `snapshots list`: the snapshots in a disk-image file, read by the packaged observer tool. It
//! needs no running app.

use crate::options::Options;
use crate::output::{exit, new_operation_id, Outcome};
use crate::service::stop_token;
use apfs_backend::error::{Error, ErrorKind, Result};
use apfs_backend::native_apfs_snapshot_reader::{self as snapshot_reader, NativeApfsSnapshotReader};
use apfs_ipc::constants::codes;
use apfs_ipc::node::JsonNode;

/// A help text of an image command: `usage` or `description`.
pub fn help_text(command: &str, name: &str) -> String {
    let texts = JsonNode::parse(include_str!("../data/images.json")).expect("packaged data is valid JSON");
    let text = texts.as_object().and_then(|o| o.get(command)).and_then(|o| o.as_object()).and_then(|o| o.get(name));
    text.and_then(|t| t.as_str()).expect("the help text is packaged").to_string()
}

pub fn snapshots(args: &[String]) -> Outcome {
    let is_help = matches!(args, [one] if one == "help" || one == "--help") || matches!(args, [list, help] if list == "list" && help == "--help");
    let usage = || help_text("snapshots", "usage");
    let (exit, code, error, inventory) = if is_help {
        (exit::OK, codes::OPERATION_SUCCEEDED, None, JsonNode::Null)
    } else {
        match list(args).and_then(|found| stop_token().check().map(|()| found).map_err(Error::from)) {
            Ok(found) => (exit::OK, codes::OPERATION_SUCCEEDED, None, found),
            Err(error) => {
                let (exit, code) = match error.kind() {
                    _ if error.is_argument_exception() => (exit::INVALID_ARGUMENTS, codes::INVALID_ARGUMENTS),
                    ErrorKind::FileNotFound | ErrorKind::Win32 => (exit::SERVICE_UNAVAILABLE, codes::SERVICE_UNAVAILABLE),
                    ErrorKind::Timeout | ErrorKind::OperationCanceled => (exit::TIMEOUT, codes::TIMEOUT),
                    _ => (exit::FAILED, codes::OPERATION_FAILED),
                };
                // An argument error without a text of its own is about the options.
                let text = if error.is_argument_exception() && error.message().is_empty() { usage() } else { error.message().to_string() };
                (exit, code, Some(text), JsonNode::Null)
            }
        }
    };
    let reply = crate::object! {
        "schemaVersion" => 2, "command" => "snapshots", "operationId" => new_operation_id(), "success" => exit == exit::OK,
        "exitCode" => exit, "code" => code, "resultCode" => code, "errorCode" => (exit != exit::OK).then_some(code),
        "message" => error, "error" => error, "inventory" => inventory, "usage" => is_help.then(usage),
        "description" => is_help.then(|| help_text("snapshots", "description")),
    };
    Outcome::json(&reply, exit)
}

fn list(args: &[String]) -> Result<JsonNode> {
    let names = ["--image", "--container-id", "--volume-oid"];
    let wrong = || Error::argument("");
    let rest = args.strip_prefix(&["list".to_string()]).ok_or_else(wrong)?;
    let options = Options::scan_with(rest, &names, &["--json"], false).map_err(|_| wrong())?;
    let [Some(image), Some(container), Some(oid)] = names.map(|name| options.get(name)) else { return Err(wrong()) };
    snapshot_reader::validate_request(image, container, oid)?;
    let inventory = NativeApfsSnapshotReader::new().read(image, container, oid, &stop_token())?;
    Ok(JsonNode::from_serialize(&inventory).expect("a report always serializes"))
}
