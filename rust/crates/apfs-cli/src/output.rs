//! What a command prints: one JSON object (or its `--human` lines) and the exit code.

use apfs_ipc::constants::{codes, schema};
use apfs_ipc::node::{JsonNode, JsonObject};
use apfs_model::error::Error;
use apfs_model::naming::{CamelCase, CamelCaseNames};
use apfs_model::net::Guid;
use serde::Serialize;

pub mod exit {
    pub const OK: i32 = 0;
    pub const INVALID_ARGUMENTS: i32 = 2;
    pub const SERVICE_UNAVAILABLE: i32 = 3;
    pub const TIMEOUT: i32 = 4;
    pub const FAILED: i32 = 5;
    pub const ELEVATION: i32 = 6;
    pub const MISSING_VOLUME: i32 = 7;
    pub const ALREADY_ACHIEVED: i32 = 8;
    pub const BLOCKED_RECOVERY: i32 = 9;
    pub const UNSAFE_OWNERSHIP: i32 = 10;
    pub const CONFLICT: i32 = 11;
    pub const CANCELLED: i32 = 12;
}

/// A finished command: its complete output and exit code.
#[derive(Debug, Default)]
pub struct Outcome {
    pub stdout: String,
    pub stderr: String,
    pub exit: i32,
}

impl Outcome {
    pub fn text(text: impl Into<String>, exit: i32) -> Self {
        Outcome { stdout: text.into() + "\r\n", stderr: String::new(), exit }
    }

    pub fn error_text(text: impl Into<String>, exit: i32) -> Self {
        Outcome { stdout: String::new(), stderr: text.into() + "\r\n", exit }
    }

    /// Indented JSON on standard output.
    pub fn json(value: &JsonObject, exit: i32) -> Self {
        Self::text(apfs_json::to_indented(value).expect("a JSON tree always serializes"), exit)
    }

    /// One-line JSON on standard output.
    pub fn json_line(value: &JsonObject, exit: i32) -> Self {
        Self::text(value.to_json_string(), exit)
    }

    /// `name: value` lines, nulls left out.
    pub fn human(value: &JsonObject, exit: i32) -> Self {
        let mut stdout = String::new();
        for (name, node) in value.iter() {
            let text = match node {
                JsonNode::Null => continue,
                JsonNode::String(text) => text.clone(),
                other => apfs_json::to_indented(other).expect("a JSON tree always serializes"),
            };
            stdout.push_str(&format!("{name}: {text}\r\n"));
        }
        Outcome { stdout, stderr: String::new(), exit }
    }
}

/// Any value as a JSON tree: camel-case members, enum members by name.
pub fn node<T: Serialize + ?Sized>(value: &T) -> JsonNode {
    JsonNode::from_serialize(&CamelCaseNames(value)).expect("a record always serializes")
}

/// `object! { "name" => value, ... }`: an ordered JSON object.
#[macro_export]
macro_rules! object {
    ($($name:expr => $value:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut object = apfs_ipc::node::JsonObject::new();
        $(object.insert($name, $crate::output::node(&$value));)*
        object
    }};
}

/// The members every reply starts with.
pub fn envelope(command: &str, operation_id: &str, exit: i32, code: &str, message: Option<&str>) -> JsonObject {
    let success = exit == exit::OK;
    object! {
        "schemaVersion" => schema::SCHEMA2, "command" => command, "operationId" => operation_id,
        "success" => success, "exitCode" => exit, "code" => code, "resultCode" => code,
        "errorCode" => (!success).then_some(code), "message" => message,
    }
}

/// A refused command line: the envelope, the reason again as `error`, and the usage text.
pub fn invalid(command: &str, operation_id: Option<&str>, args: &[String], message: &str, usage: Option<&str>) -> Outcome {
    let id = operation_id.map(str::to_string).or_else(|| caller_operation_id(args)).unwrap_or_else(new_operation_id);
    let mut reply = envelope(command, &id, exit::INVALID_ARGUMENTS, codes::INVALID_ARGUMENTS, Some(message));
    reply.insert("error", node(message));
    if let Some(usage) = usage {
        reply.insert("usage", node(usage));
    }
    Outcome::json(&reply, exit::INVALID_ARGUMENTS)
}

pub fn new_operation_id() -> String {
    Guid::new_v4().to_d()
}

/// The caller's `--operation-id`, when it is a canonical GUID.
pub fn caller_operation_id(args: &[String]) -> Option<String> {
    let at = args.iter().position(|a| a.eq_ignore_ascii_case("--operation-id"))?;
    args.get(at + 1).filter(|id| is_canonical_id(id)).cloned()
}

pub fn is_canonical_id(id: &str) -> bool {
    Guid::try_parse_exact_d(id).is_some_and(|parsed| parsed.to_d() == id)
}

/// Any value as the pipe protocol writes it: camel-case members, enum members by number.
pub fn wire_node<T: Serialize + ?Sized>(value: &T) -> JsonNode {
    JsonNode::from_serialize(&CamelCase(value)).expect("a record always serializes")
}

/// Why a command stopped before it had a result.
#[derive(Debug)]
pub enum Stop {
    /// The command line or its target is wrong; nothing was done.
    Refused(String),
    /// The app or a tool failed; an operation may still be running.
    Broken,
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        match error {
            Error::Argument(message) => Stop::Refused(message),
            _ => Stop::Broken,
        }
    }
}

pub fn refuse<T>(message: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Refused(message.into()))
}

/// A usage text from the packaged capability list.
pub fn usage(name: &str) -> String {
    let facts = JsonNode::parse(include_str!("../data/capabilities.json")).expect("packaged data is valid JSON");
    facts.as_object().and_then(|o| o.get(name)).and_then(|v| v.as_str()).expect("the usage text is packaged").to_string()
}

/// The end of an operation the app may still be running.
pub fn interrupted(operation_id: Option<&str>, what: &str) -> Outcome {
    let message = format!("{what} interrupted. Use query --operation-id to inspect the owned operation before retrying.");
    let reply = object! { "operationId" => operation_id, "success" => false, "message" => message };
    Outcome::error_text(reply.to_json_string(), exit::FAILED)
}
