//! device-eject, rescan and device-rescan; also the parts every operation command shares.

use crate::object;
use crate::options::{Options, Refused};
use crate::output::{envelope, exit, interrupted, invalid, node, refuse, usage, wire_node, Outcome, Stop};
use crate::service::{Deadline, Service};
use apfs_ipc::constants::{codes, commands, schema, PIPE_NAME};
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload, OperationResultPayload};
use apfs_ipc::node::{JsonNode, JsonObject};
use apfs_json::NetDateTime as DateTime;
use apfs_model::models::{DeviceInventory, VolumeInfo};
use apfs_win::ordinal::equals_ignore_case;
use std::time::Duration;

const CONNECT: Duration = Duration::from_secs(2);

pub fn connect(limit: Duration) -> Result<Service, Stop> {
    Ok(reconnect(Deadline::after(limit))?)
}

pub fn reconnect(deadline: Deadline) -> apfs_model::error::Result<Service> {
    Service::connect(&app_pipe(), CONNECT, deadline)
}

/// Where the app answers. Development builds can be pointed at a private instance.
pub fn app_pipe() -> String {
    std::env::var("APFSACCESS_CLI_PIPE").ok().filter(|_| cfg!(debug_assertions)).unwrap_or_else(|| PIPE_NAME.into())
}

/// The one connected device with this id.
pub fn find_device<'a>(devices: &'a [DeviceInventory], id: &str) -> Result<&'a DeviceInventory, Stop> {
    let mut found = devices.iter().filter(|d| equals_ignore_case(&d.device.device_id, id));
    match (found.next(), found.next()) {
        (Some(device), None) => Ok(device),
        (None, _) => refuse(format!("Device '{id}' is not connected.")),
        _ => refuse(format!("Device '{id}' is not uniquely inventoried.")),
    }
}

/// Scans the options of a command whose errors all end with its usage text.
pub fn scan(args: &[String], names: &[&'static str], switches: &[&'static str], what: &str, usage: &str) -> Result<(Options, String), Stop> {
    let options = Options::scan(&args[1..], names, switches).map_err(|refused| {
        Stop::Refused(match refused {
            Refused::DuplicateSwitch => format!("Duplicate {what} option. {usage}"),
            Refused::Invalid => format!("Invalid or duplicate {what} option. {usage}"),
        })
    })?;
    match options.operation_id() {
        Some(id) => Ok((options, id)),
        None => refuse(format!("Invalid operation identity. {usage}")),
    }
}

pub fn request(id: &str, command: &str, target: ApfsControlTarget, seconds: i64) -> ControlOperationRequestPayload {
    ControlOperationRequestPayload::new(id, command, Some(target), None, Some(DateTime::utc_now().add_seconds(seconds)))
}

/// The start of a dry run's reply.
pub fn dry_run(command: &str, operation_id: &str) -> JsonObject {
    object! {
        "schemaVersion" => schema::SCHEMA2, "command" => command, "operationId" => operation_id, "success" => true,
        "exitCode" => 0, "dryRun" => true, "inspectionOnly" => true, "operationIssued" => false,
    }
}

/// The answer when programs have files open there.
pub fn conflict(command: &str, operation_id: &str, used: &str) -> Outcome {
    Outcome::json(&envelope(command, operation_id, exit::CONFLICT, codes::OPERATION_CONFLICT, Some(used)), exit::CONFLICT)
}

pub fn finished(result: &OperationResultPayload) -> Outcome {
    let code = if result.success { exit::OK } else { exit::FAILED };
    Outcome::text(wire_node(result).to_json_string(), code)
}

pub fn run(args: &[String]) -> Outcome {
    let usage = usage("deviceControlUsage");
    let mut id = None;
    match device(args, &usage, &mut id) {
        Ok(done) => done,
        Err(Stop::Refused(message)) => invalid(&args[0], id.as_deref(), args, &message, Some(&usage)),
        Err(Stop::Broken) => interrupted(id.as_deref(), &format!("{} operation", args[0])),
    }
}

fn device(args: &[String], usage: &str, id: &mut Option<String>) -> Result<Outcome, Stop> {
    let command = args[0].as_str();
    let (options, operation_id) = scan(args, &["--device-id", "--operation-id"], &["--dry-run", "--force"], "device control", usage)?;
    let eject = command == commands::DEVICE_EJECT;
    if eject && options.text("--device-id").is_none() {
        return refuse(format!("Device eject requires exactly --device-id. {usage}"));
    }
    *id = Some(operation_id.clone());
    let device_id = options.get("--device-id");
    if !eject && options.has("--force") {
        return refuse(format!("--force is only valid for device-eject. {usage}"));
    }
    if !eject {
        return rescan(command, &operation_id, device_id, options.has("--dry-run"));
    }
    let service = connect(Duration::from_secs(180))?;
    let inventory = service.inventory("device-control-inventory")?;
    let device = find_device(&inventory.devices, device_id.unwrap_or(""))?;
    if options.has("--dry-run") {
        let mut containers: Vec<(&str, Vec<&VolumeInfo>)> = Vec::new();
        for volume in &device.volumes {
            let Some(container) = volume.catalog_container_uuid.as_deref().filter(|c| !c.trim().is_empty()) else { continue };
            match containers.iter_mut().find(|(known, _)| equals_ignore_case(known, container)) {
                Some((_, members)) => members.push(volume),
                None => containers.push((container, vec![volume])),
            }
        }
        let containers: Vec<JsonNode> = containers
            .iter()
            .map(|(container, members)| {
                let members: Vec<&str> = members.iter().map(|v| v.volume_id.as_str()).collect();
                JsonNode::Object(object! { "containerUuid" => container, "members" => members })
            })
            .collect();
        let mut reply = dry_run(command, &operation_id);
        reply.insert("containers", JsonNode::Array(containers));
        return Ok(Outcome::json(&reply, 0));
    }
    if let Some(used) = (!options.has("--force")).then(|| crate::app::in_use(&service, device_id, None, None)).flatten() {
        return Ok(conflict(command, &operation_id, &used));
    }
    let request = request(&operation_id, commands::DEVICE_EJECT, ApfsControlTarget::new(&device.device.device_id, ""), 170);
    Ok(finished(&service.operate(&request)?))
}

fn rescan(command: &str, operation_id: &str, device_id: Option<&str>, is_dry_run: bool) -> Result<Outcome, Stop> {
    if is_dry_run {
        let mut reply = dry_run(command, operation_id);
        reply.insert("deviceId", node(&device_id));
        reply.insert("scope", node(if device_id.is_some() { "device" } else { "all" }));
        return Ok(Outcome::json(&reply, 0));
    }
    let mut inventory = connect(Duration::from_secs(60))?.inventory("device-rescan-inventory")?;
    if let Some(id) = device_id.filter(|id| !id.trim().is_empty()) {
        inventory.devices.retain(|d| equals_ignore_case(&d.device.device_id, id));
        if inventory.devices.is_empty() {
            return refuse(format!("Device '{id}' is not connected."));
        }
    }
    let mut reply = object! {
        "schemaVersion" => schema::SCHEMA2, "command" => command, "operationId" => operation_id, "success" => true,
        "exitCode" => 0, "deviceId" => device_id,
    };
    // This reply has always carried the devices with their record names as declared.
    reply.insert("devices", JsonNode::from_serialize(&inventory.devices).expect("a record always serializes"));
    reply.insert("timestampUtc", node(&inventory.timestamp_utc));
    Ok(Outcome::json(&reply, 0))
}

/// Like [`finished`], for the commands that write enum members by name.
pub fn finished_by_name(result: &OperationResultPayload) -> Outcome {
    Outcome::text(node(result).to_json_string(), if result.success { 0 } else { 5 })
}
