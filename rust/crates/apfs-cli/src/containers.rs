//! container-mount, container-unmount and container-manage.

use crate::app::in_use;
use crate::devices::{conflict, connect, dry_run, find_device, finished, request, scan};
use crate::object;
use crate::output::{envelope, exit, interrupted, invalid, node, refuse, usage, Outcome, Stop};
use apfs_ipc::constants::{codes, commands, modes};
use apfs_ipc::messages::ApfsControlTarget;
use apfs_model::models::VolumeInfo;
use apfs_model::topology;
use std::time::Duration;

const MANAGE_REFUSAL: &str = "Whole containers cannot be changed this way. Use the drives command. Nothing was changed.";

pub fn run(args: &[String]) -> Outcome {
    let usage = usage("containerControlUsage");
    let mut id = None;
    match container(args, &usage, &mut id) {
        Ok(done) => done,
        Err(Stop::Refused(message)) => invalid(&args[0], id.as_deref(), args, &message, Some(&usage)),
        Err(Stop::Broken) => interrupted(id.as_deref(), "Container control operation"),
    }
}

fn container(args: &[String], usage: &str, id: &mut Option<String>) -> std::result::Result<Outcome, Stop> {
    let command = args[0].as_str();
    let names = ["--device-id", "--container-id", "--mode", "--operation-id"];
    let (options, operation_id) = scan(args, &names, &["--no-start-service", "--dry-run", "--force"], "container control", usage)?;
    let Some(device_id) = options.text("--device-id") else {
        return refuse(format!("Container control requires --device-id. {usage}"));
    };
    let Some(container) = options.text("--container-id").map(|c| c.trim().to_lowercase()) else {
        return refuse(format!("Container control requires --container-id. {usage}"));
    };
    let mut mode = None;
    if command == commands::CONTAINER_MOUNT {
        let Some(given) = options.get("--mode") else {
            return refuse(format!("Container mount requires --device-id, --container-id, and --mode. {usage}"));
        };
        mode = Some(match given.trim().to_lowercase().as_str() {
            "read-only" | "ro" => modes::READ_ONLY,
            "read-write" | "rw" => modes::READ_WRITE,
            _ => return refuse(format!("Container mount mode must be read-only or read-write. {usage}")),
        });
    } else if options.get("--mode").is_some() {
        let action = &command["container-".len()..];
        return refuse(format!("Container {action} requires --device-id and --container-id with no --mode. {usage}"));
    }
    *id = Some(operation_id.clone());
    let is_dry_run = options.has("--dry-run");
    if command == "container-manage" {
        let unavailable = exit::SERVICE_UNAVAILABLE;
        let mut reply = envelope(command, &operation_id, unavailable, codes::SERVICE_UNAVAILABLE, Some(MANAGE_REFUSAL));
        reply.insert("error", node(MANAGE_REFUSAL));
        reply.insert("usage", node(usage));
        return Ok(Outcome::json(&reply, unavailable));
    }
    let is_unmount = command == commands::CONTAINER_UNMOUNT;
    let service = connect(Duration::from_secs(if is_unmount { 180 } else { 90 }))?;
    let inventory = service.inventory("container-control-inventory")?;
    let device = find_device(&inventory.devices, device_id)?;
    let is_member = |v: &&VolumeInfo| topology::matches_container_uuid(Some(&container), v.catalog_container_uuid.as_deref());
    let members: Vec<&VolumeInfo> = device.volumes.iter().filter(is_member).collect();
    if members.is_empty() {
        return refuse(format!("Container '{container}' has no inventoried volumes on device '{device_id}'."));
    }
    if is_dry_run {
        let mut reply = dry_run(command, &operation_id);
        let facts = members.iter().map(|m| {
            apfs_ipc::node::JsonNode::Object(object! {
                "VolumeId" => m.volume_id, "VolumeName" => m.volume_name, "SupportsExplorerMount" => m.supports_explorer_mount,
                "IsEncrypted" => m.is_encrypted, "catalogDecision" => m.catalog_decision,
                "catalogAutoMountAllowed" => m.catalog_auto_mount_allowed,
            })
        });
        reply.insert("members", apfs_ipc::node::JsonNode::Array(facts.collect()));
        return Ok(Outcome::json(&reply, 0));
    }
    // A container that is partly mounted is mounted from anew.
    if let Some(used) = (!options.has("--force")).then(|| in_use(&service, Some(device_id), Some(&container), None)).flatten() {
        return Ok(conflict(command, &operation_id, &used));
    }
    let mut target = ApfsControlTarget::new(device_id, "");
    target.container_uuid = Some(container);
    let mut request = request(&operation_id, command, target, if is_unmount { 170 } else { 80 });
    request.requested_mode = mode.map(str::to_string);
    Ok(finished(&service.operate(&request)?))
}
