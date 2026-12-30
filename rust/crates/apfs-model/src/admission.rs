//! Shared structural/row admission. Capability decisions still belong to
//! the existing evaluator.

use crate::capabilities::{self, ApfsCapabilityDecision};
use crate::error::{Error, Result};
use crate::graph::{self, TopologyGraphIndex};
use crate::models::{DeviceInventory, VolumeInfo};
use crate::net::{eq_ignore_case, parse_u64_integer, sha256_hex_lower, to_upper_invariant, Guid};
use crate::topology::{self, ApfsDiskRecord, ApfsPartitionRecord, ApfsStoreRecord};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// `TopologyAdmission.SameUuid`: both parse as Guids (any .NET spelling), equal, and nonzero.
pub fn same_uuid(a: Option<&str>, b: Option<&str>) -> bool {
    let Some(x) = a.and_then(Guid::try_parse) else {
        return false;
    };
    if x.is_empty() {
        return false;
    }
    matches!(b.and_then(Guid::try_parse), Some(y) if x == y)
}

pub fn validate(d: &DeviceInventory) -> bool {
    if !d.device.is_connected || d.volumes.len() > graph::LIMIT {
        return false;
    }
    if d.volumes.iter().any(|v| !eq_ignore_case(&v.device_id, &d.device.device_id)) {
        return false;
    }
    let distinct: HashSet<String> = d.volumes.iter().map(|v| to_upper_invariant(&v.volume_id)).collect();
    if distinct.len() != d.volumes.len() {
        return false;
    }
    let Some(o) = &d.topology else {
        return true;
    };
    let Some(graph) = TopologyGraphIndex::create(Some(&o.snapshot)) else {
        return false;
    };
    if !graph.complete
        || o.generation <= 0
        || o.device_id != d.device.device_id
        || o.disk_ids.is_empty()
        || o.disk_ids.len() > graph::LIMIT
    {
        return false;
    }
    let distinct_disks: HashSet<&str> = o.disk_ids.iter().map(String::as_str).collect();
    if distinct_disks.len() != o.disk_ids.len()
        || o.disk_ids.iter().any(|id| {
            !o.snapshot.disks.iter().any(|disk| disk.id == *id && eq_ignore_case(&disk.device_identifier, &d.device.device_id))
        })
    {
        return false;
    }
    if o.snapshot.disks.iter().any(|disk| disk.size_bytes <= 0 || topology::try_parse_disk_id(Some(&disk.id)).is_none())
        || o.snapshot.partitions.iter().any(|p| {
            p.start_byte < 0
                || p.size_bytes <= 0
                || p.index <= 0
                || match (topology::try_parse_partition_id(Some(&p.id)), Guid::try_parse(&p.uuid)) {
                    (Some(id), Some(uuid)) => id != uuid,
                    _ => true,
                }
        })
        || o.snapshot.stores.iter().any(|s| s.offset_bytes < 0 || s.size_bytes <= 0)
    {
        return false;
    }
    let bound_disk_ids: HashSet<&str> = o.disk_ids.iter().map(String::as_str).collect();
    let partitions: HashMap<&str, &ApfsPartitionRecord> = o.snapshot.partitions.iter().map(|p| (p.id.as_str(), p)).collect();
    for row in &d.volumes {
        let v = o.snapshot.volumes.iter().find(|v| Some(v.id.as_str()) == row.catalog_volume_id.as_deref());
        let c = v.and_then(|v| o.snapshot.containers.iter().find(|c| c.id == v.container_id));
        let (Some(v), Some(c)) = (v, c) else {
            return false;
        };
        if !same_uuid(row.catalog_volume_uuid.as_deref(), Some(&v.uuid))
            || !same_uuid(row.catalog_container_uuid.as_deref(), Some(&c.uuid))
        {
            return false;
        }
        let oid = match parse_u64_integer(&v.object_id) {
            Some(oid) if oid != 0 && Some(oid) == row.catalog_volume_object_id => oid,
            _ => return false,
        };
        let Some(reasons) = &row.catalog_reasons else {
            return false;
        };
        if row.catalog_decision.is_none()
            || row.catalog_auto_mount_allowed.is_none()
            || !graph::text(Some(&row.volume_id))
            || !graph::text(Some(&row.device_id))
            || reasons.len() > graph::LIMIT
            || reasons.iter().any(|r| !graph::text(Some(r)))
        {
            return false;
        }
        // A valid disk elsewhere in the graph cannot bind this row. Its container must actually
        // have a store on an advertised source disk. Shared containers may also have stores on
        // other member disks.
        let bound = c.store_ids.iter().any(|id| {
            let Some(store) = graph.stores.get(id) else {
                return false;
            };
            let disk_id = if store.partition_id.is_empty() {
                store.disk_id.as_deref()
            } else {
                partitions.get(store.partition_id.as_str()).map(|p| p.disk_id.as_str())
            };
            disk_id.is_some_and(|id| bound_disk_ids.contains(id))
        });
        if !bound {
            return false;
        }
        let Some(container_hex) = topology::try_parse_container_id(Some(&c.id)) else {
            return false;
        };
        let Some(container_uuid) = Guid::try_parse(&c.uuid) else {
            return false;
        };
        if container_uuid.to_n() != container_hex {
            return false;
        }
        match topology::try_parse_volume_id(Some(&v.id)) {
            Some((hex, volume_oid)) if hex == container_hex && volume_oid == oid => {}
            _ => return false,
        }
        let capability = capabilities::evaluate(v, c);
        // Reject contradictory advertised permission; never replace row evidence with a more
        // permissive verdict.
        let mut evidence = row.clone();
        evidence.catalog_decision = Some(capability.decision);
        evidence.catalog_reasons = Some(capability.reasons);
        evidence.catalog_auto_mount_allowed = Some(capability.auto_mount_allowed);
        if (capabilities::allows_mount(row, false) && !capabilities::allows_mount(&evidence, false))
            || (capabilities::allows_read_only_inspection(row) && !capabilities::allows_mount(&evidence, true))
        {
            return false;
        }
    }
    true
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ContractVolume<'a> {
    id: &'a str,
    container_id: &'a str,
    group_id: &'a Option<String>,
    group_uuid: &'a Option<String>,
    group_metadata_valid: Option<bool>,
    group_association_status: &'a Option<String>,
    case_mode: &'a str,
    encryption_mode: &'a str,
    locked: bool,
    roles: Vec<&'a str>,
    compatible: Vec<&'a str>,
    unknown: Vec<&'a str>,
    incompatible: Vec<&'a str>,
    readonly: Vec<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ContractContainer<'a> {
    id: &'a str,
    uuid: &'a str,
    fusion: bool,
    members: Vec<&'a str>,
    compatible: Vec<&'a str>,
    unknown: Vec<&'a str>,
    incompatible: Vec<&'a str>,
    readonly: Vec<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ContractGroup<'a> {
    id: &'a str,
    uuid: &'a str,
    container_id: &'a Option<String>,
    association_status: &'a Option<String>,
    system_volume_id: &'a Option<String>,
    data_volume_id: &'a Option<String>,
    members: Vec<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct ContractWire<'a> {
    device_id: &'a str,
    volume_id: &'a str,
    recovery_identity: &'a Option<String>,
    catalog_volume_uuid: &'a Option<String>,
    catalog_container_uuid: &'a Option<String>,
    catalog_volume_object_id: Option<u64>,
    catalog_decision: Option<ApfsCapabilityDecision>,
    catalog_auto_mount_allowed: Option<bool>,
    reasons: Vec<&'a str>,
    supports_explorer_mount: bool,
    supports_read_write: bool,
    supports_native_write: bool,
    is_encrypted: bool,
    backup_image_write: (),
    volume: ContractVolume<'a>,
    container: ContractContainer<'a>,
    stores: Vec<&'a ApfsStoreRecord>,
    partitions: Vec<&'a ApfsPartitionRecord>,
    disks: Vec<&'a ApfsDiskRecord>,
    groups: Vec<ContractGroup<'a>>,
}

fn ordered(values: &[String]) -> Vec<&str> {
    let mut out: Vec<&str> = values.iter().map(String::as_str).collect();
    out.sort_by(|a, b| crate::net::ordinal_cmp(a, b));
    out
}

/// `TopologyAdmission.Contract`: a capability/ancestry observation, not a polling counter. A
/// same-identity refresh keeps this contract; any selected security evidence or member change
/// invalidates it.
pub fn contract(d: &DeviceInventory, row: &VolumeInfo) -> Result<String> {
    let unavailable = || Error::invalid_operation("Current topology evidence is unavailable.");
    if !validate(d) {
        return Err(unavailable());
    }
    let topology = d.topology.as_ref().ok_or_else(unavailable)?;
    let t = &topology.snapshot;
    let single = "Sequence contains no matching element";
    let v = t
        .volumes
        .iter()
        .find(|v| Some(v.id.as_str()) == row.catalog_volume_id.as_deref())
        .ok_or_else(|| Error::invalid_operation(single))?;
    let c = t.containers.iter().find(|c| c.id == v.container_id).ok_or_else(|| Error::invalid_operation(single))?;
    let empty: Vec<String> = Vec::new();
    let mut stores: Vec<&ApfsStoreRecord> = t.stores.iter().filter(|s| c.store_ids.contains(&s.id)).collect();
    stores.sort_by(|a, b| crate::net::ordinal_cmp(&a.id, &b.id));
    let mut partitions: Vec<&ApfsPartitionRecord> = t.partitions.iter().collect();
    partitions.sort_by(|a, b| crate::net::ordinal_cmp(&a.id, &b.id));
    let mut disks: Vec<&ApfsDiskRecord> = t.disks.iter().collect();
    disks.sort_by(|a, b| crate::net::ordinal_cmp(&a.id, &b.id));
    let mut groups: Vec<_> = t.groups.iter().filter(|g| Some(g.id.as_str()) == v.group_id.as_deref()).collect();
    groups.sort_by(|a, b| crate::net::ordinal_cmp(&a.id, &b.id));
    let wire = ContractWire {
        device_id: &row.device_id,
        volume_id: &row.volume_id,
        recovery_identity: &row.recovery_identity,
        catalog_volume_uuid: &row.catalog_volume_uuid,
        catalog_container_uuid: &row.catalog_container_uuid,
        catalog_volume_object_id: row.catalog_volume_object_id,
        catalog_decision: row.catalog_decision,
        catalog_auto_mount_allowed: row.catalog_auto_mount_allowed,
        reasons: ordered(row.catalog_reasons.as_deref().unwrap_or(&[])),
        supports_explorer_mount: row.supports_explorer_mount,
        supports_read_write: row.supports_read_write,
        supports_native_write: row.supports_native_write,
        is_encrypted: row.is_encrypted,
        backup_image_write: (),
        volume: ContractVolume {
            id: &v.id,
            container_id: &v.container_id,
            group_id: &v.group_id,
            group_uuid: &v.group_uuid,
            group_metadata_valid: v.group_metadata_valid,
            group_association_status: &v.group_association_status,
            case_mode: &v.case_mode,
            encryption_mode: &v.encryption_mode,
            locked: v.locked,
            roles: ordered(&v.roles),
            compatible: ordered(&v.compatible_feature_bits),
            unknown: ordered(&v.unknown_feature_bits),
            incompatible: ordered(&v.incompatible_feature_bits),
            readonly: ordered(v.readonly_feature_bits.as_ref().unwrap_or(&empty)),
        },
        container: ContractContainer {
            id: &c.id,
            uuid: &c.uuid,
            fusion: c.fusion,
            members: ordered(&c.store_ids),
            compatible: ordered(&c.compatible_feature_bits),
            unknown: ordered(&c.unknown_feature_bits),
            incompatible: ordered(&c.incompatible_feature_bits),
            readonly: ordered(c.readonly_feature_bits.as_ref().unwrap_or(&empty)),
        },
        stores,
        partitions,
        disks,
        groups: groups
            .into_iter()
            .map(|g| ContractGroup {
                id: &g.id,
                uuid: &g.uuid,
                container_id: &g.container_id,
                association_status: &g.association_status,
                system_volume_id: &g.system_volume_id,
                data_volume_id: &g.data_volume_id,
                members: ordered(&g.volume_ids),
            })
            .collect(),
    };
    let text = crate::wire::to_json(&wire);
    Ok(format!("selected-v1:{}", sha256_hex_lower(&text)))
}
