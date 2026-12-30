//! Validates the observer's structured claims
//! (versioned extension shape, System/Data group associations, exact role enums and the shared
//! space projection). Never reads APFS bytes, derives role flags, or produces a replacement space
//! calculation for consumers.

use std::collections::{HashMap, HashSet};

use apfs_json::Value;
use apfs_model::topology::{
    try_parse_group_id, try_parse_volume_id, ApfsContainerRecord, ApfsGroupRecord, ApfsObserverEvidence,
    ApfsSharedSpaceProjection, ApfsSpaceAmount, ApfsTopologySnapshot, ApfsVolumeRecord, ApfsVolumeSpaceProjection,
    TOPOLOGY_METADATA_VERSION,
};

use crate::error::{Error, Result};

/// Message prefix of every refusal (`Invalid(message)`).
pub const INVALID_PREFIX: &str = "ApfsObserver.exe emitted invalid topology metadata: ";

const VOLUME_FIELDS: [&str; 4] = ["roleName", "groupUuid", "groupMetadataValid", "groupAssociationStatus"];
const GROUP_FIELDS: [&str; 4] = ["containerId", "associationStatus", "systemVolumeId", "dataVolumeId"];
const ZERO_UUID: &str = "00000000000000000000000000000000";

fn invalid(message: &str) -> Error {
    Error::invalid_operation(format!("{INVALID_PREFIX}{message}"))
}

fn require(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

/// `JsonValueKind` name of a value, as `JsonElement` reports it.
fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "Null",
        Value::Bool(true) => "True",
        Value::Bool(false) => "False",
        Value::Number(_) => "Number",
        Value::String(_) => "String",
        Value::Array(_) => "Array",
        Value::Object(_) => "Object",
    }
}

/// `JsonElement.TryGetProperty(name)`: throws `InvalidOperationException` when the element is not
/// an object.
fn try_get_property<'a>(element: &'a Value, name: &str) -> Result<Option<&'a Value>> {
    match element {
        Value::Object(_) => Ok(element.get(name)),
        other => Err(Error::invalid_operation(format!(
            "The requested operation requires an element of type 'Object', but the target element has type '{}'.",
            kind_name(other)
        ))),
    }
}

/// `JsonElement.TryGetInt32` on a number.
fn try_get_i32(value: &Value) -> Option<i32> {
    value.as_i64().and_then(|n| i32::try_from(n).ok())
}

/// `ValidateShape(json)` on the parsed document (`JsonDocument.Parse` already succeeded).
pub fn validate_shape(root: &Value) -> Result<()> {
    reject_duplicate_properties(root)?;
    let version = try_get_property(root, "topologyMetadataVersion")?;
    let extended = version.is_some();
    require(
        version.is_none_or(|v| matches!(v, Value::Number(_)) && try_get_i32(v) == Some(TOPOLOGY_METADATA_VERSION)),
        "unsupported topologyMetadataVersion",
    )?;
    let Some(topology) = try_get_property(root, "topology")? else {
        return Ok(()); // the envelope validator handles absence
    };
    check_fields(topology, "containers", &["sharedSpace"], extended)?;
    check_fields(topology, "volumes", &VOLUME_FIELDS, extended)?;
    check_fields(topology, "groups", &GROUP_FIELDS, extended)?;
    if let Some(Value::Array(volumes)) = try_get_property(topology, "volumes")? {
        for volume in volumes {
            require(try_get_property(volume, "roleRaw")?.is_some(), "missing required roleRaw")?;
        }
    }
    if let Some(Value::Array(stores)) = try_get_property(topology, "stores")? {
        for store in stores {
            for field in ["blockSizeBytes", "totalBlocks"] {
                if let (Value::Object(_), Some(value)) = (store, store.get(field)) {
                    require(matches!(value, Value::Number(_)) && value.as_u64().is_some(), "malformed store geometry")?;
                }
            }
        }
    }
    Ok(())
}

fn check_fields(topology: &Value, collection: &str, fields: &[&str], extended: bool) -> Result<()> {
    let Some(Value::Array(items)) = try_get_property(topology, collection)? else {
        return Ok(());
    };
    for item in items {
        require(matches!(item, Value::Object(_)), "invalid topology record")?;
        for field in fields {
            require(
                item.get(field).is_some() == extended,
                &format!("partial or unversioned topology metadata: {field}"),
            )?;
        }
    }
    Ok(())
}

fn reject_duplicate_properties(element: &Value) -> Result<()> {
    match element {
        Value::Object(members) => {
            let mut names = HashSet::new();
            for (name, value) in members {
                require(names.insert(name.as_str()), &format!("duplicate JSON property: {name}"))?;
                reject_duplicate_properties(value)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                reject_duplicate_properties(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// `ulong.Parse(text, NumberStyles.None)` of a field the relational validator already proved
/// canonical.
fn u64_of(text: &str) -> u64 {
    text.parse().expect("canonical u64 proved by the relational validator")
}

/// `Validate(evidence)`: runs after the relational validator accepted the topology.
pub fn validate(evidence: &ApfsObserverEvidence) -> Result<()> {
    let t = evidence.topology.as_ref().expect("topology proved by the envelope validator");
    let extended = evidence.topology_metadata_version.is_some();
    let volumes: HashMap<&str, &ApfsVolumeRecord> = t.volumes.iter().map(|v| (v.id.as_str(), v)).collect();
    let mut groups: HashMap<(String, String), &ApfsGroupRecord> = HashMap::new();
    let mut assignments: HashSet<&str> = HashSet::new();
    for group in &t.groups {
        let distinct: HashSet<&str> = group.volume_ids.iter().map(String::as_str).collect();
        require(
            try_parse_group_id(Some(&group.id)).is_some_and(|uuid| uuid == group.uuid)
                && group.uuid != ZERO_UUID
                && group.volume_ids.len() >= 2
                && distinct.len() == group.volume_ids.len(),
            "invalid group identity or membership",
        )?;
        let members = group
            .volume_ids
            .iter()
            .map(|id| volumes.get(id.as_str()).copied().ok_or_else(|| invalid("dangling group member")))
            .collect::<Result<Vec<_>>>()?;
        let container = members[0].container_id.as_str();
        require(
            members.iter().all(|v| {
                v.container_id == container && v.group_id.as_deref() == Some(group.id.as_str()) && assignments.insert(&v.id)
            }),
            "cross-container, duplicate or nonreciprocal group assignment",
        )?;
        let key = (container.to_string(), group.id.clone());
        require(!groups.contains_key(&key), "duplicate container/group assignment")?;
        groups.insert(key, group);
        if extended {
            require(group.container_id.as_deref() == Some(container), "wrong group container")?;
        }
    }
    for v in &t.volumes {
        // v1 historically also used an empty string for no emitted group.
        if let Some(group_id) = &v.group_id {
            if extended || !group_id.is_empty() {
                require(
                    groups
                        .get(&(v.container_id.clone(), group_id.clone()))
                        .is_some_and(|g| g.volume_ids.contains(&v.id)),
                    "dangling or nonreciprocal volume group",
                )?;
            }
        }
    }
    if !extended {
        return Ok(()); // Legacy has no verified association targets or space claims.
    }

    for container in &t.containers {
        let stores: Vec<_> = t.stores.iter().filter(|s| s.container_id == container.id).collect();
        require(stores.iter().all(|s| s.uuid == container.uuid), "store/container UUID mismatch")?;
        for store in &stores {
            require(
                store.block_size_bytes.is_none_or(|size| size == container.block_size_bytes),
                "store block size mismatch",
            )?;
            if let Some(total) = store.total_blocks {
                require(
                    total != 0
                        && i128::from(total) * i128::from(container.block_size_bytes) <= i128::from(store.size_bytes)
                        && container.shared_space.as_ref().is_none_or(|space| space.total.blocks == total),
                    "store total blocks mismatch",
                )?;
            }
        }
        let members: Vec<&ApfsVolumeRecord> = t.volumes.iter().filter(|v| v.container_id == container.id).collect();
        let xid = u64_of(&container.checkpoint_xid);
        require(xid != 0, "zero checkpoint identity")?;
        let mut uuids: HashSet<&str> = HashSet::new();
        for v in &members {
            let vx = u64_of(&v.superblock_xid);
            require(vx != 0 && vx <= xid, "volume checkpoint outside container checkpoint")?;
            require(
                v.uuid.is_empty() || (v.uuid != ZERO_UUID && uuids.insert(&v.uuid)),
                "duplicate or zero volume UUID",
            )?;
            validate_role(v)?;
            require(
                v.group_uuid.as_deref().is_none_or(|g| {
                    try_parse_group_id(Some(&format!("apfs-group:{g}"))).is_some() && g != ZERO_UUID
                }),
                "invalid group UUID",
            )?;
            // Feature tokens are already decoded by native code. Check the claimed relationship
            // against that evidence; no bit masking.
            let metadata_valid = v.compatible_feature_bits.iter().any(|b| b == "0x10") == v.group_uuid.is_some()
                && (v.group_uuid.is_none() || matches!(v.role_name.as_deref(), Some("system" | "data")));
            require(v.group_metadata_valid == Some(metadata_valid), "contradictory group metadata validity")?;
            if v.group_uuid.is_none() {
                require(
                    v.group_id.is_none()
                        && v.group_association_status.as_deref() == Some(if metadata_valid { "none" } else { "malformed" }),
                    "ungrouped volume claims an association",
                )?;
            }
        }
        // GroupBy: keys in first-occurrence order, members in source order.
        let mut sets: Vec<(&str, Vec<&ApfsVolumeRecord>)> = Vec::new();
        for v in members.iter().copied() {
            if let Some(key) = v.group_uuid.as_deref() {
                match sets.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, set)) => set.push(v),
                    None => sets.push((key, vec![v])),
                }
            }
        }
        for (key, grouped) in sets {
            let system: Vec<_> = grouped.iter().filter(|v| v.role_name.as_deref() == Some("system")).collect();
            let data: Vec<_> = grouped.iter().filter(|v| v.role_name.as_deref() == Some("data")).collect();
            let status = if grouped.iter().any(|v| v.group_metadata_valid != Some(true) || v.uuid.is_empty()) {
                "malformed"
            } else if system.len() > 1 || data.len() > 1 {
                "ambiguous"
            } else if system.len() == 1 && data.len() == 1 {
                "valid-system-data"
            } else {
                "incomplete"
            };
            require(
                grouped.iter().all(|v| v.group_association_status.as_deref() == Some(status)),
                "false group association status",
            )?;
            let id = format!("apfs-group:{key}");
            let group_key = (container.id.clone(), id);
            if grouped.len() == 1 {
                require(
                    grouped[0].group_id.is_none() && !groups.contains_key(&group_key),
                    "singleton group must not route",
                )?;
                continue;
            }
            let g = groups.get(&group_key);
            require(
                g.is_some_and(|g| {
                    let declared: HashSet<&str> = g.volume_ids.iter().map(String::as_str).collect();
                    let actual: HashSet<&str> = grouped.iter().map(|v| v.id.as_str()).collect();
                    declared == actual
                }),
                "missing or incomplete group assignment",
            )?;
            let g = g.expect("checked above");
            require(g.association_status.as_deref() == Some(status), "false group status")?;
            let valid = status == "valid-system-data";
            require(
                g.system_volume_id.as_deref() == valid.then(|| system[0].id.as_str())
                    && g.data_volume_id.as_deref() == valid.then(|| data[0].id.as_str()),
                "false System/Data targets",
            )?;
        }
        if let Some(space) = &container.shared_space {
            validate_space(t, container, space)?;
        }
    }
    Ok(())
}

/// `ValidateRole(v)`: exact wire enum consistency only. Never decomposes `roleRaw` as flags or
/// infers a role when the native `roleName` extension is absent.
fn validate_role(v: &ApfsVolumeRecord) -> Result<()> {
    const KNOWN: [i64; 15] = [0, 1, 2, 4, 8, 16, 32, 64, 128, 192, 256, 320, 384, 576, 704];
    let declared_raw: Option<i64> = match v.role_name.as_deref() {
        Some("none") => Some(0),
        Some("system") => Some(1),
        Some("user") => Some(2),
        Some("recovery") => Some(4),
        Some("vm") => Some(8),
        Some("preboot") => Some(16),
        Some("installer") => Some(32),
        Some("data") => Some(64),
        Some("baseband") => Some(128),
        Some("update") => Some(192),
        Some("xart") => Some(256),
        Some("hardware") => Some(320),
        Some("backup") => Some(384),
        Some("enterprise") => Some(576),
        Some("prelogin") => Some(704),
        Some("unknown") => None,
        _ => return Err(invalid("invalid exact role name")),
    };
    require(
        (0..=i64::from(u16::MAX)).contains(&v.role_raw)
            && match declared_raw {
                Some(raw) => v.role_raw == raw,
                None => !KNOWN.contains(&v.role_raw),
            },
        "contradictory role name/raw enum",
    )?;
    let name = v.role_name.as_deref().expect("matched above");
    require(
        v.roles.len() == 1 && v.roles[0] == if name == "none" { "data" } else { name },
        "contradictory role category",
    )
}

fn validate_space(t: &ApfsTopologySnapshot, c: &ApfsContainerRecord, s: &ApfsSharedSpaceProjection) -> Result<()> {
    require(
        !c.fusion
            && c.store_ids.len() == 1
            && s.container_id == c.id
            && s.checkpoint_xid == u64_of(&c.checkpoint_xid)
            && i64::from(s.allocation_unit_bytes) == c.block_size_bytes
            && matches!(s.allocation_unit_bytes, 4096 | 8192 | 16384 | 32768 | 65536),
        "unverified shared-space identity or geometry",
    )?;
    let unit = s.allocation_unit_bytes;
    amount(&s.total, unit)?;
    amount(&s.free, unit)?;
    amount(&s.used, unit)?;
    let store_size = t.stores.iter().find(|store| store.id == c.store_ids[0]).expect("membership proved").size_bytes;
    require(
        s.total.blocks != 0
            && s.free.blocks <= s.total.blocks
            && s.used.blocks == s.total.blocks - s.free.blocks
            && s.total.bytes <= store_size as u64,
        "impossible container space",
    )?;
    let ids: HashSet<&str> = s.volumes.iter().map(|v| v.volume_id.as_str()).collect();
    let declared: HashSet<&str> = c.volume_ids.iter().map(String::as_str).collect();
    require(ids.len() == s.volumes.len() && declared == ids, "shared-space volume set mismatch")?;
    let mut unmet: i128 = 0;
    for v in &s.volumes {
        require(
            try_parse_volume_id(Some(&v.volume_id)).is_some_and(|(hex, oid)| hex == c.uuid && oid == v.object_id),
            "shared-space volume identity mismatch",
        )?;
        amount(&v.allocated, unit)?;
        amount(&v.available, unit)?;
        amount(&v.sibling_reserve_remaining, unit)?;
        if let Some(reserve) = &v.reserve {
            amount(reserve, unit)?;
            require(reserve.blocks != 0 && reserve.blocks <= s.total.blocks, "invalid reserve")?;
        }
        if let Some(quota) = &v.quota {
            amount(quota, unit)?;
            require(quota.blocks != 0, "zero quota must be unset")?;
        }
        require(
            v.allocated.blocks <= s.used.blocks
                && v.quota.as_ref().is_none_or(|q| v.reserve.map_or(0, |r| r.blocks) <= q.blocks)
                && v.snapshot.is_none()
                && v.purgeable.is_none(),
            "invalid or unsupported volume counters",
        )?;
        unmet += unmet_of(v);
    }
    require(unmet <= i128::from(s.free.blocks), "reserves exceed shared free space")?;
    for v in &s.volumes {
        let siblings = unmet - unmet_of(v);
        let mut available = i128::from(s.free.blocks) - siblings;
        if let Some(quota) = &v.quota {
            available = available.min((i128::from(quota.blocks) - i128::from(v.allocated.blocks)).max(0));
        }
        require(
            i128::from(v.sibling_reserve_remaining.blocks) == siblings && i128::from(v.available.blocks) == available,
            "contradictory shared availability",
        )?;
    }
    Ok(())
}

fn unmet_of(v: &ApfsVolumeSpaceProjection) -> i128 {
    (i128::from(v.reserve.map_or(0, |r| r.blocks)) - i128::from(v.allocated.blocks)).max(0)
}

fn amount(a: &ApfsSpaceAmount, unit: u32) -> Result<()> {
    require(
        u128::from(a.blocks) * u128::from(unit) == u128::from(a.bytes),
        "missing, overflowing or inconsistent space amount",
    )
}
