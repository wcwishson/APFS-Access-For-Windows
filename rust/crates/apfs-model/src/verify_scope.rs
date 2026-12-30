//! The exact offline-verify scope derived from the live inventory row plus its
//! admitted topology, never from caller text.

use crate::admission::same_uuid;
use crate::graph;
use crate::models::{DeviceInventory, VolumeInfo};
use crate::net::{eq_ignore_case, is_null_or_white_space, parse_canonical_u64, starts_with_ignore_case, Guid};
use crate::topology;
use serde::{Deserialize, Serialize};

/// A positional record of non-nullable strings; System.Text.Json reads a JSON `null` or a missing
/// member as null, represented here as the empty string (every consumer validates both alike).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VerifyScope {
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub image_path: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub container_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_uuid: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub volume_object_id: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub checkpoint_xid: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub store_offset_bytes: String,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub store_size_bytes: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VerifyScopeVerdict {
    #[serde(default)]
    pub ok: bool,
    pub scope: Option<VerifyScope>,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub code: String,
    pub detail: Option<String>,
}

pub const DERIVED: &str = "Derived";
pub const INVALID_TARGET: &str = "InvalidTarget";
pub const NO_TOPOLOGY: &str = "NoTopology";
pub const PHYSICAL_TARGET: &str = "PhysicalTarget";
pub const NON_IMAGE_TARGET: &str = "NonImageTarget";
pub const IDENTITY_INCOMPLETE: &str = "IdentityIncomplete";
pub const CONTAINER_UNRESOLVED: &str = "ContainerUnresolved";
pub const FUSION_CONTAINER: &str = "FusionContainer";
pub const MULTI_STORE: &str = "MultiStore";
pub const STORE_UNRESOLVED: &str = "StoreUnresolved";
pub const INVALID_GEOMETRY: &str = "InvalidGeometry";
pub const UNOBSERVABLE_CHECKPOINT: &str = "UnobservableCheckpoint";
pub const MEMBERSHIP_MISMATCH: &str = "MembershipMismatch";

pub fn try_derive(inventory: &DeviceInventory, row: &VolumeInfo) -> VerifyScopeVerdict {
    if !graph::text(Some(&row.device_id)) {
        return fail(INVALID_TARGET, "The volume device identity is missing or malformed.");
    }
    if is_physical_device(&row.device_id) {
        return fail(
            PHYSICAL_TARGET,
            "Offline verification needs a regular image file; raw physical devices need elevation and stay with the existing guidance.",
        );
    }
    if !is_local_image_path(&row.device_id) {
        return fail(
            NON_IMAGE_TARGET,
            "Offline verification needs the exact local image path; discovery rows without one cannot be scoped.",
        );
    }
    let oid = match row.catalog_volume_object_id {
        Some(oid)
            if oid != 0
                && !is_null_or_white_space(row.catalog_container_uuid.as_deref())
                && !is_null_or_white_space(row.catalog_volume_uuid.as_deref()) =>
        {
            oid
        }
        _ => {
            return fail(
                IDENTITY_INCOMPLETE,
                "Offline verification needs live container, volume, and object identity; the selected row is not container-identified.",
            )
        }
    };
    // The native verifier binds a lowercase hex32 nonzero volume UUID. Normalize here (fail
    // closed) so a D-format or upper-case row value can never produce a scope the tool rejects.
    let volume_uuid = match row.catalog_volume_uuid.as_deref().and_then(Guid::try_parse) {
        Some(g) if !g.is_empty() => g.to_n(),
        _ => {
            return fail(
                IDENTITY_INCOMPLETE,
                "Offline verification needs a valid nonzero volume UUID; the selected row identity is malformed.",
            )
        }
    };
    let Some(topology) = &inventory.topology else {
        return fail(NO_TOPOLOGY, "Offline verification needs an admitted discovery topology; re-observe and try again.");
    };
    let containers: Vec<_> = topology
        .snapshot
        .containers
        .iter()
        .filter(|c| same_uuid(Some(&c.uuid), row.catalog_container_uuid.as_deref()))
        .collect();
    if containers.len() != 1 {
        return fail(CONTAINER_UNRESOLVED, "The selected volume needs exactly one observed container; re-observe and try again.");
    }
    let container = containers[0];
    let volumes: Vec<_> = topology
        .snapshot
        .volumes
        .iter()
        .filter(|v| Some(v.id.as_str()) == row.catalog_volume_id.as_deref())
        .collect();
    let matching_rows = inventory
        .volumes
        .iter()
        .filter(|v| {
            v.volume_id == row.volume_id
                && v.device_id == row.device_id
                && same_uuid(v.catalog_volume_uuid.as_deref(), row.catalog_volume_uuid.as_deref())
                && same_uuid(v.catalog_container_uuid.as_deref(), row.catalog_container_uuid.as_deref())
                && v.catalog_volume_object_id == Some(oid)
        })
        .count();
    if !eq_ignore_case(&inventory.device.device_id, &row.device_id)
        || !eq_ignore_case(&topology.device_id, &row.device_id)
        || matching_rows != 1
        || volumes.len() != 1
        || volumes[0].container_id != container.id
        || !same_uuid(Some(&volumes[0].uuid), row.catalog_volume_uuid.as_deref())
        || volumes[0].object_id != oid.to_string()
        || container.volume_ids.iter().filter(|id| **id == volumes[0].id).count() != 1
    {
        return fail(MEMBERSHIP_MISMATCH, "The selected row does not match the observed source and container membership.");
    }
    if container.fusion {
        return fail(
            FUSION_CONTAINER,
            format!("Container '{}' is Fusion-backed; single-store verification cannot cover two tiers.", container.id),
        );
    }
    if container.store_ids.len() != 1 {
        return fail(
            MULTI_STORE,
            format!("Container '{}' does not name exactly one store; the verify window is ambiguous.", container.id),
        );
    }
    let store: Vec<_> = topology
        .snapshot
        .stores
        .iter()
        .filter(|s| s.id == container.store_ids[0] && s.container_id == container.id)
        .collect();
    if store.len() != 1 {
        return fail(STORE_UNRESOLVED, format!("Container '{}' has no unique store backing the verify window.", container.id));
    }
    let store = store[0];
    if store.offset_bytes < 0 || store.size_bytes <= 0 {
        return fail(INVALID_GEOMETRY, format!("Container '{}' store geometry is not a positive window.", container.id));
    }
    let scope_bytes = store.size_bytes as u64;
    let xid = match parse_canonical_u64(&container.checkpoint_xid) {
        Some(xid) if xid != 0 => xid,
        _ => {
            return fail(
                UNOBSERVABLE_CHECKPOINT,
                "Offline verification needs a canonical nonzero container checkpoint generation.",
            )
        }
    };
    // Admitted topologies validate the container UUID, but this derivation must not throw on a
    // malformed record: fail closed.
    let container_guid = match Guid::try_parse(&container.uuid) {
        Some(g) if !g.is_empty() => g,
        _ => {
            return fail(
                CONTAINER_UNRESOLVED,
                "The selected volume's container identity is malformed; re-observe and try again.",
            )
        }
    };
    let container_id = topology::build_container_id(&container_guid.to_n()).expect("Guid N text is hex32");
    VerifyScopeVerdict {
        ok: true,
        scope: Some(VerifyScope {
            image_path: row.device_id.clone(),
            container_id,
            volume_uuid,
            volume_object_id: oid.to_string(),
            checkpoint_xid: xid.to_string(),
            store_offset_bytes: (store.offset_bytes as u64).to_string(),
            store_size_bytes: scope_bytes.to_string(),
        }),
        code: DERIVED.to_string(),
        detail: None,
    }
}

fn fail(code: &str, detail: impl Into<String>) -> VerifyScopeVerdict {
    VerifyScopeVerdict { ok: false, scope: None, code: code.to_string(), detail: Some(detail.into()) }
}


/// `X:` or `X:\` and anything below that is not an image file.
pub fn is_drive_letter_identity(device_id: &str) -> bool {
    let bytes = device_id.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes.get(2), None | Some(b'\\' | b'/')) && !is_local_image_path(device_id)
}

pub fn is_physical_device(device_id: &str) -> bool {
    starts_with_ignore_case(device_id, r"\\.\")
        || starts_with_ignore_case(device_id, r"\\?\")
        || starts_with_ignore_case(device_id, r"\\?\GLOBALROOT")
}

/// `VerifyScopeDerivation.IsLocalImagePath`: `X:\` followed by nonempty segments with no `.`/`..`,
/// no trailing space or dot, no further colon and no NUL.
pub fn is_local_image_path(device_id: &str) -> bool {
    let units: Vec<u16> = device_id.encode_utf16().collect();
    if units.len() < 4 {
        return false;
    }
    let first = units[0];
    if !(first < 128 && (first as u8).is_ascii_alphabetic()) || units[1] != b':' as u16 {
        return false;
    }
    if units[2] != b'\\' as u16 && units[2] != b'/' as u16 {
        return false;
    }
    if device_id.contains('\0') || units[2..].contains(&(b':' as u16)) {
        return false;
    }
    let rest = &device_id[3..];
    !rest
        .split(['\\', '/'])
        .any(|p| p.is_empty() || p == "." || p == ".." || p.ends_with(' ') || p.ends_with('.'))
}
