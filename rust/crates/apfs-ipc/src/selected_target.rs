//! `SelectedControlTarget`: the advertised selected identity of a control target and its
//! admission against live inventory and mounts.
//!
//! Fusion cut: `ForFusion`/`FusionMatches` are not ported. A target that carried a non-null
//! `registeredFusion` is never well formed here, and inventory rows have no Fusion profile.

use crate::messages::ApfsControlTarget;
use crate::text::eq_ic;
use apfs_model::admission::{contract, same_uuid, validate};
use apfs_model::encrypted::EncryptedImageProfile;
use apfs_model::error::Result;
use apfs_model::graph::{text, LIMIT};
use apfs_model::models::{DeviceInventory, MountedVolumeState, VolumeInfo};
use apfs_model::net::utf16_len;

/// `IsAdvertised`: any selected-identity member is present.
pub fn is_advertised(t: &ApfsControlTarget) -> bool {
    t.volume_uuid.is_some() || t.container_uuid.is_some() || t.volume_object_id.is_some() || t.observation_contract.is_some()
}

pub fn is_well_formed(t: &ApfsControlTarget) -> bool {
    (t.registered_image.is_none() || image_matches(t))
        && !t.registered_fusion_present
        && text(Some(&t.device_id))
        && text(Some(&t.volume_id))
        && (!is_advertised(t)
            || (same_uuid(t.volume_uuid.as_deref(), t.volume_uuid.as_deref())
                && same_uuid(t.container_uuid.as_deref(), t.container_uuid.as_deref())
                && t.volume_object_id.is_some_and(|oid| oid > 0)
                && text(t.recovery_identity.as_deref())
                && t.observation_contract.as_deref().is_some_and(is_contract)))
}

/// `selected-v1:` plus 64 hex digits of either case (`Uri.IsHexDigit`), 76 UTF-16 units.
fn is_contract(contract: &str) -> bool {
    utf16_len(contract) == 76
        && contract.starts_with("selected-v1:")
        && contract[12..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn for_image(p: &EncryptedImageProfile) -> ApfsControlTarget {
    let contract = p.contract();
    ApfsControlTarget {
        device_id: p.image_path.clone(),
        volume_id: p.volume_id().unwrap_or_default(),
        recovery_identity: Some(contract.clone()),
        volume_uuid: Some(p.volume_uuid.clone()),
        container_uuid: Some(p.container_uuid.clone()),
        volume_object_id: Some(p.volume_object_id),
        observation_contract: Some(contract),
        registered_image: Some(p.clone()),
        registered_fusion_present: false,
    }
}

fn image_matches(t: &ApfsControlTarget) -> bool {
    let Some(p) = &t.registered_image else { return false };
    p.is_valid()
        && eq_ic(&t.device_id, &p.image_path)
        && p.volume_id().is_ok_and(|v| v == t.volume_id)
        && t.volume_uuid.as_deref() == Some(p.volume_uuid.as_str())
        && t.container_uuid.as_deref() == Some(p.container_uuid.as_str())
        && t.volume_object_id == Some(p.volume_object_id)
        && t.recovery_identity.as_deref() == Some(p.contract().as_str())
        && t.observation_contract.as_deref() == Some(p.contract().as_str())
}

/// `Create(device, row)`: the selected target the service advertises for a row. Errors as
/// `TopologyAdmission.Contract` does when the row's topology evidence is unavailable.
pub fn create(d: &DeviceInventory, v: &VolumeInfo) -> Result<ApfsControlTarget> {
    if let Some(p) = &v.registered_image {
        return Ok(for_image(p));
    }
    Ok(ApfsControlTarget {
        device_id: v.device_id.clone(),
        volume_id: v.volume_id.clone(),
        recovery_identity: v.recovery_identity.clone(),
        volume_uuid: v.catalog_volume_uuid.clone(),
        container_uuid: v.catalog_container_uuid.clone(),
        volume_object_id: v.catalog_volume_object_id,
        observation_contract: Some(contract(d, v)?),
        registered_image: None,
        registered_fusion_present: false,
    })
}

/// `Matches(inventory, target)`: the target names exactly one live row and every advertised
/// member still holds. Errors only where `TopologyAdmission.Contract` throws in 1.0.7.
pub fn matches(inventory: &[DeviceInventory], target: &ApfsControlTarget) -> Result<bool> {
    if !is_well_formed(target) || inventory.len() > LIMIT {
        return Ok(false);
    }
    let devices: Vec<&DeviceInventory> = inventory.iter().filter(|d| eq_ic(&d.device.device_id, &target.device_id)).collect();
    // The backend mutation API routes by VolumeId: enforce global uniqueness.
    let total: usize = inventory.iter().map(|d| d.volumes.len()).sum();
    let same_id: usize =
        inventory.iter().map(|d| d.volumes.iter().filter(|v| eq_ic(&v.volume_id, &target.volume_id)).count()).sum();
    if devices.len() != 1 || total > LIMIT || same_id != 1 || !validate(devices[0]) {
        return Ok(false);
    }
    let device = devices[0];
    let rows: Vec<&VolumeInfo> = device.volumes.iter().filter(|v| eq_ic(&v.volume_id, &target.volume_id)).collect();
    if rows.len() != 1 || target.recovery_identity.as_ref().is_some_and(|r| rows[0].recovery_identity.as_ref() != Some(r)) {
        return Ok(false);
    }
    let row = rows[0];
    if !is_advertised(target) {
        // Bounded older sender; the current graph checks still apply.
        return Ok(row.registered_image.is_none());
    }
    if let Some(image) = &target.registered_image {
        return Ok(row.registered_image.as_ref() == Some(image) && image_matches(target));
    }
    if row.registered_image.is_some() {
        return Ok(false);
    }
    if device.topology.is_none()
        || !same_uuid(target.volume_uuid.as_deref(), row.catalog_volume_uuid.as_deref())
        || !same_uuid(target.container_uuid.as_deref(), row.catalog_container_uuid.as_deref())
        || target.volume_object_id != row.catalog_volume_object_id
    {
        return Ok(false);
    }
    Ok(target.observation_contract.as_deref() == Some(contract(device, row)?.as_str()))
}

pub fn matches_mount(target: &ApfsControlTarget, m: &MountedVolumeState) -> bool {
    m.device_id.as_deref().is_some_and(|d| eq_ic(&target.device_id, d))
        && eq_ic(&target.volume_id, &m.volume_id)
        && target.recovery_identity.as_ref().is_none_or(|r| m.recovery_identity.as_ref() == Some(r))
        && (!is_advertised(target)
            || (same_uuid(target.volume_uuid.as_deref(), m.catalog_volume_uuid.as_deref())
                && same_uuid(target.container_uuid.as_deref(), m.catalog_container_uuid.as_deref())
                && target.volume_object_id == m.catalog_volume_object_id))
}
