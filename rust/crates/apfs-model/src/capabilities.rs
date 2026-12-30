//! What may be done with a volume, and whether it may be mounted.

use crate::models::{MountAccessMode, VolumeInfo};
use crate::topology::{ApfsContainerRecord, ApfsVolumeRecord};
use serde::{Deserialize, Serialize};

net_enum! {
    /// Single capability decision for a volume mount target, derived from parsed observer flags
    /// only (freeze section 4).
    pub enum ApfsCapabilityDecision {
        Writable = 0,
        Readable = 1,
        Locked = 2,
        ReadOnlyFeature = 3,
        Unsupported = 4,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ApfsVolumeCapability {
    #[serde(default)]
    pub decision: ApfsCapabilityDecision,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub auto_mount_allowed: bool,
}

pub const REASON_UNKNOWN_INCOMPATIBLE_BITS: &str = "unknown-incompatible-bits";
pub const REASON_UNKNOWN_FEATURES: &str = "unknown-features";
pub const REASON_READONLY_FEATURES: &str = "readonly-features";
pub const REASON_LOCKED_ENCRYPTED: &str = "locked-encrypted";
pub const REASON_BESIDE_ENCRYPTED: &str = "beside-encrypted";

pub fn special_role_reason(role: &str) -> String {
    format!("special-role:{role}")
}

/// Refusals and role evidence survive coexisting readonly features:
/// incompatible -> unknown -> encryption/locked -> roles -> readonly. Only Writable allows
/// automount. Compatible bits never gate.
pub fn evaluate(volume: &ApfsVolumeRecord, container: &ApfsContainerRecord) -> ApfsVolumeCapability {
    let capability = |decision, reasons: Vec<String>, auto| ApfsVolumeCapability { decision, reasons, auto_mount_allowed: auto };
    if !volume.incompatible_feature_bits.is_empty() || !container.incompatible_feature_bits.is_empty() {
        return capability(ApfsCapabilityDecision::Unsupported, vec![REASON_UNKNOWN_INCOMPATIBLE_BITS.into()], false);
    }
    if !volume.unknown_feature_bits.is_empty() || !container.unknown_feature_bits.is_empty() {
        return capability(ApfsCapabilityDecision::Unsupported, vec![REASON_UNKNOWN_FEATURES.into()], false);
    }
    if volume.locked || matches!(volume.encryption_mode.as_str(), "password" | "hardware-bound" | "unknown") {
        return capability(ApfsCapabilityDecision::Locked, vec![REASON_LOCKED_ENCRYPTED.into()], false);
    }
    let mut special: Vec<&str> = Vec::new();
    for role in &volume.roles {
        if role != "data" && !special.contains(&role.as_str()) {
            special.push(role);
        }
    }
    if volume.roles.is_empty() || !special.is_empty() {
        let reasons = if volume.roles.is_empty() {
            vec![special_role_reason("unknown")]
        } else {
            special.iter().map(|r| special_role_reason(r)).collect()
        };
        return capability(ApfsCapabilityDecision::Readable, reasons, false);
    }
    if volume.readonly_feature_bits.as_ref().is_some_and(|b| !b.is_empty())
        || container.readonly_feature_bits.as_ref().is_some_and(|b| !b.is_empty())
    {
        return capability(ApfsCapabilityDecision::ReadOnlyFeature, vec![REASON_READONLY_FEATURES.into()], false);
    }
    capability(ApfsCapabilityDecision::Writable, Vec::new(), true)
}

// ---- CatalogMountPolicy ----

/// Consume the catalog's typed verdict, never APFS role/feature bits.
pub fn allows_ordinary_mount_parts(
    decision: Option<ApfsCapabilityDecision>,
    reasons: Option<&[String]>,
    auto_mount_allowed: Option<bool>,
) -> bool {
    is_legacy(decision, reasons, auto_mount_allowed)
        || (decision == Some(ApfsCapabilityDecision::Writable)
            && reasons.is_some_and(|r| r.is_empty())
            && auto_mount_allowed == Some(true))
}

pub fn allows_ordinary_mount(volume: &VolumeInfo) -> bool {
    allows_ordinary_mount_parts(volume.catalog_decision, volume.catalog_reasons.as_deref(), volume.catalog_auto_mount_allowed)
}

pub fn allows_read_only_inspection(volume: &VolumeInfo) -> bool {
    if volume.is_encrypted || !volume.supports_explorer_mount {
        return false;
    }
    if allows_ordinary_mount(volume) {
        return true;
    }
    let reasons = match &volume.catalog_reasons {
        Some(r) if volume.catalog_auto_mount_allowed == Some(false) && !r.is_empty() => r,
        _ => return false,
    };
    match volume.catalog_decision {
        Some(ApfsCapabilityDecision::Readable) => reasons.iter().all(|r| is_known_special_role_reason(r)),
        Some(ApfsCapabilityDecision::ReadOnlyFeature) => reasons.iter().all(|r| r == REASON_READONLY_FEATURES),
        _ => false,
    }
}

pub fn allows_mount(volume: &VolumeInfo, explicit_read_only_inspection: bool) -> bool {
    !volume.is_encrypted
        && volume.supports_explorer_mount
        && if explicit_read_only_inspection { allows_read_only_inspection(volume) } else { allows_ordinary_mount(volume) }
}

pub fn refusal(volume: &VolumeInfo, requested_mode: Option<MountAccessMode>) -> String {
    let mode = if requested_mode == Some(MountAccessMode::ReadWrite) {
        "read/write mount refused by catalog mount policy; protected/special roles cannot be made writable. "
    } else {
        "automatic mount or inspection refused by catalog mount policy. "
    };
    let decision = volume.catalog_decision.map(|d| d.name()).unwrap_or("missing");
    let reasons = volume.catalog_reasons.as_deref().unwrap_or(&[]).join(", ");
    let tail = if allows_read_only_inspection(volume) {
        "Use an explicit read-only mount request for this exact volume to inspect it."
    } else {
        "The catalog does not prove this volume readable, or Explorer mounting is unavailable."
    };
    format!("Volume '{}': {mode}Catalog: {decision} ({reasons}). {tail}", volume.volume_name)
}

fn is_legacy(decision: Option<ApfsCapabilityDecision>, reasons: Option<&[String]>, auto: Option<bool>) -> bool {
    decision.is_none() && reasons.is_none() && auto.is_none()
}

fn is_known_special_role_reason(reason: &str) -> bool {
    matches!(
        reason,
        "special-role:system"
            | "special-role:recovery"
            | "special-role:vm"
            | "special-role:preboot"
            | "special-role:installer"
            | "special-role:baseband"
            | "special-role:ts"
            | "special-role:update"
            | "special-role:xart"
            | "special-role:hardware"
            | "special-role:backup"
            | "special-role:enterprise"
            | "special-role:prelogin"
            | "special-role:image"
    )
}
