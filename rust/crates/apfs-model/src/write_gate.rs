//! Whether a volume may be written.

use crate::capabilities;
use crate::models::VolumeInfo;
use crate::net::{contains_ignore_case, eq_ignore_case, is_null_or_white_space, starts_with_ignore_case, trim};
use crate::options::ServiceHostOptions;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WriteGateDecision {
    #[serde(default)]
    pub allow_write: bool,
    #[serde(default, deserialize_with = "crate::wire::null_as_default")]
    pub gate_state: String,
    pub reason: Option<String>,
}

fn decision(allow: bool, state: &str, reason: Option<String>) -> WriteGateDecision {
    WriteGateDecision { allow_write: allow, gate_state: state.to_string(), reason }
}

pub fn evaluate_for_request(options: &ServiceHostOptions) -> WriteGateDecision {
    if !options.enable_native_write {
        return decision(false, "Disabled", Some("Native write feature flag is disabled.".into()));
    }
    let channel_enabled =
        eq_ignore_case(&options.write_rollout_channel, "Pilot") || eq_ignore_case(&options.write_rollout_channel, "Enabled");
    if !channel_enabled {
        return decision(
            false,
            "RolloutBlocked",
            Some(format!("Rollout channel '{}' does not allow write mounts.", options.write_rollout_channel)),
        );
    }
    decision(true, "Enabled", None)
}

pub const PHYSICAL_BACKUP_READ_ONLY: &str =
    "BackupPhysicalAcceptedRecoveryBridgeRequired: physical backup writes require a held-window accepted-recovery owner; read-only inspection remains available.";

pub fn evaluate_for_volume(options: &ServiceHostOptions, volume: &VolumeInfo) -> WriteGateDecision {
    let request = evaluate_for_request(options);
    if !request.allow_write {
        return request;
    }
    if !is_null_or_white_space(volume.native_write_admission_block_reason.as_deref()) {
        return decision(false, "NativeSourceAdmissionBlocked", volume.native_write_admission_block_reason.clone());
    }
    if !capabilities::allows_ordinary_mount(volume) {
        let decision_name = volume.catalog_decision.map(|d| d.name().to_string());
        let detail = match &volume.catalog_reasons {
            Some(r) if !r.is_empty() => r.join(", "),
            _ => decision_name.clone().unwrap_or_else(|| "incomplete catalog".to_string()),
        };
        return decision(
            false,
            "CatalogCapabilityBlocked",
            Some(format!(
                "Observer catalog decision '{}' disallows write ({detail}).",
                decision_name.unwrap_or_default()
            )),
        );
    }
    let pilot_channel = eq_ignore_case(&options.write_rollout_channel, "Pilot");
    if pilot_channel
        && !options.native_write_pilot_volume_allow_list.is_empty()
        && !is_pilot_allow_listed(&options.native_write_pilot_volume_allow_list, volume)
    {
        return decision(
            false,
            "PilotAllowListBlocked",
            Some(format!("Volume '{}' is not in Service.NativeWritePilotVolumeAllowList.", volume.volume_name)),
        );
    }
    if volume.is_encrypted {
        return decision(
            false,
            "EncryptedUnsupported",
            Some("Encrypted APFS write support is not available in this release.".into()),
        );
    }
    let issues = match &volume.write_unsupported_features {
        Some(f) if !f.is_empty() => Some(f),
        _ => volume.write_incompatibilities.as_ref(),
    };
    if !options.allow_write_on_unsupported_features {
        if let Some(issues) = issues.filter(|i| !i.is_empty()) {
            let reason = issues.join(" ");
            return decision(
                false,
                "VolumeIncompatibility",
                Some(if is_null_or_white_space(Some(&reason)) {
                    "Volume has unsupported APFS feature flags for writable mode.".into()
                } else {
                    reason
                }),
            );
        }
    }
    let raw = is_raw_physical_device(Some(&volume.device_id));
    if !options.native_write_allow_raw_physical_devices && raw {
        return decision(
            false,
            "RawPhysicalWriteBlocked",
            Some("Raw physical APFS write is disabled in service configuration.".into()),
        );
    }
    if raw
        && !options.native_write_hardware_pilot_device_allow_list.is_empty()
        && !is_hardware_pilot_allow_listed(&options.native_write_hardware_pilot_device_allow_list, &volume.device_id)
    {
        return decision(
            false,
            "HardwarePilotAllowListBlocked",
            Some(format!("Device '{}' is not in Service.NativeWriteHardwarePilotDeviceAllowList.", volume.device_id)),
        );
    }
    if raw && eq_ignore_case(&options.native_write_promotion_policy, "ScaffoldOnly") {
        return decision(
            false,
            "PromotionPolicyBlocked",
            Some(
                "Native write promotion policy is ScaffoldOnly; physical-device write is blocked until pilot validation."
                    .into(),
            ),
        );
    }
    // Promotion evidence thresholds are enforced by the native backend using persisted
    // validation evidence; service-level pre-gates only enforce static constraints.
    if volume.supports_native_write {
        return decision(true, "Enabled", None);
    }
    if !options.allow_write_on_unsupported_features {
        let reason = match &volume.write_block_reason {
            Some(r) if !is_null_or_white_space(Some(r)) => r.clone(),
            _ => "Volume capability does not allow native write in this build.".into(),
        };
        return decision(false, "VolumeCapability", Some(reason));
    }
    decision(
        true,
        "Override",
        Some("Write override is enabled for an unsupported volume; use only for testing.".into()),
    )
}

fn is_pilot_allow_listed(allow_list: &[String], volume: &VolumeInfo) -> bool {
    for entry in allow_list {
        if is_null_or_white_space(Some(entry)) {
            continue;
        }
        let token = trim(entry);
        if eq_ignore_case(token, &volume.volume_id) || eq_ignore_case(token, &volume.volume_name) {
            return true;
        }
        if let Some(path) = &volume.native_volume_path {
            if !is_null_or_white_space(Some(path)) && contains_ignore_case(path, token) {
                return true;
            }
        }
    }
    false
}

fn is_hardware_pilot_allow_listed(allow_list: &[String], device_id: &str) -> bool {
    allow_list.iter().any(|entry| {
        !is_null_or_white_space(Some(entry))
            && eq_ignore_case(&normalize_raw_device_spelling(trim(entry)), &normalize_raw_device_spelling(device_id))
    })
}

pub(crate) fn is_raw_physical_device(device_id: Option<&str>) -> bool {
    match device_id {
        Some(d) if !is_null_or_white_space(Some(d)) => {
            starts_with_ignore_case(d, r"\\.\PhysicalDrive") || starts_with_ignore_case(d, r"\\?\PhysicalDrive")
        }
        _ => false,
    }
}

fn normalize_raw_device_spelling(device_id: &str) -> String {
    match device_id.strip_prefix(r"\\?\") {
        Some(rest) => format!(r"\\.\{rest}"),
        None => device_id.to_string(),
    }
}
