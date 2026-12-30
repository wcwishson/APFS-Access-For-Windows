//! The settings of the service, bound from the "Service" configuration section; every member has its
//! 1.0.7 default when absent.

use crate::models::OrdinaryManagementImageRegistration;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ServiceHostOptions {
    pub backend_mode: String,
    pub native_fs_host_path: Option<String>,
    pub native_observer_path: Option<String>,
    /// Explicit management remains disabled until a durable, external root is configured.
    pub management_journal_root: Option<String>,
    pub ordinary_management_images: Vec<OrdinaryManagementImageRegistration>,
    pub native_device_candidates: Vec<String>,
    pub native_auto_discover_physical_drives: bool,
    pub auto_mount_enabled: bool,
    pub mount_letter_pool: Vec<String>,
    pub enable_native_write: bool,
    pub write_rollout_channel: String,
    pub write_safety_level: String,
    pub write_backend_mode: String,
    pub allow_write_on_unsupported_features: bool,
    pub write_commit_timeout_seconds: i32,
    pub native_write_max_dirty_transactions: i32,
    pub native_write_recovery_policy: String,
    pub native_write_allow_raw_physical_devices: bool,
    pub native_write_pilot_volume_allow_list: Vec<String>,
    pub native_write_integrity_check_on_mount: bool,
    pub native_write_crash_replay_mode: String,
    pub native_write_promotion_policy: String,
    pub native_write_hardware_pilot_device_allow_list: Vec<String>,
    pub skip_encrypted_volumes: bool,
    pub native_auto_remount_on_reconnect: bool,
    /// Remount read-write automatically after a clean device-loss downgrade (for example laptop
    /// sleep) once the same drive is present again.
    pub auto_recover_after_device_loss: bool,
    pub device_loss_recovery_settle_seconds: i32,
    /// After Windows wakes, missing drives are given this long to re-enumerate before they are
    /// treated as removed.
    pub wake_grace_seconds: i32,
    pub native_host_startup_timeout_seconds: i32,
    pub native_host_stop_timeout_seconds: i32,
    pub read_write_mode: String,
    pub poll_seconds: i32,
}

impl Default for ServiceHostOptions {
    fn default() -> Self {
        ServiceHostOptions {
            backend_mode: "Mock".into(),
            native_fs_host_path: None,
            native_observer_path: None,
            management_journal_root: None,
            ordinary_management_images: Vec::new(),
            native_device_candidates: Vec::new(),
            native_auto_discover_physical_drives: false,
            auto_mount_enabled: true,
            mount_letter_pool: ('D'..='Z').map(|c| c.to_string()).collect(),
            enable_native_write: false,
            write_rollout_channel: "Disabled".into(),
            write_safety_level: "Conservative".into(),
            write_backend_mode: "Disabled".into(),
            allow_write_on_unsupported_features: false,
            write_commit_timeout_seconds: 15,
            native_write_max_dirty_transactions: 4096,
            native_write_recovery_policy: "FailClosed".into(),
            native_write_allow_raw_physical_devices: false,
            native_write_pilot_volume_allow_list: Vec::new(),
            native_write_integrity_check_on_mount: true,
            native_write_crash_replay_mode: "FailClosed".into(),
            native_write_promotion_policy: "ScaffoldOnly".into(),
            native_write_hardware_pilot_device_allow_list: Vec::new(),
            skip_encrypted_volumes: true,
            native_auto_remount_on_reconnect: true,
            auto_recover_after_device_loss: true,
            device_loss_recovery_settle_seconds: 6,
            wake_grace_seconds: 30,
            native_host_startup_timeout_seconds: 8,
            native_host_stop_timeout_seconds: 30,
            read_write_mode: "RwWithRoFallback".into(),
            poll_seconds: 2,
        }
    }
}

impl ServiceHostOptions {
    /// `WithPhysicalWritePermission` (internal in 1.0.7): a copy that admits exactly one raw device.
    pub(crate) fn with_physical_write_permission(&self, device_id: &str) -> ServiceHostOptions {
        let mut copy = self.clone();
        copy.native_write_allow_raw_physical_devices = true;
        copy.native_write_hardware_pilot_device_allow_list = vec![device_id.to_string()];
        copy
    }
}
