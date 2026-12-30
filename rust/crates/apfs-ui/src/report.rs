//! The text for a problem report. It is made of what is allowed in it and of nothing else: numbers,
//! known words and codes. Names, ids, places of files and messages that could hold them stay out.

use apfs_ipc::drives::Drive;
use apfs_ipc::messages::{MountedVolumeDisplay, StatusChangedPayload};
use apfs_model::models::{MountAccessMode, VolumeInfo};
use apfs_model::net::eq_ignore_case;
use apfs_service::drives::{count, size};

use crate::view;

/// Parts of messages of our own. Of a message only these are repeated, never the message itself.
const PHRASES: &[&str] = &[
    "still present after unmount", "still present after eject", "NamespaceStillPresent", "MountPointStillVisible", "quarantined", "StartupExit",
    "unsafe-ownership", "OwnerExitedWithMountNamespace", "OwnerTerminalProofUnproven", "ContainerMemberDetachUnproven", "SharingViolation",
    "CatalogDeviceOpenFailed", "CatalogDeviceGeometryFailed", "CatalogNoApfsStores", "CatalogDeviceEmpty", "PhysicalWritePermission",
    "NativeWriteValidation", "ReadOnlyFallback", "WriteGateBlocked", "FsHostUnexpectedExit", "is reconnecting after sleep", "Mount failed for",
    "with diagnostic", "Stale unmount failed", "is safely ejected", "were not proven durable", "write incompatibilities", "unsupported write features",
    "Native write is safety-blocked", "Native write is degraded", "Recovery is active", "Recovery marker is active", "shutdown drain is active",
    "after a failed startup", "after an unsafe host stop",
];

const HIDDEN: &str = "a message that is left out here, because it could hold names";

/// A code such as `RecoveryRequired` or `unknown-features`. Sentences and ids are none.
fn code(text: &str) -> Option<&str> {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let is_id = text.len() >= 32 && text.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    (!text.is_empty() && text.len() <= 80 && text.split(":0x").all(|part| !part.is_empty() && part.chars().all(is_word)) && !is_id).then_some(text)
}

fn codes<'a>(texts: impl IntoIterator<Item = &'a String>) -> String {
    let texts: Vec<&str> = texts.into_iter().map(|text| text.trim()).filter(|text| !text.is_empty()).map(|text| code(text).unwrap_or(HIDDEN)).collect();
    if texts.is_empty() { "none".into() } else { texts.join(", ") }
}

fn message(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut known: Vec<String> = PHRASES.iter().filter(|phrase| lower.contains(&phrase.to_lowercase())).map(|phrase| format!("“{phrase}”")).collect();
    let number = lower.split("os error ").nth(1).map(|rest| rest.chars().take_while(char::is_ascii_digit).collect::<String>());
    known.extend(number.filter(|number| !number.is_empty()).map(|number| format!("Windows error {number}")));
    if known.is_empty() { HIDDEN.into() } else { known.join(", ") }
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// `volume` is what the drive list knows: format, used space and limit.
fn describe(out: &mut Vec<String>, number: usize, listed: Option<&apfs_ipc::drives::Volume>, v: Option<&VolumeInfo>, m: Option<&MountedVolumeDisplay>) {
    let mut facts = Vec::new();
    if let Some(volume) = listed {
        facts.push(format!("{} used", size(volume.used)));
        facts.extend((volume.limit > 0).then(|| format!("limit {}", size(volume.limit))));
        facts.extend(volume.is_case_sensitive.then(|| "case-sensitive".into()));
        facts.extend(volume.is_system.then(|| "made by macOS".into()));
    }
    if listed.is_some_and(|l| l.is_encrypted) || v.is_some_and(|v| v.is_encrypted) {
        facts.push("encrypted".into());
    }
    let mounted = match m {
        None => "not mounted",
        Some(m) if m.access_mode == MountAccessMode::ReadWrite => "mounted read/write",
        Some(m) if m.read_only_by_choice => "mounted read-only by choice",
        Some(_) => "mounted read-only",
    };
    facts.push(mounted.into());
    out.push(format!("  - Volume {number}: {}", facts.join(", ")));
    if let Some(v) = v {
        let decision = v.catalog_decision.map_or("none", |decision| decision.name());
        out.push(format!("    - Can be written: {}, decision {decision}, reasons: {}", yes(v.supports_read_write), codes(v.catalog_reasons.iter().flatten())));
        out.push(format!("    - Unsupported features: {}, incompatibilities: {}", codes(v.write_unsupported_features.iter().flatten()), codes(v.write_incompatibilities.iter().flatten())));
        out.push(format!("    - Writing refused: {}", codes(v.native_write_admission_block_reason.iter().chain(&v.write_block_reason))));
    }
    if let Some(m) = m {
        out.push(format!(
            "    - Writing: {}, {} / {}, readiness {}, engine {}, validation {}, safety {}",
            if m.write_enabled { "on" } else { "off" }, code(&m.write_backend).unwrap_or("other"), m.commit_model, m.native_write_readiness,
            m.native_write_engine_state, m.native_write_validation_state, m.native_write_safety_state
        ));
        out.push(format!(
            "    - Ready: {}, recovery: {} ({}), not saved yet: {}, notes: {}",
            yes(m.mount_ready), yes(m.recovery_active), codes(m.recovery_reason.iter().chain(&m.last_recovery_action)),
            m.dirty_transaction_count, codes(m.native_write_diagnostics.iter().flatten().map(|d| &d.code))
        ));
    }
}

/// Facts for a problem report on GitHub, which everybody can read.
pub fn text(status: &StatusChangedPayload, drives: &[Drive], windows: &str) -> String {
    let mut out = vec![
        "**What I did, and what happened:**".to_string(), String::new(), String::new(), "**About APFS Access**".into(),
        format!("- Version {} on Windows {windows}, administrator: {}", env!("CARGO_PKG_VERSION"), yes(apfs_win::admin::is_administrator())),
        format!("- State: {}", status.state), String::new(), "**Drives**".into(),
    ];
    if drives.is_empty() {
        out.push("- none".into());
    }
    let devices = view::devices(status);
    for (index, drive) in drives.iter().enumerate() {
        let kind = if drive.is_image { "image file" } else if drive.is_external { "external" } else { "internal" };
        let map = if drive.map.is_empty() { "not divided" } else { &drive.map };
        out.push(format!("- Drive {}: {kind}, {}, {}, {map}", index + 1, drive.connection, size(drive.size)));
        out.extend(drive.protection.as_ref().map(|reason| format!("  - Not changed: {reason}")));
        if !drive.partitions.is_empty() {
            out.push(format!("  - Parts: {}", drive.partitions.iter().map(|p| format!("{} {}", p.kind, size(p.size))).collect::<Vec<_>>().join(", ")));
        }
        for c in &drive.containers {
            out.push(format!("  - Container: {}, {} free, {}", size(c.size), size(c.free), count(c.volumes.len() as u64, "volume")));
        }
        if let Some(job) = &drive.job {
            let problems = job.findings.iter().filter(|finding| finding.is_error).count() as u64 + job.more;
            let state = if job.is_running { "running" } else if job.success { "finished" } else { "not finished" };
            out.push(format!("  - Last work: {:?}, {state}, {}", job.kind, count(problems, "problem")));
        }
        let known: Vec<&VolumeInfo> = devices.iter().filter(|d| eq_ignore_case(&d.device.device_id, &drive.device)).flat_map(|d| &d.volumes).collect();
        let listed: Vec<_> = drive.containers.iter().flat_map(|c| &c.volumes).collect();
        let others = known.iter().filter(|v| !listed.iter().any(|l| l.id == v.volume_id)).map(|v| (None, v.volume_id.as_str()));
        for (number, (volume, id)) in listed.iter().map(|l| (Some(*l), l.id.as_str())).chain(others).enumerate() {
            describe(&mut out, number + 1, volume, known.iter().find(|v| v.volume_id == id).copied(), view::mount_of(status, id));
        }
    }
    for device in devices.iter().filter(|d| !drives.iter().any(|drive| eq_ignore_case(&drive.device, &d.device.device_id))) {
        out.push("- An encrypted image file".into());
        for (index, v) in device.volumes.iter().enumerate() {
            describe(&mut out, index + 1, None, Some(v), view::mount_of(status, &v.volume_id));
        }
    }
    out.extend([String::new(), "**Messages**".into()]);
    let mut messages: Vec<String> = status.last_error.iter().chain(&status.warnings).chain(&status.compatibility_warnings).map(|text| message(text)).collect();
    messages.sort();
    messages.dedup();
    if messages.is_empty() {
        messages.push("none".into());
    }
    out.extend(messages.into_iter().map(|text| format!("- {text}")));
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_private_is_in_a_report() {
        let volume = |name: &str| apfs_ipc::drives::Volume { id: format!("apfs-vol:{name}"), name: name.into(), used: 1 << 30, mount_point: Some("Q:\\".into()), ..Default::default() };
        let drive = Drive {
            id: r"\\.\PhysicalDrive7".into(), device: r"\\.\PhysicalDrive7".into(), name: "Annas Platte".into(), serial: "SECRET123".into(), size: 1 << 40,
            connection: "USB".into(), map: "GUID Partition Map".into(), is_external: true,
            partitions: vec![apfs_ipc::drives::Section { size: 1 << 30, kind: "Windows".into(), name: "Q: Familie".into(), ..Default::default() }],
            containers: vec![apfs_ipc::drives::Container { uuid: "0123456789abcdef0123456789abcdef".into(), size: 1 << 40, volumes: vec![volume("Steuern")], ..Default::default() }],
            job: Some(apfs_ipc::drives::Job { message: "Reading Brief.docx".into(), ..Default::default() }),
            ..Default::default()
        };
        let image = Drive { id: r"C:\Users\anna\Tagebuch.dmg".into(), device: r"C:\Users\anna\Tagebuch.dmg".into(), name: "Tagebuch.dmg".into(), is_image: true, connection: "Image file".into(), ..Default::default() };
        let mut state = view::tests::state_with(vec![drive, image]);
        let v = &mut state.status.connected_inventory.as_mut().unwrap()[0].volumes[0];
        v.write_unsupported_features = Some(vec!["sealed-volume".into(), "0f8fad5b-d9cb-469f-a165-70867728950e".into()]);
        v.catalog_reasons = Some(vec!["unknown-features:0x10".into()]);
        v.write_block_reason = Some("Volume 'Steuern' on SECRET123 is blocked".into());
        let m = &mut state.status.mounted_volumes.as_mut().unwrap()[0];
        (m.recovery_active, m.recovery_reason) = (true, Some("RecoveryRequired".into()));
        state.status.warnings = vec![r"Mount failed for 'Steuern': Access is denied. (os error 5) C:\Users\anna".into(), "Something about Anna".into()];
        state.status.last_error = Some(r"C:\Users\anna\x: SharingViolation".into());
        let report = text(&state.status, &state.drives, "10.0.26300");
        for private in ["anna", "steuern", "secret123", "familie", "tagebuch", "brief", "physicaldrive", "q:", "c:", "0123456789", "0f8fad5b", "apfs-vol"] {
            assert!(!report.to_lowercase().contains(private), "{private} is in\n{report}");
        }
        for useful in ["Windows 10.0.26300", "Drive 1: external, USB, 1.00 TB", "Volume 1: 1.0 GB used", "sealed-volume", "unknown-features:0x10", "RecoveryRequired", "Mount failed for", "Windows error 5", "SharingViolation", HIDDEN] {
            assert!(report.contains(useful), "{useful} is missing in\n{report}");
        }
    }
}
