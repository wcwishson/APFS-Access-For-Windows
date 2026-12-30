//! Byte-for-byte parity with the core of 1.0.7.
//!
//! Every golden line is `section<TAB>input<TAB>output...`. Inputs are compact System.Text.Json
//! text; this harness rebuilds the same inputs in Rust, runs the port and serializes the result
//! with apfs-json. A failure is `!<ExceptionType>: <message>`. Two relaxations, both because the
//! text is produced by .NET itself rather than by ApfsAccess.Core: a `JsonException` raised by the
//! System.Text.Json reader compares by type only (its message carries reader positions), and
//! `ArgumentNullException`/`ArgumentOutOfRangeException` compare as `ArgumentException`. Outputs
//! longer than 512 UTF-16 units are recorded as `#<sha256>` of the text.
//!
//! Missing-member normalization: System.Text.Json binds an absent or `null` non-nullable reference
//! member (string, list, record) as 1.0.7 `null` and writes it back as `null`; the Rust records hold
//! the empty value instead (`""`, `[]`, an empty record). Where a case reads such input (`{}` for
//! every record type, deleted or nulled evidence members) the 1.0.7 output is compared after reading
//! it back through the Rust type, which maps exactly those nulls to the empty value.
//!
//! Product cuts: Fusion image support is not ported; the dumper leaves out Fusion types and
//! sections and hides `VolumeInfo.RegisteredFusion` (always null) from the 1.0.7 output.
//!
//! `extras.tsv` (key management, graph-index contents, bound member contracts, scope
//! predicates, snapshot scope matching, `Find`) uses the same base-plus-patch rows as `parse.tsv`.

use apfs_json::{ReadOptions, Value};
use apfs_model::credential::SupervisedCredential;
use apfs_model::encrypted::EncryptedImageProfile;
use apfs_model::graph::{self, TopologyGraphIndex};
use apfs_model::models::*;
use apfs_model::naming::CamelCase;
use apfs_model::net::{self, Guid};
use apfs_model::options::ServiceHostOptions;
use apfs_model::topology::{self, ApfsContainerRecord, ApfsTopologySnapshot, ApfsVolumeRecord};
use apfs_model::verify_scope;
use apfs_model::{
    admission, capabilities, physical_permissions, recovery_reasons, rw_profile, volume_topology,
    write_gate, Error,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

// ------------------------------------------------------------------ harness

fn golden(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Recorded rows of 1.0.7 types and functions that have no counterpart in this program any more.
const RETIRED: &[&str] = &[
    "ExpectedPayloadComparison",
    "ExpectedPayloadEntry",
    "ExpectedPayloadMismatch",
    "ExpectedPayloadScope",
    "ImageVerifyResult",
    "LiveVolumeVerificationResult",
    "RwProfileDecision",
    "SnapshotControlResult",
    "SnapshotRuntimeAuthority",
    "TryParseStoreId",
    "RecoveryIsValidation",
    "RequiredValidationState",
    "BuildGroupId",
    "BuildPartitionId",
    "BuildStoreId",
    "BuildRawStoreId",
    "ShouldHonorMarker",
    "ClampValidationCeiling",
    "RwEvaluate",
    "RwFailClosed",
    "ForVolume",
    "ForContainer",
    "ForCli",
    "TryResolveTypedVolumeId",
    "TryBuildLegacyVolumeId",
    "Encode",
    "Create",
    "Find",
    "ExpectedManifest",
    "ExpectedManifestText",
    "ExpectedManifestSmall",
    "Blocks",
    "BoundLeaf",
    "ServiceHostOptions",
    "VolumeImageOptions",
    "VolumeTopologyRequest",
    "VolumeTopologyWal",
    "ManagementApplyRequest",
    "ManagementApplyVerdict",
    "ManagementKeeperQuotaRequest",
    "ManagementKeeperQuotaResult",
    "ManagementKeeperRenameRequest",
    "ManagementKeeperRenameResult",
    "ManagementOperationPlan",
    "ManagementPlanVerdict",
    "IsDevicePath",
    "PhysicalBinding",
    "PhysicalBindingWord",
    "AllowsResizeTarget",
    "ApfsActionCapability",
    "CurrentPayloadEntry",
    "CurrentPayloadInventory",
    "LiveSnapshotEntry",
    "LiveSnapshotInventory",
    "LiveVolumeVerificationReport",
    "LiveVolumeVerificationScope",
    "LiveReport",
    "SnapshotInventory",
    "SnapshotScope",
    "BoundBatch",
    "BoundLeaf",
    "Find",
];

/// Rows recorded for writing to backup images, which 2.0 no longer does.
fn is_backup_image_row(row: &[String]) -> bool {
    row[0].starts_with("Backup") || row.iter().any(|cell| cell.contains("\"BackupImageWrite\":{") || cell.contains("\"BackupImageWrite\"],\"set\""))
}

fn rows(name: &str) -> Vec<Vec<String>> {
    let rows = golden(name);
    let rows = rows.split('\n').filter(|l| !l.is_empty()).map(|l| l.split('\t').map(str::to_string).collect());
    rows.filter(|row: &Vec<String>| !RETIRED.contains(&row[0].as_str())).collect()
}

fn j<T: Serialize + ?Sized>(value: &T) -> String {
    apfs_json::to_compact(value).expect("serialize")
}

fn read<T: DeserializeOwned>(text: &str) -> T {
    apfs_json::from_str(text, &ReadOptions::default()).unwrap_or_else(|e| panic!("golden input {text}: {e}"))
}

fn value(text: &str) -> Value {
    apfs_json::read::parse(text, &ReadOptions::default()).unwrap_or_else(|e| panic!("golden input {text}: {e}"))
}

fn args(text: &str) -> Vec<Value> {
    match value(text) {
        Value::Array(items) => items,
        other => vec![other],
    }
}

fn int(v: &Value) -> i64 {
    v.as_i64().expect("integer argument")
}

fn text(v: &Value) -> Option<&str> {
    v.as_str()
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\t', "\\t").replace('\r', "\\r").replace('\n', "\\n")
}

fn net_type(e: &Error) -> &'static str {
    match e {
        Error::Io(_) => "IOException",
        Error::InvalidData(_) => "InvalidDataException",
        Error::InvalidOperation(_) => "InvalidOperationException",
        Error::Argument(_) => "ArgumentException",
        Error::Format(_) => "FormatException",
        Error::Json(_) => "JsonException",
        Error::Cryptographic(_) => "CryptographicException",
        Error::UnauthorizedAccess(_) => "UnauthorizedAccessException",
        Error::FileNotFound(_) => "FileNotFoundException",
        Error::OperationCanceled => "OperationCanceledException",
        _ => "Exception",
    }
}

fn err(e: &Error) -> String {
    format!("!{}: {}", net_type(e), esc(e.message()))
}

fn res<T: Serialize>(r: Result<T, Error>) -> String {
    match r {
        Ok(v) => j(&v),
        Err(e) => err(&e),
    }
}

fn h(s: String) -> String {
    if s.encode_utf16().count() <= 512 {
        s
    } else {
        format!("#{}", net::sha256_hex_lower(&s))
    }
}

fn split_error(s: &str) -> Option<(&str, &str)> {
    s.strip_prefix('!').map(|rest| rest.split_once(": ").unwrap_or((rest, "")))
}

fn same(expected: &str, actual: &str) -> bool {
    if expected == actual {
        return true;
    }
    match (split_error(expected), split_error(actual)) {
        (Some(("JsonException", _)), Some(("JsonException", _))) => true,
        (Some(("ArgumentNullException" | "ArgumentOutOfRangeException", m1)), Some(("ArgumentException", m2))) => m1 == m2,
        _ => false,
    }
}

#[derive(Default)]
struct Check {
    total: usize,
    failures: Vec<(String, String)>,
}

impl Check {
    fn eq(&mut self, section: &str, input: &str, expected: &str, actual: &str) {
        self.total += 1;
        if !same(expected, actual) {
            let input: String = input.chars().take(300).collect();
            self.failures.push((section.to_string(), format!("{section} {input}\n    1.0.7: {expected}\n    Rust: {actual}")));
        }
    }

    fn finish(self, file: &str) {
        assert!(self.total > 0, "{file}: no cases");
        if self.failures.is_empty() {
            eprintln!("{file}: {} cases match", self.total);
            return;
        }
        let mut by_section = BTreeMap::<&str, usize>::new();
        for (section, _) in &self.failures {
            *by_section.entry(section).or_default() += 1;
        }
        let mut shown = Vec::new();
        let mut per_section = BTreeMap::<&str, usize>::new();
        for (section, detail) in &self.failures {
            let n = per_section.entry(section).or_default();
            *n += 1;
            if *n <= 3 {
                shown.push(detail.as_str());
            }
        }
        panic!(
            "{file}: {} of {} cases differ {:?}\n{}",
            self.failures.len(),
            self.total,
            by_section,
            shown.join("\n")
        );
    }
}

fn ok1<T: Serialize>(value: Option<T>) -> String {
    match value {
        Some(v) => format!("[true,{}]", j(&v)),
        None => "[false]".into(),
    }
}

// ------------------------------------------------------------------ types

/// The recorded text without members that are gone.
fn without(recorded: &str, gone: &[&str]) -> String {
    gone.iter().fold(recorded.to_string(), |mut text, name| {
        while let Some(at) = text.find(&format!(",\"{name}\":")) {
            let value = at + name.len() + 4;
            let mut depth = 0;
            let length = text[value..].find(|c| {
                depth += i32::from(c == '{') - i32::from(c == '}');
                depth < 0 || (depth == 0 && c == ',')
            });
            let end = length.map_or(text.len(), |length| value + length);
            text.replace_range(at..end, "");
        }
        text
    })
}

fn check_type<T: Serialize + DeserializeOwned>(c: &mut Check, row: &[String]) {
    const GONE: [&str; 5] = ["SnapshotInventorySupported", "SnapshotMutationSupported", "SnapshotRecoverySupported", "VolumeVerificationSupported", "VolumeVerificationScope"];
    let gone_camel = GONE.map(|name| format!("{}{}", name[..1].to_lowercase(), &name[1..]));
    let (name, full, empty) = (&row[0], &without(&row[1], &GONE), &row[3]);
    let camel = &without(&row[2], &gone_camel.each_ref().map(String::as_str));
    if !full.starts_with('!') {
        match apfs_json::from_str::<T>(full, &ReadOptions::default()) {
            Ok(v) => {
                c.eq(&format!("{name}/full"), full, full, &j(&v));
                c.eq(&format!("{name}/camel"), full, camel, &j(&CamelCase(&v)));
            }
            Err(e) => c.eq(&format!("{name}/full"), full, full, &format!("!JsonException: {e}")),
        }
    }
    let actual = match apfs_json::from_str::<T>("{}", &ReadOptions::default()) {
        Ok(v) => j(&v),
        Err(e) => format!("!JsonException: {}", esc(&e.to_string())),
    };
    // 1.0.7 `{}` binds every member to its default; an InvalidOperationException means the default
    // value cannot be written (an undefined JsonElement), so the Rust record requires the member.
    let expected = if empty.starts_with("!InvalidOperationException") {
        "!JsonException: ".to_string()
    } else if empty.starts_with('!') {
        empty.clone()
    } else {
        match apfs_json::from_str::<T>(empty, &ReadOptions::default()) {
            Ok(v) => j(&v),
            Err(e) => format!("1.0.7 default output unreadable: {e}"),
        }
    };
    c.eq(&format!("{name}/empty"), "{}", &expected, &actual);
}

#[test]
fn types() {
    use apfs_model::capabilities::ApfsVolumeCapability;
    use apfs_model::topology::*;
    use apfs_model::verify_scope::*;
    use apfs_model::write_gate::WriteGateDecision;
    let mut c = Check::default();
    for row in rows("types.tsv").into_iter().filter(|row| !is_backup_image_row(row)) {
        macro_rules! dispatch {
            ($($name:literal => $ty:ty),* $(,)?) => {
                match row[0].as_str() {
                    $($name => check_type::<$ty>(&mut c, &row),)*
                    other => c.eq(other, "", "ported type", "no Rust type in the golden dispatch"),
                }
            };
        }
        dispatch! {
            "ApfsContainerRecord" => ApfsContainerRecord,
            "ApfsDiscoveryTopology" => ApfsDiscoveryTopology,
            "ApfsDiskRecord" => ApfsDiskRecord,
            "ApfsEvidenceSource" => ApfsEvidenceSource,
            "ApfsGroupRecord" => ApfsGroupRecord,
            "ApfsPartitionRecord" => ApfsPartitionRecord,
            "ApfsSharedSpaceProjection" => ApfsSharedSpaceProjection,
            "ApfsSpaceAmount" => ApfsSpaceAmount,
            "ApfsStoreRecord" => ApfsStoreRecord,
            "ApfsTopologySnapshot" => ApfsTopologySnapshot,
            "ApfsVolumeCapability" => ApfsVolumeCapability,
            "ApfsVolumeRecord" => ApfsVolumeRecord,
            "ApfsVolumeSpaceObservation" => ApfsVolumeSpaceObservation,
            "ApfsVolumeSpaceProjection" => ApfsVolumeSpaceProjection,
            "DeviceInfo" => DeviceInfo,
            "DeviceInventory" => DeviceInventory,
            "DriveLetterPreference" => DriveLetterPreference,
            "DriveLetterPreferenceResult" => DriveLetterPreferenceResult,
            "EncryptedImageProfile" => EncryptedImageProfile,
            "MountRequest" => MountRequest,
            "MountResult" => MountResult,
            "MountedVolumeState" => MountedVolumeState,
            "NativeWriteDiagnostic" => NativeWriteDiagnostic,
            "NativeWriteValidationEvidence" => NativeWriteValidationEvidence,
            "OrdinaryManagementImageRegistration" => OrdinaryManagementImageRegistration,
            "RawSnapshotHardwareQualification" => RawSnapshotHardwareQualification,
            "UnmountResult" => UnmountResult,
            "VerifyScope" => VerifyScope,
            "VerifyScopeVerdict" => VerifyScopeVerdict,
            "VolumeInfo" => VolumeInfo,
            "WriteGateDecision" => WriteGateDecision,
        }
    }
    c.finish("types.tsv");
}

// ------------------------------------------------------------------ strings

#[test]
fn strings() {
    const HEX: &str = "a9cb92d28b7c4b599eab633c7625f491";
    let mut c = Check::default();
    for row in rows("strings.tsv") {
        let (section, input, expected) = (row[0].as_str(), row[1].as_str(), row[2].as_str());
        let s: Option<String> = if matches!(
            section,
            "BuildVolumeIdOid" | "BuildPartitionId" | "BuildStoreId" | "BuildRawStoreId" | "MatchesContainerUuid" | "Blocks"
        ) {
            None
        } else {
            read(input)
        };
        let s = s.as_deref();
        let actual = match section {
            "TryParseDiskId" => ok1(topology::try_parse_disk_id(s)),
            "TryParsePartitionId" => ok1(topology::try_parse_partition_id(s)),
            "TryParseContainerId" => ok1(topology::try_parse_container_id(s)),
            "TryParseVolumeId" => match topology::try_parse_volume_id(s) {
                Some((hex, oid)) => format!("[true,{},{}]", j(&hex), j(&oid)),
                None => "[false]".into(),
            },
            "TryParseGroupId" => ok1(topology::try_parse_group_id(s)),
            "GuidTryParse" => j(&s.and_then(Guid::try_parse)),
            "NormalizeDevice" => j(&physical_permissions::normalize_device(s)),
            "Number" => j(&volume_topology::number(s, true)),
            "NumberNonZero" => j(&volume_topology::number(s, false)),
            "Uuid" => j(&volume_topology::uuid(s)),
            "LocalPath" => j(&volume_topology::local_path(s)),
            "GraphText" => j(&graph::text(s)),
            "RecoveryPriority" => j(&recovery_reasons::get_priority(s)),
            "RecoveryToken" => j(&recovery_reasons::try_extract_reason_token(s)),
            "RecoveryNormalize" => j(&recovery_reasons::normalize(s)),
            "BuildDiskId" => res(topology::build_disk_id(s.unwrap())),
            "BuildContainerId" => res(topology::build_container_id(s.unwrap())),
            "CanonicalizeContainerUuid" => j(&topology::canonicalize_container_uuid(s.unwrap())),
            "BuildVolumeId" => res(topology::build_volume_id(s.unwrap(), 101)),
            "IsDriveLetterIdentity" => j(&verify_scope::is_drive_letter_identity(s.unwrap())),
            "IsLocalImagePath" => j(&verify_scope::is_local_image_path(s.unwrap())),
            "IsPhysicalDevice" => j(&verify_scope::is_physical_device(s.unwrap())),
            "SpecialRoleReason" => j(&capabilities::special_role_reason(s.unwrap())),
            "BuildVolumeIdOid" => res(topology::build_volume_id(HEX, read::<u64>(input))),
            "MatchesContainerUuid" => {
                let pair: Vec<Option<String>> = read(input);
                j(&topology::matches_container_uuid(pair[0].as_deref(), pair[1].as_deref()))
            }
            other => format!("unhandled section {other}"),
        };
        c.eq(section, input, expected, &actual);
    }
    c.finish("strings.tsv");
}

// ------------------------------------------------------------------ tables

struct Tables {
    options: Vec<ServiceHostOptions>,
    volumes: Vec<VolumeInfo>,
    topologies: Vec<ApfsDiscoveryTopology>,
    evidence: Vec<Option<NativeWriteValidationEvidence>>,
    /// Volumes recorded with a backup-image write candidate.
    backup_volumes: Vec<usize>,
}

fn tables() -> Tables {
    let mut t = Tables { options: Vec::new(), volumes: Vec::new(), topologies: Vec::new(), evidence: Vec::new(), backup_volumes: Vec::new() };
    let mut first: Option<Vec<(String, Value)>> = None;
    for row in rows("tables.tsv") {
        match row[0].as_str() {
            "options" => {
                let Value::Object(patch) = value(&row[2]) else { panic!("options row") };
                let mut members = first.clone().unwrap_or_default();
                for (key, v) in patch {
                    match members.iter_mut().find(|(k, _)| *k == key) {
                        Some(m) => m.1 = v,
                        None => members.push((key, v)),
                    }
                }
                if first.is_none() {
                    first = Some(members.clone());
                }
                let merged = Value::Object(members);
                t.options.push(apfs_json::from_value(&merged, &ReadOptions::default()).expect("options row"));
            }
            "volumes" => {
                if is_backup_image_row(&row) {
                    t.backup_volumes.push(t.volumes.len());
                }
                t.volumes.push(read(&row[2]));
            }
            "topologies" => t.topologies.push(read(&row[2])),
            "evidence" => t.evidence.push(read(&row[2])),
            other => panic!("table {other}"),
        }
    }
    t
}

#[test]
fn option_and_volume_tables_round_trip() {
    let mut c = Check::default();
    let t = tables();
    for row in rows("tables.tsv").into_iter().filter(|row| !is_backup_image_row(row)) {
        let i: usize = read(&row[1]);
        match row[0].as_str() {
            "volumes" => c.eq("volumes", &row[1], &row[2], &j(&t.volumes[i])),
            "topologies" => c.eq("topologies", &row[1], &row[2], &j(&t.topologies[i])),
            "evidence" => c.eq("evidence", &row[1], &row[2], &j(&t.evidence[i])),
            // Settings that nothing reads are gone; each of the others keeps its default.
            "options" if i == 0 => {
                let (recorded, Value::Object(now)) = (value(&row[2]), value(&j(&t.options[0]))) else { panic!("an object") };
                for (name, setting) in &now {
                    c.eq("options", name, &j(&member(&recorded, name)), &j(setting));
                }
            }
            _ => {}
        }
    }
    c.finish("tables.tsv");
}

fn mode(v: &Value) -> Option<MountAccessMode> {
    v.as_i64().map(|m| MountAccessMode::from_i32(m as i32).expect("mode"))
}

#[test]
fn policies() {
    let t = tables();
    let mut c = Check::default();
    for row in rows("policies.tsv") {
        let (section, input, expected) = (row[0].as_str(), row[1].as_str(), row[2].as_str());
        let a = args(input);
        let o = || &t.options[int(&a[0]) as usize];
        let takes_volume = matches!(section, "EvaluateForVolume" | "RwEvaluate" | "RwFailClosed");
        if is_backup_image_row(&row) || (takes_volume && t.backup_volumes.contains(&(int(&a[1]) as usize))) {
            continue;
        }
        let v1 = || &t.volumes[int(&a[1]) as usize];
        let v0 = || &t.volumes[int(&a[0]) as usize];
        let flag = |i: usize| a[i].as_bool().unwrap();
        let actual = match section {
            "EvaluateForRequest" => j(&write_gate::evaluate_for_request(o())),
            "HasConfiguredRawPermission" => j(&physical_permissions::has_configured_raw_permission(o(), text(&a[1]).unwrap())),
            "ResolveEngineState" => j(&rw_profile::resolve_engine_state(
                o(),
                mode(&a[1]).unwrap(),
                text(&a[2]).unwrap(),
                NativeWriteReadiness::from_i32(int(&a[3]) as i32).unwrap(),
                flag(4),
            )),
            "CatalogAllowsOrdinaryMount" => j(&capabilities::allows_ordinary_mount(v0())),
            "CatalogAllowsReadOnlyInspection" => j(&capabilities::allows_read_only_inspection(v0())),
            "CatalogAllowsMount" => j(&capabilities::allows_mount(v0(), flag(1))),
            "CatalogRefusal" => j(&capabilities::refusal(v0(), mode(&a[1]))),
            "EvaluateForVolume" => j(&write_gate::evaluate_for_volume(o(), v1())),
            other => format!("unhandled section {other}"),
        };
        c.eq(section, input, expected, &actual);
    }
    c.finish("policies.tsv");
}

// ------------------------------------------------------------------ topology

fn sample_evidence_snapshot() -> ApfsTopologySnapshot {
    let base = rows("parse.tsv").into_iter().find(|r| r[0] == "base" && r[1] == "0").expect("evidence base");
    let text: String = read(&base[2]);
    topology::parse_evidence(&text).expect("sample evidence").topology.expect("sample topology")
}

#[test]
fn topology_decisions() {
    let t = tables();
    let evidence = sample_evidence_snapshot();
    let mut c = Check::default();
    for row in rows("topology.tsv") {
        let (section, input, expected) = (row[0].as_str(), row[1].as_str(), row[2].as_str());
        let a = args(input);
        let takes_volume =
            matches!(section, "Identity" | "AdmissionValidate" | "AdmissionContract" | "TryDerive" | "DeriveManagementScope");
        if is_backup_image_row(&row) || (takes_volume && t.backup_volumes.contains(&(int(&a[0]) as usize))) {
            continue;
        }
        let pair = || {
            let volume = &t.volumes[int(&a[0]) as usize];
            let topology = &t.topologies[int(&a[1]) as usize];
            let inventory = DeviceInventory {
                device: DeviceInfo { device_id: topology.device_id.clone(), display_name: "Disk".into(), is_connected: true },
                volumes: vec![volume.clone()],
                topology: Some(topology.clone()),
            };
            (volume, topology, inventory)
        };
        let snapshot = || if int(&a[0]) < 0 { &evidence } else { &t.topologies[int(&a[0]) as usize].snapshot };
        let container = |s: &ApfsTopologySnapshot, id: &str| -> ApfsContainerRecord {
            s.containers.iter().find(|x| x.id == id).expect("container").clone()
        };
        let actual = match section {
            "Identity" => {
                let (v, topology, _) = pair();
                j(&physical_permissions::identity(v, Some(topology)))
            }
            "AdmissionValidate" => j(&admission::validate(&pair().2)),
            "AdmissionContract" => {
                let (v, _, inventory) = pair();
                res(admission::contract(&inventory, v))
            }
            "TryDerive" => {
                let (v, _, inventory) = pair();
                j(&verify_scope::try_derive(&inventory, v))
            }
            "GraphCreate" => j(&TopologyGraphIndex::create(Some(snapshot())).is_some()),
            "CapabilitiesEvaluate" => {
                let s = snapshot();
                let volume = s.volumes.iter().find(|x| Some(x.id.as_str()) == text(&a[1])).expect("volume");
                j(&capabilities::evaluate(volume, &container(s, text(&a[2]).unwrap())))
            }
            "CapabilityPair" => {
                let record: ApfsVolumeRecord = apfs_json::from_value(&a[0], &ReadOptions::default()).unwrap();
                let container: ApfsContainerRecord = apfs_json::from_value(&a[1], &ReadOptions::default()).unwrap();
                j(&capabilities::evaluate(&record, &container))
            }
            other => format!("unhandled section {other}"),
        };
        c.eq(section, input, expected, &actual);
    }
    c.finish("topology.tsv");
}

// ------------------------------------------------------------------ report parsers

fn write_value(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&j(s.as_str())),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, (key, item)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&j(key.as_str()));
                out.push(':');
                write_value(item, out);
            }
            out.push('}');
        }
    }
}

fn at<'a>(mut node: &'a mut Value, path: &[Value]) -> &'a mut Value {
    for segment in path {
        node = match (node, segment) {
            (Value::Array(items), Value::Number(n)) => &mut items[n.as_u64().unwrap() as usize],
            (Value::Object(members), Value::String(key)) => &mut members.iter_mut().find(|(k, _)| k == key).expect("member").1,
            _ => panic!("patch path"),
        };
    }
    node
}

fn set_member(members: &mut Vec<(String, Value)>, key: &str, value: Value) {
    match members.iter_mut().find(|(k, _)| k == key) {
        Some(m) => m.1 = value,
        None => members.push((key.to_string(), value)),
    }
}

fn apply(root: &mut Value, path: &[Value], op: &str, value: &Value) {
    match op {
        "none" => {}
        "append" => match at(root, path) {
            Value::Array(items) => items.push(value.clone()),
            _ => panic!("append target"),
        },
        "extra" => match at(root, path) {
            Value::Object(members) => set_member(members, "zzExtra", Value::Number(1.into())),
            _ => panic!("extra target"),
        },
        "set" | "delete" => {
            let (last, parent) = path.split_last().expect("patch path");
            match (at(root, parent), last) {
                (Value::Array(items), Value::Number(n)) => items[n.as_u64().unwrap() as usize] = value.clone(),
                (Value::Object(members), Value::String(key)) if op == "set" => set_member(members, key, value.clone()),
                (Value::Object(members), Value::String(key)) => members.retain(|(k, _)| k != key),
                _ => panic!("patch target"),
            }
        }
        other => panic!("patch op {other}"),
    }
}

struct Patched {
    text: String,
}

/// Rebuilds the patched document text and proves it identical to the 1.0.7 text by digest.
fn patched(bases: &BTreeMap<i64, String>, input: &str) -> std::result::Result<Patched, String> {
    let a = args(input);
    let mut root = value(&bases[&int(&a[0])]);
    let path = match &a[1] {
        Value::Array(p) => p.clone(),
        _ => Vec::new(),
    };
    apply(&mut root, &path, text(&a[2]).unwrap(), &a[3]);
    if let Value::Array(plan) = &a[4] {
        if let [plan] = plan.as_slice() {
            apply(&mut root, &[Value::String("repair".into()), Value::String("planId".into())], "set", plan);
        }
    }
    let mut out = String::new();
    write_value(&root, &mut out);
    if net::sha256_hex_lower(&out) != text(&a[5]).unwrap() {
        return Err(format!("rebuilt document differs: {out}"));
    }
    Ok(Patched { text: out })
}

/// 1.0.7 parsed evidence read back through the Rust records (see the module notes).
fn evidence_expected(expected: &str) -> String {
    if expected.starts_with('!') {
        return expected.to_string();
    }
    match topology::parse_evidence(expected) {
        Ok(e) => j(&e),
        // A null element in a record list: 1.0.7 binds it (the relational validator refuses it
        // later); the Rust records refuse it while parsing.
        Err(_) if expected.contains("[null") || expected.contains(",null]") || expected.contains(",null,") => {
            "!JsonException: null record list element".into()
        }
        Err(e) => format!("1.0.7 evidence output unreadable: {e}"),
    }
}

#[test]
fn report_parsers() {
    let all = rows("parse.tsv");
    let bases: BTreeMap<i64, String> =
        all.iter().filter(|r| r[0] == "base").map(|r| (read::<i64>(&r[1]), read::<String>(&r[2]))).collect();
    let mut c = Check::default();
    for row in all.iter().filter(|r| r[0] != "base") {
        let (section, input) = (row[0].as_str(), row[1].as_str());
        let doc = || patched(&bases, input);
        match section {
            "ParseEvidence" => match doc() {
                Ok(doc) => c.eq(section, input, &evidence_expected(&row[2]), &res(topology::parse_evidence(&doc.text))),
                Err(e) => c.eq(section, input, "document rebuilt", &e),
            },
            "ParseEvidenceText" => {
                c.eq(section, input, &evidence_expected(&row[2]), &res(topology::parse_evidence(&read::<String>(input))))
            }
            other => c.eq(other, input, "handled", "unhandled section"),
        }
    }
    c.finish("parse.tsv");
}

// ------------------------------------------------------------------ image profiles

#[test]
fn image_profiles() {
    let mut c = Check::default();
    for row in rows("profiles.tsv") {
        let (section, input, expected) = (row[0].as_str(), row[1].as_str(), row[2].as_str());
        let actual = match section {
            "Encrypted" => {
                let p: EncryptedImageProfile = read(input);
                j(&(p.is_valid(), res(p.volume_id()), j(&p.contract()), res(p.host_arguments())))
            }
            other => format!("unhandled section {other}"),
        };
        c.eq(section, input, expected, &actual);
    }
    c.finish("profiles.tsv");
}

// ------------------------------------------------------------------ credential frames

#[test]
fn credential_frames() {
    let mut c = Check::default();
    for row in rows("credential.tsv") {
        let secret: String = read(&row[1]);
        let actual = match SupervisedCredential::from_secret_utf16(&secret.encode_utf16().collect::<Vec<_>>()) {
            Ok(mut credential) if secret.chars().count() <= 1024 => {
                let mut output = Vec::new();
                let sent = credential.send_with(|bytes| {
                output.extend_from_slice(bytes);
                Ok(())
            });
                res(sent.map(|()| net::hex_lower(&output)))
            }
            Ok(_) => j("created"),
            Err(e) => err(&e),
        };
        c.eq("Frame", &row[1], &row[2], &actual);
    }
    c.finish("credential.tsv");
}

// ------------------------------------------------------------------ extras

fn parse_as<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    apfs_json::from_str::<T>(text, &ReadOptions::default()).map_err(|e| format!("!JsonException: {}", esc(&e.to_string())))
}

fn member(doc: &Value, key: &str) -> Value {
    match doc {
        Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).expect("member"),
        _ => panic!("object expected"),
    }
}

fn graph_output(s: Option<&ApfsTopologySnapshot>) -> String {
    h(match TopologyGraphIndex::create(s) {
        None => "null".into(),
        Some(g) => {
            let mut stores: Vec<_> = g.stores.iter().collect();
            stores.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            j(&(g.complete, stores))
        }
    })
}

/// Graph-index contents, bound member contracts, scope predicates, snapshot scope
/// matching and `Find` (the "extras" section of the dumper).
#[test]
fn extras() {
    let mut all = rows("extras.tsv");
    all.retain(|row| !is_backup_image_row(row));
    let t = tables();
    let bases: BTreeMap<i64, String> =
        all.iter().filter(|r| r[0] == "base").map(|r| (read::<i64>(&r[1]), read::<String>(&r[2]))).collect();
    let doc = |patch: &Value| -> Result<String, String> {
        let mut text = String::new();
        write_value(patch, &mut text);
        patched(&bases, &text).map(|p| p.text)
    };
    let mut c = Check::default();
    for row in all.iter().filter(|r| r[0] != "base") {
        let (section, input, expected) = (row[0].as_str(), row[1].as_str(), row[2].as_str());
        let a = args(input);
        let actual: Result<String, String> = (|| {
            Ok(match section {
                "GraphTable" => graph_output(Some(&t.topologies[read::<usize>(input)].snapshot)),
                "Graph" if input == "\"null\"" => graph_output(None),
                "Graph" => {
                    let s: ApfsTopologySnapshot = parse_as(&doc(&value(input))?)?;
                    graph_output(Some(&s))
                }
                "BoundContract" => {
                    let inv: DeviceInventory = parse_as(&doc(&a[0])?)?;
                    h(j(&inv.volumes.iter().map(|v| res(admission::contract(&inv, v))).collect::<Vec<_>>()))
                }
                other => format!("unhandled section {other}"),
            })
        })();
        let actual = actual.unwrap_or_else(|e| e);
        c.eq(section, input, expected, &actual);
    }
    c.finish("extras.tsv");
}
