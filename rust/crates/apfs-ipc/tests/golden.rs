//! What the 1.0.7 version recorded about the parts that stayed the same: `framing.tsv` (reads over raw
//! byte streams and the bound when sending), `auth.tsv` (the policy for the two ends of the pipe),
//! `projection.tsv` (what a status says about mounts), `misc.tsv` (pipe names) and `casing.tsv`.

use apfs_ipc::codec;
use apfs_ipc::for_tests;
use apfs_ipc::peer::MAXIMUM_FRAME_BYTES;
use apfs_ipc::projection;
use apfs_ipc::{auth, credential_transport};
use apfs_model::models::MountedVolumeState;
use apfs_model::naming::CamelCase;
use apfs_model::net::sha256_hex_lower;
use apfs_model::Error;
use serde::Serialize;
use std::path::PathBuf;

// ------------------------------------------------------------------ harness

fn golden(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('n') => out.push('\n'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn rows(name: &str) -> Vec<Vec<String>> {
    golden(name)
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|l| l.split('\t').map(unesc).collect())
        .collect()
}

fn short(s: String) -> String {
    if s.encode_utf16().count() > 512 {
        format!("#{}", sha256_hex_lower(&s))
    } else {
        s
    }
}

fn exception_name(e: &Error) -> &'static str {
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
        Error::ObjectDisposed(_) => "ObjectDisposedException",
        Error::KeyNotFound(_) => "KeyNotFoundException",
        Error::Overflow(_) => "OverflowException",
        Error::Timeout(_) => "TimeoutException",
    }
}

fn fail(e: &Error) -> String {
    format!("!{}: {}", exception_name(e), e.message())
}

struct Mismatches {
    name: &'static str,
    total: usize,
    failures: Vec<String>,
}

impl Mismatches {
    fn new(name: &'static str) -> Self {
        Mismatches { name, total: 0, failures: Vec::new() }
    }

    fn check(&mut self, context: impl FnOnce() -> String, expected: &str, actual: &str) {
        self.total += 1;
        if expected != actual {
            self.failures.push(format!("{}\n    expected: {expected}\n    actual:   {actual}", context()));
        }
    }

    fn finish(self) {
        if !self.failures.is_empty() {
            // GOLDEN_FAILURES_DIR=<folder> writes every difference to <folder>/<name>.txt.
            if let Some(dir) = std::env::var_os("GOLDEN_FAILURES_DIR") {
                let path = PathBuf::from(dir).join(format!("{}.txt", self.name));
                let _ = std::fs::write(path, self.failures.join("\n"));
            }
            let shown: Vec<&String> = self.failures.iter().take(25).collect();
            panic!(
                "{}: {} of {} golden cases differ:\n{}",
                self.name,
                self.failures.len(),
                self.total,
                shown.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("\n")
            );
        }
        assert!(self.total > 0, "{}: no golden cases", self.name);
        eprintln!("{}: {} golden cases match", self.name, self.total);
    }
}

/// `JsonSerializer.Serialize(value, pipe options)`.
fn pipe_json<T: Serialize>(value: &T) -> String {
    apfs_json::to_compact(&CamelCase(value)).expect("serialize")
}

// ------------------------------------------------------------------ framing

fn framing_input(spec: &str) -> Vec<u8> {
    if let Some(hex) = spec.strip_prefix("hex:") {
        return (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    }
    let parts: Vec<&str> = spec.split(':').collect();
    let length: usize = parts[1].parse().unwrap();
    let cr = parts.len() > 2 && parts[2] == "cr";
    let head = "{\"type\":\"Ping\",\"payload\":{\"d\":\"";
    let tail = "\"}}";
    let fill = length - head.len() - tail.len() - usize::from(cr);
    let line = format!("{head}{}{tail}{}", "x".repeat(fill), if cr { "\r" } else { "" });
    format!("{line}\n").into_bytes()
}

/// A Write half that records what was written (the 1.0.7 MemoryStream).
#[derive(Default)]
struct Sink(Vec<u8>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn framing_matches_csharp() {
    let mut m = Mismatches::new("framing");
    for row in rows("framing.tsv") {
        let (spec, expected) = (row[0].as_str(), &row[1]);
        if let Some(length) = spec.strip_prefix("send:") {
            let length: usize = length.parse().unwrap();
            #[derive(Serialize)]
            struct D {
                #[serde(rename = "D")]
                d: String,
            }
            let envelope = for_tests::create_v1("Ping", &D { d: "x".repeat(length) }).unwrap();
            let mut sink = Sink::default();
            let outcome = match for_tests::write_frame(&mut sink, &envelope) {
                Ok(()) => format!("sent:{}", sink.0.len()),
                Err(e) => format!("{} written={}", fail(&e), sink.0.len()),
            };
            m.check(|| spec.to_string(), expected, &outcome);
            continue;
        }
        let input = framing_input(spec);
        let mut reader = for_tests::FrameReader::new(&input[..]);
        let mut outcomes = Vec::new();
        for _ in 0..8 {
            match reader.read_message() {
                Ok(None) => {
                    outcomes.push("N".to_string());
                    break;
                }
                Ok(Some(message)) => outcomes.push(format!("M:{}", short(codec::serialize(&message)))),
                Err(e) => {
                    outcomes.push(fail(&e));
                    break;
                }
            }
        }
        m.check(|| spec.to_string(), expected, &outcomes.join(" | "));
    }
    assert_eq!(MAXIMUM_FRAME_BYTES, 1_048_576);
    m.finish();
}

// ------------------------------------------------------------------ endpoint authentication policy

fn identity(cell: &str) -> auth::PipeEndpointProcessIdentity {
    let parts: Vec<&str> = cell.splitn(5, '|').collect();
    auth::PipeEndpointProcessIdentity {
        process_id: parts[0].parse().unwrap(),
        user_sid: parts[1].to_string(),
        session_id: parts[2].parse().unwrap(),
        integrity_rid: parts[3].parse().unwrap(),
        image_path: parts[4].to_string(),
    }
}

/// The recorded policy had a service program with the tray and the command line as clients. Now
/// the tray program is the service and the command line its client; the rules are the same.
fn one_program(recorded: &str) -> String {
    let steps = [("Tray.exe", "Cli.exe"), ("\\tray\\", "\\cli\\"), ("Service.exe", "Tray.exe"), ("\\service\\", "\\tray\\")];
    steps.iter().fold(recorded.to_string(), |text, (old, new)| {
        let Some(at) = text.replace('/', "\\").to_ascii_lowercase().find(&old.to_ascii_lowercase()) else { return text };
        let is_upper = text[at..at + old.len()].ends_with(&old[old.len() - 4..].to_ascii_uppercase());
        let new = if is_upper { new.to_ascii_uppercase() } else { new.to_string() };
        format!("{}{new}{}", &text[..at], &text[at + old.len()..])
    })
}

#[test]
fn authentication_policy_matches_csharp() {
    let mut m = Mismatches::new("auth");
    for row in rows("auth.tsv") {
        let (direction, local, peer, expected) = (row[0].as_str(), identity(&one_program(&row[1])), identity(&one_program(&row[2])), &row[3]);
        let outcome = match direction {
            "service" => auth::validate_client_for_service(&local, &peer),
            "client" => auth::validate_service_for_client(&local, &peer),
            other => panic!("unknown direction {other}"),
        };
        let actual = outcome.map(|()| "ok".to_string()).unwrap_or_else(|e| fail(&e));
        m.check(|| format!("{direction} {} <- {}", row[1], row[2]), expected, &actual);
    }
    m.finish();
}

// ------------------------------------------------------------------ projection and misc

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

const GONE: [&str; 5] = ["snapshotInventorySupported", "snapshotMutationSupported", "snapshotRecoverySupported", "volumeVerificationSupported", "volumeVerificationScope"];

#[test]
fn projection_matches_csharp() {
    let mut m = Mismatches::new("projection");
    for row in rows("projection.tsv") {
        let mounts: Vec<MountedVolumeState> =
            apfs_json::from_str(&row[0], &apfs_json::ReadOptions::default()).expect("golden mounts");
        m.check(|| row[0].clone(), &without(&row[1], &GONE), &pipe_json(&projection::from_mounts(&mounts)));
    }
    m.finish();
}

#[test]
fn misc_matches_csharp() {
    let mut m = Mismatches::new("misc");
    for row in rows("misc.tsv") {
        match row[0].as_str() {
            "required" => {
                let actual = if auth::is_required(&row[1]) { "1" } else { "0" };
                m.check(|| format!("IsRequired {}", row[1]), &row[2], actual);
            }
            "unlock-pipe" => {
                let actual = credential_transport::pipe_name(&row[1]).unwrap_or_else(|e| fail(&e));
                m.check(|| format!("unlock pipe {}", row[1]), &row[2], &actual);
            }
            // Commands that are gone.
            "vmp" | "keys-pipe" => {}
            other => panic!("unknown misc row {other}"),
        }
    }
    m.finish();
}

// ------------------------------------------------------------------ casing

/// The operation fingerprint is made of lower case names; 1.0.7 recorded every character that has one.
/// (apfs-win checks upper case, and lists the letters that are newer than the recording.)
#[test]
fn lower_case_matches_csharp() {
    let mut m = Mismatches::new("casing");
    for row in rows("casing.tsv") {
        let from = char::from_u32(u32::from_str_radix(&row[0], 16).unwrap()).unwrap();
        m.check(|| format!("lower case of {from:?}"), &row[1], &format!("{:04X}", u32::from(apfs_win::ordinal::lower(from))));
    }
    m.check(|| "a letter without one".into(), "\u{130}", &apfs_win::ordinal::lower('\u{130}').to_string());
    m.finish();
}
