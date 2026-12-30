//! Parity of `native_apfs_observer::parse_and_validate_evidence` and `resolve_catalog_attachments`
//! with the 1.0.7 `NativeApfsObserver`, over the mutation corpus recorded from it
//! (`observer-seeds.tsv`, `observer.tsv`).
//!
//! Every row must agree on accept/refuse. Messages must be identical except:
//! - text System.Text.Json itself generates inside the malformed-evidence wrapper (positions, type
//!   names): Rust must refuse with the same wrapper;
//! - a null where the Rust model has none (an array element, or a record inside `sharedSpace`):
//!   1.0.7 refuses it in a later relational or metadata check, Rust while parsing (see the module
//!   notes in `native_apfs_observer`). Both refuse; accept/refuse parity is still checked.

use apfs_backend::error::ErrorKind;
use apfs_backend::native_apfs_observer::{parse_and_validate_evidence, resolve_catalog_attachments, CatalogAttachment};
use apfs_json::Value;

mod golden_common;
use golden_common::{apply, parse, unesc, GOLDEN};

const MALFORMED: &str = "!InvalidOperationException: ApfsObserver.exe emitted malformed evidence JSON: ";

fn attachment(a: &Option<CatalogAttachment>) -> String {
    let Some(a) = a else {
        return "-".into();
    };
    let space = match &a.space {
        None => "-".to_string(),
        Some(s) => format!(
            "{}|{}|{}|{}|{}|{}",
            s.container_id, s.checkpoint_xid, s.container_total.blocks, s.container_free.blocks, s.volume.volume_id, s.volume.available.blocks
        ),
    };
    format!(
        "{},{},{},{:?},{},{},{}",
        a.volume_object_id,
        a.container_uuid_hex.as_deref().unwrap_or(""),
        a.catalog_volume_id,
        a.decision,
        a.reasons.join("+"),
        if a.auto_mount_allowed { "auto" } else { "manual" },
        space
    )
}

fn observe(json: &str) -> String {
    match parse_and_validate_evidence(json) {
        Err(e) if e.kind() == ErrorKind::InvalidOperation => format!("!InvalidOperationException: {}", e.message()),
        Err(e) => format!("!{:?}: {}", e.kind(), e.message()),
        Ok(evidence) => {
            let topology = evidence.topology.as_ref().unwrap();
            let names: Vec<String> = topology.volumes.iter().map(|v| v.name.clone()).collect();
            let calls = [
                resolve_catalog_attachments(&names, Some(topology), true),
                resolve_catalog_attachments(&names, Some(topology), false),
                resolve_catalog_attachments(&names[..1], Some(topology), true),
            ];
            let calls: Vec<String> = calls.iter().map(|c| c.iter().map(attachment).collect::<Vec<_>>().join(";")).collect();
            format!("ok\t{}", calls.join(" / "))
        }
    }
}

fn has_null_array_element(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(|i| matches!(i, Value::Null) || has_null_array_element(i)),
        Value::Object(members) => members.iter().any(|(_, m)| has_null_array_element(m)),
        _ => false,
    }
}

/// Text System.Text.Json generated (positions, CLR type names), not the validator.
fn is_stj_text(message: &str) -> bool {
    message.contains("LineNumber:")
        || message.contains("Path: $")
        || message.starts_with("JSON deserialization for type '")
        || message.starts_with("The JSON value could not be converted")
        || (message.starts_with("The JSON property '") && message.contains("could not be mapped to any .NET member"))
}

#[test]
fn observer_evidence_validation_matches_csharp() {
    let seeds: std::collections::HashMap<String, Value> = std::fs::read_to_string(format!("{GOLDEN}observer-seeds.tsv"))
        .unwrap()
        .lines()
        .map(|line| {
            let (name, json) = line.split_once('\t').unwrap();
            (name.to_string(), parse(&unesc(json)))
        })
        .collect();
    let corpus = std::fs::read_to_string(format!("{GOLDEN}observer.tsv")).unwrap();
    let (mut rows, mut stj, mut null_elements) = (0, 0, 0);
    let mut mismatches = Vec::new();
    for line in corpus.lines() {
        let cells: Vec<&str> = line.splitn(5, '\t').collect();
        let [seed, path, op, literal, expected] = cells[..] else { panic!("bad row {line}") };
        let literal = unesc(literal);
        let expected = unesc(expected);
        let text = apply(&seeds[seed], path, op, &literal);
        let actual = observe(&text);
        rows += 1;
        if actual == expected {
            continue;
        }
        if let (Some(e), Some(a)) = (expected.strip_prefix(MALFORMED), actual.strip_prefix(MALFORMED)) {
            if is_stj_text(e) {
                stj += 1;
                continue;
            }
            mismatches.push(format!("{seed} {path} {op} {literal}\n  1.0.7: {e}\n  Rust: {a}"));
            continue;
        }
        if expected.starts_with("!InvalidOperationException: ")
            && actual.starts_with(MALFORMED)
            && ((op == "set" && literal == "null")
                || apfs_json::parse(&text, &apfs_json::ReadOptions::default()).is_ok_and(|v| has_null_array_element(&v)))
        {
            null_elements += 1;
            continue;
        }
        mismatches.push(format!("{seed} {path} {op} {literal}\n  1.0.7: {expected}\n  Rust: {actual}"));
    }
    println!("{rows} rows; STJ-text refusals {stj}; null refusals {null_elements}; mismatches {}", mismatches.len());
    for m in mismatches.iter().take(40) {
        println!("{m}");
    }
    assert!(rows > 13_000);
    assert!(mismatches.is_empty(), "{} mismatches", mismatches.len());
}
