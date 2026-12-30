//! Shared by the golden parity tests: the TSV cell escaping and the mutation ops of
//! the 1.0.7 recorder (`Apply`, `Write`, `Navigate`), applied to an `apfs_json::Value` seed.
#![allow(dead_code)]

use apfs_json::Value;

pub const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/");

pub fn unesc(s: &str) -> String {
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

pub fn parse(text: &str) -> Value {
    apfs_json::parse(text, &apfs_json::ReadOptions::default()).expect("golden JSON")
}

pub fn write(out: &mut String, value: &Value, path: &str, dup_path: &str, dup_key: &str) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap()),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(out, item, &format!("{path}/{i}"), dup_path, dup_key);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, (key, member)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let name = serde_json::to_string(key).unwrap();
                if path == dup_path && key == dup_key {
                    out.push_str(&name);
                    out.push_str(":\"dup\",");
                }
                out.push_str(&name);
                out.push(':');
                write(out, member, &format!("{path}/{key}"), dup_path, dup_key);
            }
            out.push('}');
        }
    }
}

pub fn navigate<'a>(mut node: &'a mut Value, segments: &[&str]) -> &'a mut Value {
    for segment in segments {
        node = match node {
            Value::Object(members) => &mut members.iter_mut().find(|(k, _)| k == segment).expect("member").1,
            Value::Array(items) => &mut items[segment.parse::<usize>().unwrap()],
            _ => panic!("path through a scalar"),
        };
    }
    node
}

/// The 1.0.7 `Apply(root, path, op, literal)`.
pub fn apply(seed: &Value, path: &str, op: &str, literal: &str) -> String {
    if op == "none" {
        let mut out = String::new();
        write(&mut out, seed, "", "\u{0}", "");
        return out;
    }
    if path.is_empty() && op == "set" {
        return literal.to_string();
    }
    let mut root = seed.clone();
    let mut out = String::new();
    if op == "dupkey" {
        write(&mut out, &root, "", path, literal);
        return out;
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match op {
        "push" | "dup0" | "drop0" | "rev" | "addkey" => match (op, navigate(&mut root, &segments)) {
            ("push", Value::Array(a)) => a.push(parse(literal)),
            ("dup0", Value::Array(a)) => {
                let first = a[0].clone();
                a.insert(1, first);
            }
            ("drop0", Value::Array(a)) => {
                a.remove(0);
            }
            ("rev", Value::Array(a)) => a.reverse(),
            ("addkey", Value::Object(o)) => o.push((literal.to_string(), Value::String("x".into()))),
            other => panic!("inapplicable op {other:?}"),
        },
        "del" | "set" => {
            let (last, parents) = segments.split_last().unwrap();
            match navigate(&mut root, parents) {
                Value::Object(o) => {
                    let index = o.iter().position(|(k, _)| k == last).unwrap();
                    if op == "del" {
                        o.remove(index);
                    } else {
                        o[index].1 = parse(literal);
                    }
                }
                Value::Array(a) => {
                    let index: usize = last.parse().unwrap();
                    if op == "del" {
                        a.remove(index);
                    } else {
                        a[index] = parse(literal);
                    }
                }
                _ => panic!("parent is a scalar"),
            }
        }
        other => panic!("unknown op {other}"),
    }
    write(&mut out, &root, "", "\u{0}", "");
    out
}
