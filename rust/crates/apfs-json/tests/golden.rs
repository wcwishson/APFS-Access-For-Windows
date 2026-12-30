//! Byte-for-byte comparison with output captured from System.Text.Json (.NET 9, Windows).
//! Regenerate with the GoldenDump program described in tests/golden/README.md.

use apfs_json::{
    datetime::DateTimeKind, from_str, parse, to_compact, to_indented, Duplicates, NetDateTime, NetDateTimeOffset,
    ReadOptions,
};
use serde::{Deserialize, Serialize};

fn golden(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn strings_escape_like_javascript_encoder_default() {
    let strings = [
        "plain",
        "quote\"q",
        "back\\slash",
        "html <>&'+`",
        "ctrl \u{1}\u{1f}\u{7f}",
        "ws \n\r\t\u{8}\u{c}",
        "unicode \u{e9} \u{fc} \u{4e2d}",
        "astral \u{1F600}",
        "slash /",
        "tilde ~ del",
        "",
    ];
    assert_eq!(to_compact(&strings).unwrap(), golden("strings.json"));
}

#[test]
#[allow(clippy::approx_constant)] // 3.14159 is a formatting vector, not an approximation of PI.
fn doubles_use_dotnet_shortest_round_trip_text() {
    let doubles: [f64; 20] = [
        0.1,
        1.0,
        -0.0,
        0.0,
        1e15,
        1e14,
        123456789012345680000.0,
        1e-5,
        0.0001,
        1.5e-7,
        f64::MAX,
        5e-324,
        3.14159,
        100.5,
        1e21,
        0.30000000000000004,
        -2.5,
        12345.678,
        1e-300,
        5e-324 * 3.0,
    ];
    assert_eq!(to_compact(&doubles).unwrap(), golden("doubles.json"));
}

#[test]
fn singles_use_dotnet_shortest_round_trip_text() {
    let singles: [f32; 6] = [0.1, 3.4e38, 1.0, 1e-7, 16777216.0, 123.456];
    assert_eq!(to_compact(&singles).unwrap(), golden("singles.json"));
}

#[derive(Serialize)]
#[serde(untagged)]
enum AnyDate {
    Date(NetDateTime),
    Offset(NetDateTimeOffset),
}

fn golden_dates() -> Vec<AnyDate> {
    golden("dates-ticks.txt")
        .lines()
        .map(|line| {
            let (ticks, rest) = line.split_once(' ').unwrap();
            let ticks: i64 = ticks.parse().unwrap();
            match rest {
                "Utc" => AnyDate::Date(NetDateTime { ticks, kind: DateTimeKind::Utc }),
                "Unspecified" => AnyDate::Date(NetDateTime { ticks, kind: DateTimeKind::Unspecified }),
                minutes => AnyDate::Offset(NetDateTimeOffset { clock_ticks: ticks, offset_minutes: minutes.parse().unwrap() }),
            }
        })
        .collect()
}

#[test]
fn dates_match_round_trip_format_with_trimmed_fraction() {
    assert_eq!(to_compact(&golden_dates()).unwrap(), golden("dates.json"));
}

#[test]
fn dates_parse_back_to_the_same_ticks() {
    let texts: Vec<String> = serde_json::from_str(&golden("dates.json")).unwrap();
    for (text, expected) in texts.iter().zip(golden_dates()) {
        match expected {
            AnyDate::Date(d) => assert_eq!(NetDateTime::parse(text), Some(d), "{text}"),
            AnyDate::Offset(o) => assert_eq!(NetDateTimeOffset::parse(text), Some(o), "{text}"),
        }
    }
    assert_eq!(NetDateTime::parse("2026-02-30T00:00:00Z"), None);
    assert_eq!(NetDateTime::parse("2026-02-10T24:00:00Z"), None);
    assert_eq!(NetDateTime::parse("2026-02-10T09:00:00.12345678Z").unwrap().ticks % 10_000_000, 1_234_567);
}

#[derive(Serialize)]
struct X {
    x: i32,
}

#[derive(Serialize)]
struct Empty {}

#[derive(Serialize)]
#[serde(untagged)]
enum Element {
    Object(X),
    Ints(Vec<i32>),
    Nested(Vec<Vec<i32>>),
}

#[derive(Serialize)]
struct Nested {
    a: i32,
    b: Vec<i32>,
    c: Empty,
    d: Vec<i32>,
    e: Vec<Element>,
    f: Option<String>,
    g: bool,
    h: &'static str,
    i: i64,
    j: u64,
}

fn nested() -> Nested {
    Nested {
        a: 1,
        b: vec![],
        c: Empty {},
        d: vec![1, 2],
        e: vec![Element::Object(X { x: 1 }), Element::Ints(vec![]), Element::Nested(vec![vec![]])],
        f: None,
        g: true,
        h: "text <x>",
        i: i64::MIN,
        j: u64::MAX,
    }
}

#[test]
fn nested_layouts_match() {
    assert_eq!(to_compact(&nested()).unwrap(), golden("nested-compact.json"));
    assert_eq!(to_indented(&nested()).unwrap(), golden("nested-indented.json"));
    assert_eq!(to_indented(&Vec::<i32>::new()).unwrap(), golden("empty-array-indented.json"));
    assert_eq!(to_indented(&Empty {}).unwrap(), golden("empty-object-indented.json"));
    assert_eq!(to_indented(&["a", "b"]).unwrap(), golden("array-of-strings-indented.json"));
}

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    request_id: Option<String>,
    schema_version: i32,
    kind: Kind,
}

#[derive(Deserialize, Debug, PartialEq)]
enum Kind {
    StatusChanged,
    Ping,
}

#[test]
fn strict_reader_matches_names_case_insensitively_and_refuses_duplicates() {
    let o = ReadOptions::STRICT_IPC;
    let e: Envelope = from_str(r#"{"RequestId":"a","SCHEMAVERSION":2,"kind":"ping"}"#, &o).unwrap();
    assert_eq!(e, Envelope { request_id: Some("a".into()), schema_version: 2, kind: Kind::Ping });
    assert!(from_str::<Envelope>(r#"{"requestId":"a","RequestId":"b","schemaVersion":2,"kind":"Ping"}"#, &o).is_err());
    assert!(from_str::<Envelope>(r#"{"requestId":null,"schemaVersion":2,"kind":"Ping","extra":1}"#, &o).is_err());
    assert!(parse(r#"{"a":{"b":1,"B":2}}"#, &o).is_err(), "duplicates are refused at any depth");
    assert!(from_str::<Envelope>(r#"{"requestId":null,"schemaVersion":2.0,"kind":"Ping"}"#, &o).is_err(), "no float to int");
    assert!(from_str::<Envelope>(r#"{"requestId":null,"schemaVersion":"2","kind":"Ping"}"#, &o).is_err(), "no string to int");

    let lenient = ReadOptions::default();
    assert!(from_str::<Envelope>(r#"{"RequestId":"a","schemaVersion":2,"kind":"Ping"}"#, &lenient).is_err(), "case-sensitive by default");
    let last: Envelope = from_str(r#"{"requestId":"a","requestId":"b","schemaVersion":2,"kind":"Ping"}"#, &lenient).unwrap();
    assert_eq!(last.request_id.as_deref(), Some("b"), "last duplicate wins by default");
    let ordinal = ReadOptions { duplicates: Duplicates::RejectOrdinal, ..ReadOptions::default() };
    assert!(parse(r#"{"a":1,"a":2}"#, &ordinal).is_err());
    assert!(parse(r#"{"a":1,"A":2}"#, &ordinal).is_ok());
}

#[test]
fn depth_limit_is_64() {
    let o = ReadOptions::default();
    let ok = format!("{}{}", "[".repeat(64), "]".repeat(64));
    let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert!(parse(&ok, &o).is_ok());
    assert!(parse(&deep, &o).is_err());
}

#[test]
fn number_notation_thresholds_match() {
    let doubles: [f64; 9] =
        [1e16, 1e17, 1.5e17, 12345678901234567.0, 123456789012345678.0, 0.00012, 0.000099, -1e-5, 9.999e16];
    assert_eq!(to_compact(&doubles).unwrap(), golden("double-edges.json"));
    let singles: [f32; 8] = [1e8, 1e9, 1e10, 123456789.0, 1234567890.0, 0.0001, 0.00001, 3e-5];
    assert_eq!(to_compact(&singles).unwrap(), golden("single-edges.json"));
}
