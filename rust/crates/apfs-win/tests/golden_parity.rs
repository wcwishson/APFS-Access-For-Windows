//! Byte-for-byte parity with the 1.0.7 implementation, against golden files produced by the
//! 1.0.7 recorder (fields are hex: UTF-8, or UTF-16LE for blocks).

use std::collections::HashMap;
use std::path::PathBuf;

use apfs_win::command_line::{build_host_command_line, build_process_command_line, quote_argument};
use apfs_win::dotnet;
use apfs_win::drives;
use apfs_win::environment::{build_environment_block, EnvironmentVariables};
use apfs_win::error::system_message;
use apfs_win::ordinal;
use apfs_win::paths::{validate_local_file, validate_local_path};
use apfs_win::tool_location::is_packaged_observer_path;

fn golden(name: &str) -> Vec<Vec<String>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("golden").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    text.lines().filter(|line| !line.is_empty()).map(|line| line.split('\t').map(str::to_string).collect()).collect()
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
}

fn text(hex: &str) -> String {
    String::from_utf8(bytes(hex)).expect("utf-8")
}

fn opt_text(hex: &str) -> Option<String> {
    (hex != "~").then(|| text(hex))
}

fn hex(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

fn list(field: &str) -> Vec<Option<String>> {
    match field {
        "-" => Vec::new(),
        _ => field.split(',').map(opt_text).collect(),
    }
}

fn some_list(field: &str) -> Vec<String> {
    list(field).into_iter().map(|item| item.expect("non-null")).collect()
}

#[test]
fn quote_argument_matches_csharp() {
    let rows = golden("quote_argument.golden");
    assert!(rows.len() >= 40);
    for row in rows {
        let input = text(&row[0]);
        assert_eq!(quote_argument(&input), text(&row[1]), "input {input:?}");
    }
}

#[test]
fn host_command_line_matches_csharp() {
    let rows = golden("host_command_line.golden");
    assert_eq!(rows.len(), 70);
    for row in rows {
        let file = text(&row[0]);
        let arguments = some_list(&row[1]);
        let raw = text(&row[2]);
        assert_eq!(build_host_command_line(&file, &arguments, &raw), text(&row[3]), "{file:?} {arguments:?} {raw:?}");
    }
}

#[test]
fn process_command_line_matches_what_the_child_received() {
    let rows = golden("process_command_line.golden");
    assert_eq!(rows.len(), 32);
    for row in rows {
        let file = text(&row[0]);
        let arguments = some_list(&row[1]);
        let raw = text(&row[2]);
        assert_eq!(build_process_command_line(&file, &arguments, &raw), text(&row[3]), "{file:?} {arguments:?}");
    }
}

#[test]
fn environment_block_matches_csharp() {
    let rows = golden("env_block.golden");
    let mut environment = EnvironmentVariables::new();
    let mut cases = 0;
    for row in rows {
        match row[0].as_str() {
            "case" => environment = EnvironmentVariables::new(),
            "set" => environment.set(&text(&row[1]), Some(&text(&row[2]))),
            "setnull" => environment.set(&text(&row[1]), None),
            "remove" => environment.set(&text(&row[1]), None),
            "block" => {
                let expected = bytes(&row[1]);
                let actual: Vec<u8> =
                    build_environment_block(&environment).encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
                assert_eq!(actual, expected, "case {cases}");
                cases += 1;
            }
            other => panic!("unknown op {other}"),
        }
    }
    assert_eq!(cases, 10);
}

/// Letters that got a counterpart in Unicode after the recording; .NET left them alone.
fn is_newer(c: char, recorded: u32) -> bool {
    const NEWER: [(u32, u32); 9] = [(0x19B, 0x19B), (0x264, 0x264), (0x277, 0x27C), (0x1C89, 0x1C8A), (0xA7CB, 0xA7E2), (0xAB4B, 0xAB6D), (0x10D50, 0x10D85), (0x16EA0, 0x16ED3), (0x1DF40, 0x1DF7F)];
    u32::from(c) == recorded && NEWER.iter().any(|(first, last)| (*first..=*last).contains(&recorded))
}

#[test]
fn ordinal_uppercase_map_matches_dotnet_for_every_code_point() {
    let table: HashMap<u32, u32> = golden("ordinal_upper.golden")
        .into_iter()
        .map(|row| (u32::from_str_radix(&row[0], 16).unwrap(), u32::from_str_radix(&row[1], 16).unwrap()))
        .collect();
    assert!(table.len() > 1400);
    let mut mismatches = Vec::new();
    for c in (0..=0x10_FFFFu32).filter_map(char::from_u32) {
        let expected = table.get(&u32::from(c)).copied().unwrap_or(u32::from(c));
        let actual = u32::from(ordinal::fold(c));
        if actual != expected && !is_newer(c, expected) {
            mismatches.push(format!("{:04x}: rust {actual:04x} dotnet {expected:04x}", u32::from(c)));
        }
    }
    assert!(mismatches.is_empty(), "{} mismatches: {:?}", mismatches.len(), &mismatches[..mismatches.len().min(20)]);
}

fn units(hex: &str) -> Vec<u16> {
    bytes(hex).as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect()
}

#[test]
fn ordinal_compare_equals_and_starts_with_match_dotnet_exactly() {
    let rows = golden("ordinal_compare.golden");
    assert!(rows.len() > 10_000);
    for row in rows {
        let (a, b) = (units(&row[0]), units(&row[1]));
        // Halves of characters cannot be part of a Rust text.
        let (Ok(a), Ok(b)) = (String::from_utf16(&a), String::from_utf16(&b)) else { continue };
        if a.chars().chain(b.chars()).any(|c| is_newer(c, u32::from(c))) {
            continue;
        }
        let expected: i32 = row[2].parse().unwrap();
        assert_eq!(ordinal::cmp_ignore_case(&a, &b), expected.cmp(&0), "compare {a:?} {b:?}");
        assert_eq!(ordinal::equals_ignore_case(&a, &b), row[3] == "1");
        assert_eq!(ordinal::starts_with_ignore_case(&a, &b), row[4] == "1");
    }
}

#[test]
fn white_space_matches_char_is_white_space() {
    let expected: Vec<u32> = golden("whitespace.golden").into_iter().map(|row| u32::from_str_radix(&row[0], 16).unwrap()).collect();
    let actual: Vec<u32> = (0u32..=0xFFFF).filter_map(char::from_u32).filter(|c| ordinal::is_white_space(*c)).map(u32::from).collect();
    assert_eq!(actual, expected);
}

fn refusal(text: &str) -> String {
    format!("!:{}", hex(text))
}

/// A recorded refusal without the name of the .NET exception.
fn without_type(recorded: &str) -> String {
    match recorded.strip_prefix('!').and_then(|rest| rest.split_once(':')) {
        Some((_, text)) => format!("!:{text}"),
        None => recorded.to_string(),
    }
}

#[test]
fn path_apis_match_dotnet() {
    let rows = golden("paths.golden");
    assert_eq!(rows.len(), 330);
    for row in rows {
        let input = text(&row[1]);
        let expected = &without_type(&row[row.len() - 1]);
        let actual = match row[0].as_str() {
            "full" => {
                if dotnet::is_path_fully_qualified(&input) || input.starts_with("\\\\") {
                    match dotnet::get_full_path(&input) {
                        Ok(full) => hex(&full),
                        Err(error) => refusal(&error.to_string()),
                    }
                } else {
                    "~".to_string()
                }
            }
            "dir" => dotnet::get_directory_name(&input).map_or("~".to_string(), |dir| hex(&dir)),
            "root" => dotnet::get_path_root(&input).map_or("~".to_string(), |root| hex(&root)),
            "file" => hex(dotnet::get_file_name(&input)),
            "qualified" => hex(if dotnet::is_path_fully_qualified(&input) { "1" } else { "0" }),
            "rooted" => hex(if dotnet::is_path_rooted(&input) { "1" } else { "0" }),
            "combine" => hex(&dotnet::combine(&input, &text(&row[2]))),
            other => panic!("unknown fn {other}"),
        };
        assert_eq!(&actual, expected, "{} {input:?} (expected {:?})", row[0], opt_text(expected.trim_start_matches('!')));
    }
}

#[test]
fn physical_drive_spellings_match_csharp() {
    for row in golden("drives.golden") {
        match row[0].as_str() {
            "parse" => {
                let input = opt_text(&row[1]);
                let actual = drives::try_parse_physical_drive_number(input.as_deref()).map_or("none".to_string(), |n| n.to_string());
                assert_eq!(actual, row[2], "parse {input:?}");
            }
            "dedupe" => {
                let input = list(&row[1]);
                let actual = drives::deduplicate_and_sort_physical_drives(input.iter().map(|item| item.as_deref()));
                assert_eq!(actual, some_list(&row[2]), "dedupe {input:?}");
            }
            "dos" => {
                let input = text(&row[1]);
                assert_eq!(drives::parse_dos_device_names_buffer(Some(&input)), some_list(&row[2]), "dos {input:?}");
            }
            "merge" => {
                let (a, b, c) = (list(&row[1]), list(&row[2]), list(&row[3]));
                let actual = drives::merge_and_deduplicate_candidates(
                    a.iter().map(|item| item.as_deref()),
                    b.iter().map(|item| item.as_deref()),
                    c.iter().map(|item| item.as_deref()),
                );
                assert_eq!(actual, some_list(&row[4]));
            }
            other => panic!("unknown kind {other}"),
        }
    }
}

#[test]
fn packaged_observer_provenance_matches_csharp() {
    let rows = golden("packaged.golden");
    assert_eq!(rows.len(), 66);
    for row in rows {
        let (path, base) = (text(&row[0]), text(&row[1]));
        assert_eq!(is_packaged_observer_path(Some(&path), Some(&base)), row[2] == "1", "{path:?} under {base:?}");
    }
}

#[test]
fn win32_messages_match_win32_exception() {
    for row in golden("win32_messages.golden") {
        let code: u32 = row[0].parse().unwrap();
        assert_eq!(system_message(code), text(&row[1]), "code {code}");
    }
}

/// Recreates the dumper's tree (`dir`, `dir\sub`, two files, a junction to `dir`).
fn validator_tree() -> (tempdir::Dir, String) {
    let dir = tempdir::Dir::new("validators");
    let root = dir.path().to_string();
    std::fs::create_dir_all(format!("{root}\\dir\\sub")).unwrap();
    std::fs::write(format!("{root}\\dir\\file.img"), "x").unwrap();
    std::fs::write(format!("{root}\\dir\\sub\\deep.img"), "x").unwrap();
    let status = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J", &format!("{root}\\junction"), &format!("{root}\\dir")])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    (dir, root)
}

mod tempdir {
    pub struct Dir(String);

    impl Dir {
        pub fn new(label: &str) -> Self {
            let base = std::env::temp_dir().join(format!("apfs-win-{label}-{}-{}", std::process::id(), apfs_win::sentinels::new_guid_n()));
            std::fs::create_dir_all(&base).unwrap();
            let full = apfs_win::dotnet::get_full_path(&base.display().to_string()).unwrap();
            Self(full.trim_end_matches('\\').to_string())
        }

        pub fn path(&self) -> &str {
            &self.0
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            // Remove the junction itself first so the walk never follows it.
            let _ = std::fs::remove_dir(format!("{}\\junction", self.0));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[test]
fn local_path_and_file_validators_match_csharp() {
    let (_guard, root) = validator_tree();
    let rows = golden("validators.golden");
    assert_eq!(rows.len(), 25);
    let describe = |error: &apfs_win::paths::PathValidationError| {
        refusal(&error.to_string().replace(&root, "{ROOT}"))
    };
    for row in rows {
        let input = text(&row[0]).replace("{ROOT}", &root);
        let path_result = match validate_local_path(&input) {
            Ok(full) => format!("ok:{}", hex(&full.replace(&root, "{ROOT}"))),
            Err(error) => describe(&error),
        };
        let file_result = match validate_local_file(&input) {
            Ok(()) => "ok".to_string(),
            Err(error) => describe(&error),
        };
        assert_eq!(path_result, without_type(&row[1]), "ValidateLocalPath {input:?}: expected {:?}", row[1].split_once(':').map(|(_, h)| text(h)));
        assert_eq!(file_result, without_type(&row[2]), "ValidateLocalFile {input:?}: expected {:?}", row[2].split_once(':').map(|(_, h)| text(h)));
    }
}
