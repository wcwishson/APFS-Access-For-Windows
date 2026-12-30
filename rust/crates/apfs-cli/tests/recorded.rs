//! Every recorded command line must give the recorded answer (see rust/golden/cli/README.md).

use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Serialize, Deserialize)]
struct Case {
    id: String,
    args: Vec<String>,
    exit: i32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    live: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    varies: Vec<String>,
    stdout: String,
    stderr: String,
}

fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../golden/cli").join(name)
}

impl Case {
    fn run(&self) -> (i32, String, String) {
        let fixtures = golden("fixtures").canonicalize().unwrap().to_string_lossy().replace(r"\\?\", "");
        let args = self.args.iter().map(|a| a.replace("{FIXTURES}", &fixtures));
        let run = Command::new(env!("CARGO_BIN_EXE_apfs-cli")).args(args).stdin(Stdio::null()).output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        (run.status.code().unwrap(), text(run.stdout), text(run.stderr))
    }

    /// Blanks new-each-run values so that two runs compare equal.
    fn settle(&self, output: &str) -> String {
        let has = |kind: &str| self.varies.iter().any(|v| v == kind);
        let mut out: Vec<char> = output.chars().collect();
        let hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
        for at in 0..if has("operation-id") { out.len() } else { 0 } {
            let dash = |i: usize| [8, 13, 18, 23].contains(&i);
            let dashed = out.len() - at >= 36 && (0..36).all(|i| if dash(i) { out[at + i] == '-' } else { hex(out[at + i]) });
            let plain = !dashed && out.len() - at >= 32 && (at == 0 || !hex(out[at - 1])) && (0..32).all(|i| hex(out[at + i]));
            out[at..].iter_mut().take(if dashed { 36 } else if plain { 32 } else { 0 }).filter(|c| **c != '-').for_each(|c| *c = '0');
        }
        let mut settled: String = out.into_iter().collect();
        if has("timestamp") {
            let mut at = 0;
            while let Some(found) = settled[at..].find("\"20").map(|i| at + i + 1) {
                let end = found + settled[found..].find('"').unwrap_or(0);
                if settled[found..end].ends_with('Z') && settled.as_bytes().get(found + 10) == Some(&b'T') {
                    settled.replace_range(found..end, "TIME");
                }
                at = found;
            }
        }
        settled
    }

    fn difference(&self, exit: i32, stdout: &str, stderr: &str) -> Option<String> {
        let mut wrong = String::new();
        if exit != self.exit {
            let _ = writeln!(wrong, "  exit {exit}, recorded {}", self.exit);
        }
        for (name, actual, expected) in [("stdout", stdout, &self.stdout), ("stderr", stderr, &self.stderr)] {
            let (actual, expected) = (self.settle(actual), self.settle(expected));
            if actual != expected {
                let line = actual.lines().zip(expected.lines()).find(|(a, e)| a != e);
                let (a, e) = line.unwrap_or(("<ends early or late>", "<ends early or late>"));
                let _ = write!(wrong, "  {name}: {a:.300}\n  {name} recorded: {e:.300}\n");
            }
        }
        (!wrong.is_empty()).then(|| format!("{} {:?}\n{wrong}", self.id, self.args))
    }
}

#[test]
fn every_recorded_command_line_answers_the_same() {
    let mut cases: Vec<Case> = serde_json::from_slice(&std::fs::read(golden("cases.json")).unwrap()).unwrap();
    let only = std::env::var("APFS_CLI_CASES").unwrap_or_default();
    let next = AtomicUsize::new(0);
    let run_some = || {
        let mut differ = Vec::new();
        while let Some((at, case)) = Some(next.fetch_add(1, Ordering::Relaxed)).and_then(|at| Some((at, cases.get(at)?))) {
            if !case.live && case.id.contains(&only) {
                let answer = case.run();
                if let Some(report) = case.difference(answer.0, &answer.1, &answer.2) {
                    differ.push((at, answer, report));
                }
            }
        }
        differ
    };
    let differ: Vec<_> = std::thread::scope(|scope| {
        let threads = [(); 4].map(|()| scope.spawn(run_some));
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    if std::env::var_os("APFS_CLI_RECORD").is_some() {
        for (at, answer, _) in &differ {
            let case = &mut cases[*at];
            (case.exit, case.stdout, case.stderr) = answer.clone();
        }
        let lines: Vec<String> = cases.iter().map(|case| serde_json::to_string(case).unwrap()).collect();
        std::fs::write(golden("cases.json"), format!("[\n{}\n]\n", lines.join(",\n"))).unwrap();
    }
    let reports: Vec<&str> = differ.iter().map(|(_, _, report)| report.as_str()).collect();
    assert!(reports.is_empty(), "{} cases differ:\n{}", reports.len(), reports.join("\n"));
}
