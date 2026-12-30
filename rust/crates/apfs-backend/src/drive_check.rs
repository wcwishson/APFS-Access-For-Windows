//! Runs DriveCheck.exe, the one program that looks for damage on a drive or in an image, and
//! reads its answer. An error is always "Code: sentence".

use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use apfs_ipc::drives::{count, Finding};
use apfs_win::tool_location::resolve_packaged_tool;
use apfs_win::tool_stream;
use serde_json::Value;

use crate::cancel::CancelToken;

pub const TOOL: &str = "DriveCheck.exe";
/// How long it may say nothing. It reports several times a second, but one read of a failing drive
/// can take minutes.
pub const SILENCE: Duration = Duration::from_secs(300);
const MISSING: &str = "PartMissing: A part of APFS Access is missing. Install it again.";
const ENDED: &str = "CheckEnded: A part of APFS Access ended unexpectedly. Try again.";
const SILENT: &str = "CheckSilent: The drive stopped answering. Unplug it, plug it in again, then retry.";

/// What a finished check found.
#[derive(Debug, Default)]
pub struct Checked {
    /// Files and folders.
    pub items: u64,
    /// The first findings; `total` counts all.
    pub findings: Vec<Finding>,
    pub total: u64,
}

impl Checked {
    /// Findings that are damage, not only something to know about.
    pub fn errors(&self) -> u64 {
        self.findings.iter().filter(|f| f.is_error).count() as u64
    }

    pub fn summary(&self) -> String {
        let checked = count(self.items, "file or folder").replace("file or folders", "files and folders");
        match (self.errors(), self.total) {
            (_, 0) => format!("No problems found. {checked} checked."),
            (0, 1) => format!("The drive is in order; there is one thing to know about. {checked} checked."),
            (0, more) => format!("The drive is in order; there are {more} things to know about. {checked} checked."),
            (_, all) => format!("{} found. Copy important files to another drive, then erase this one.", count(all, "problem")),
        }
    }
}

fn finding(row: &Value) -> Finding {
    let text = |name: &str| row[name].as_str().unwrap_or_default().to_string();
    Finding { is_error: row["severity"] == "error", volume: text("volume"), path: text("path"), text: text("text") }
}

/// `what` are the options that name the drive or image; `files` also reads every byte of every file.
pub fn run(
    tool: &Path,
    what: &[String],
    files: bool,
    silence: Duration,
    cancelled: &dyn Fn() -> bool,
    progress: &mut dyn FnMut(&Value),
) -> Result<Checked, String> {
    let arguments: Vec<String> = what.iter().cloned().chain(files.then(|| "--files".to_string())).collect();
    let mut last = Value::Null;
    let mut line = |text: &str| {
        last = serde_json::from_str(text).unwrap_or(Value::Null);
        if last["type"] == "progress" {
            progress(&last);
        }
    };
    let ended = tool_stream::run(tool, &arguments, silence, cancelled, &mut line);
    let ended = ended.map_err(|error| format!("CheckNotStarted: A part of APFS Access could not be started: {error}"))?;
    if ended.code.is_none() {
        return Err(SILENT.into());
    }
    if last["type"] != "result" || !matches!(last["outcome"].as_str(), Some("clean" | "problems")) {
        return Err(last["error"].as_str().unwrap_or(ENDED).into());
    }
    let number = |value: &Value| value.as_u64().unwrap_or(0);
    let findings: Vec<Finding> = last["problems"].as_array().into_iter().flatten().map(finding).collect();
    let checked = &last["checked"];
    Ok(Checked {
        items: number(&checked["files"]) + number(&checked["folders"]),
        total: number(&last["problemCount"]).max(findings.len() as u64),
        findings,
    })
}

/// Checks an image file. `part` is where its container lies, offset and size in bytes; without it
/// everything that is APFS is checked.
pub fn check_image(image: &str, part: Option<(&str, &str)>, files: bool, cancel: &CancelToken) -> Result<Checked, String> {
    const SHARE_READ: u32 = 1;
    const IN_USE: i32 = 32;
    let tool = resolve_packaged_tool(TOOL, None).ok_or(MISSING)?;
    // Open until the end, so that nothing writes to the image meanwhile.
    let held = File::options().read(true).share_mode(SHARE_READ).open(image).map_err(|error| match error.raw_os_error() {
        Some(IN_USE) => "ImageInUse: The image is in use. Eject its volumes, then try again.".to_string(),
        _ => format!("OpenFailed: The image cannot be opened: {error}"),
    })?;
    if !held.metadata().is_ok_and(|m| m.is_file()) {
        return Err("NotAFile: This is not an image file.".into());
    }
    let mut what = vec!["--image".to_string(), image.to_string()];
    if let Some((offset, size)) = part {
        what.extend(["--offset", offset, "--size", size].map(str::to_string));
    }
    run(Path::new(&tool), &what, files, SILENCE, &|| cancel.is_cancelled(), &mut |_| {})
}
