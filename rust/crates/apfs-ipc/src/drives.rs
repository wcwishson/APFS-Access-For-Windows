//! Drive management as the window and the command line see it: one question, one answer. Work that
//! takes longer goes on as a [`Job`], which every later answer shows.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum DrivesRequest {
    List,
    /// Gives one container another size, in bytes.
    Resize { drive: String, stamp: String, container: String, size: u64 },
    /// `limit` in bytes, 0 for none.
    AddVolume { drive: String, stamp: String, container: String, volume: NewVolume, limit: u64 },
    /// Deletes a volume with everything in it. `name` is its name as the person typed it.
    DeleteVolume { drive: String, stamp: String, volume: String, name: String },
    /// Keeps the files of a volume as they are now.
    AddSnapshot { drive: String, volume: String, name: String },
    /// `number` is the snapshot's transaction, which names it for good.
    DeleteSnapshot { drive: String, volume: String, number: String },
    /// Lists the snapshots of a volume.
    Snapshots { drive: String, volume: String },
    /// Deletes everything on a drive. `name` is the drive's name as the person typed it.
    Erase { drive: String, stamp: String, name: String, volumes: Vec<NewVolume> },
    /// Reads the structure of the drive, and with `files` also every byte of every file.
    Check { drive: String, files: bool },
    /// Stops a check.
    Cancel { drive: String },
    /// Forgets the result of finished work.
    Dismiss { drive: String },
    Rename { drive: String, volume: String, name: String },
    /// `seen` and `limit` in bytes, 0 for none.
    Limit { drive: String, volume: String, seen: u64, limit: u64 },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NewVolume {
    pub name: String,
    pub case_sensitive: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DrivesAnswer {
    pub success: bool,
    pub message: String,
    pub drives: Vec<Drive>,
    /// The answer to [`DrivesRequest::Snapshots`], oldest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub snapshots: Vec<Snapshot>,
}

/// The files of a volume as they were at some time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Snapshot {
    /// Its transaction, which names it for good.
    pub number: String,
    pub name: String,
    /// Milliseconds since 1970; 0 when nobody noted the time.
    pub created: u64,
}

/// A drive or an image file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Drive {
    pub id: String,
    /// What the rest of the service calls the device with its volumes.
    pub device: String,
    pub name: String,
    pub size: u64,
    pub connection: String,
    pub serial: String,
    /// How the drive is divided, such as "GUID Partition Map"; empty when it is not.
    pub map: String,
    pub is_external: bool,
    pub is_image: bool,
    /// Why nothing on it may be changed.
    pub protection: Option<String>,
    /// Stands for the exact drive and its division. A change is refused when it is another one.
    pub stamp: String,
    pub partitions: Vec<Section>,
    pub containers: Vec<Container>,
    pub job: Option<Job>,
}

/// A part of the drive outside or around APFS.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Section {
    pub start: u64,
    pub size: u64,
    pub kind: String,
    pub name: String,
}

/// The APFS part of a drive: volumes that share one space.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Container {
    pub uuid: String,
    pub start: u64,
    pub size: u64,
    pub free: u64,
    /// About the smallest size it can get.
    pub least: u64,
    /// The size that fills the space behind it; the same as `size` when there is none.
    pub whole: u64,
    /// The largest size it can get. Only an image file can grow beyond `whole`.
    pub most: u64,
    pub volumes: Vec<Volume>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Volume {
    pub id: String,
    pub name: String,
    /// Such as `E:\`, while it is mounted.
    pub mount_point: Option<String>,
    pub used: u64,
    pub limit: u64,
    pub is_encrypted: bool,
    pub is_case_sensitive: bool,
    /// Made by macOS for itself; not offered for changes.
    pub is_system: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobKind {
    #[default]
    Check,
    Resize,
    AddVolume,
    DeleteVolume,
    AddSnapshot,
    DeleteSnapshot,
    Erase,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Job {
    pub kind: JobKind,
    pub is_running: bool,
    pub success: bool,
    /// What is happening now, or how it ended.
    pub message: String,
    /// All messages so far.
    pub log: Vec<String>,
    pub percent: Option<u8>,
    pub can_cancel: bool,
    pub findings: Vec<Finding>,
    /// How many more findings there were than are listed.
    pub more: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Finding {
    pub is_error: bool,
    pub volume: String,
    pub path: String,
    pub text: String,
}

pub fn size(bytes: u64) -> String {
    let units = [(1u64 << 40, "TB"), (1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")];
    match units.into_iter().find(|(unit, _)| bytes >= *unit) {
        Some((unit, "TB")) => format!("{:.2} TB", bytes as f64 / unit as f64),
        Some((unit, name)) => format!("{:.1} {name}", bytes as f64 / unit as f64),
        None => format!("{bytes} bytes"),
    }
}

/// "1,5" is one and a half, "1,000" is a thousand: groups of exactly three digits belong to a large number.
fn plain_number(text: &str) -> String {
    let mut parts = text.split([',', '.']);
    let first = parts.next().unwrap_or_default();
    let is_grouped = (1..=3).contains(&first.len()) && first != "0" && text.len() > first.len();
    if is_grouped && parts.all(|part| part.len() == 3) { text.replace([',', '.'], "") } else { text.replace(',', ".") }
}

/// Reads what [`size`] writes; a number alone means GB.
pub fn read_size(text: &str) -> Option<u64> {
    let text = text.trim().to_uppercase();
    let number = text.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == ' ');
    let text = format!("{}{}", plain_number(number), &text[number.len()..]);
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == ' ');
    let unit = match text[digits.len()..].trim() {
        "TB" | "T" => 1u64 << 40,
        "" | "GB" | "G" => 1 << 30,
        "MB" | "M" => 1 << 20,
        "KB" | "K" => 1 << 10,
        "BYTES" | "B" => 1,
        _ => return None,
    };
    let digits = Some(digits).filter(|d| !d.contains('E'))?; // no 1e3
    let number: f64 = digits.parse().ok().filter(|n| (0.0..1e18).contains(n))?;
    Some((number * unit as f64) as u64)
}

pub fn count(number: u64, what: &str) -> String {
    format!("{number} {what}{}", if number == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_are_not_taken_for_fractions() {
        let gb = |n: f64| Some((n * (1u64 << 30) as f64) as u64);
        assert_eq!(["1,000 GB", "1.000", "12,50", "0,125", "1,000,000 KB"].map(read_size), [gb(1000.0), gb(1000.0), gb(12.5), gb(0.125), Some(1_000_000 << 10)]);
        assert_eq!(["1,000.5", "1,00,000", ",5x"].map(read_size), [None; 3]);
    }

    #[test]
    fn sizes_are_read_as_they_are_written() {
        assert_eq!(["1.5 GB", "2", "0", "100 mb", "1,5 TB"].map(read_size), [Some(3 << 29), Some(2 << 30), Some(0), Some(100 << 20), Some(3 << 39)]);
        assert_eq!(["", "x", "5 PB", "-1", "1e3"].map(read_size), [None; 5]);
        assert_eq!((size(3 << 29).as_str(), size(12).as_str(), count(1, "file").as_str()), ("1.5 GB", "12 bytes", "1 file"));
    }
}
