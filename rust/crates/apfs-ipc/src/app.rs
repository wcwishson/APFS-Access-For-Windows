//! What the command line asks the app itself, so that it can do everything the window can.

use std::collections::BTreeMap;

use apfs_model::encrypted::EncryptedImageProfile;
use serde::{Deserialize, Serialize};

/// Separates the parts of a button's id: what it does and what it is about.
pub const PART: char = '\u{1f}';

/// Follows the names of the programs that have files open.
pub const FORCE: &str = "Nothing was done. Close the files first, or go on with --force and lose changes that are not saved.";

/// The command that does the same as each button of the window. A test of the window fails when a
/// button is missing here, and one of the command line when a command is not in its help.
pub const COMMANDS: &[(&str, &str)] = &[
    ("quit", "quit"),
    ("rescan", "rescan"),
    ("open", "window press"),
    ("mount", "mount"),
    ("mount-ro", "mount"),
    ("eject", "eject"),
    ("fix", "fix"),
    ("letter", "drive-letter"),
    ("unlock", "images open"),
    ("remove", "images remove"),
    ("open-image", "images open"),
    ("rename", "drives rename"),
    ("limit", "drives limit"),
    ("snapshots", "drives snapshots"),
    ("open-snapshot", "snapshots browse"),
    ("delete-snapshot", "drives delete-snapshot"),
    ("mount-all", "mount-all"),
    ("eject-all", "container-unmount"),
    ("eject-device", "device-eject"),
    ("eject-everything", "eject-all"),
    ("drive-check", "drives check"),
    ("drive-erase", "drives erase"),
    ("drive-resize", "drives resize"),
    ("drive-add", "drives add"),
    ("drive-delete", "drives delete"),
    ("drive-info", "drives list"),
    // These are about the sheet that follows the work. A command waits for the work itself.
    ("drive-show", "window press"),
    ("drive-hide", "window press"),
    ("drive-done", "window press"),
    ("drive-cancel", "window press"),
    ("theme-system", "settings set theme"),
    ("theme-light", "settings set theme"),
    ("theme-dark", "settings set theme"),
    ("language-system", "settings set language"),
    ("language-en", "settings set language"),
    ("language-ar", "settings set language"),
    ("language-zh", "settings set language"),
    ("language-fr", "settings set language"),
    ("language-ru", "settings set language"),
    ("language-es", "settings set language"),
    ("start-with-windows", "settings set start-with-windows"),
    ("start-minimized", "settings set start-minimized"),
    ("show-tips", "settings set show-tips"),
    ("report", "report"),
    ("check-update", "update"),
    ("install-update", "update --install"),
    ("open-github", "window press"),
    ("star-github", "window press"),
    ("show", "window show"),
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AppRequest {
    /// Which programs have files open on a volume, a container, a drive or anywhere.
    InUse { device: Option<String>, container: Option<String>, volume: Option<String> },
    /// The encrypted volumes of an image file or a drive, for reading or also for `changes`.
    FindEncrypted { path: String, changes: bool },
    /// Everything the window shows, whether it is open or not.
    Page,
    /// Presses a button of the window by its id. With `force` also while files are open.
    Press { id: String, force: bool },
    /// Answers the question the window shows; no values close it.
    Answer { values: Option<BTreeMap<String, String>> },
    /// Opens the window and leaves the keyboard where it is.
    Show,
    Settings,
    Set { name: String, value: String },
    /// The text of a problem report, without anything about the person or the drives' contents.
    Report,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppAnswer {
    pub success: bool,
    pub message: String,
    /// Nothing was done, because programs have files open there.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub in_use: bool,
    /// The page, a question the window asks now, or the settings, as JSON.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub encrypted: Vec<FoundEncrypted>,
}

/// An encrypted volume, for one of its passwords.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FoundEncrypted {
    pub name: String,
    pub profile: EncryptedImageProfile,
}

impl AppAnswer {
    pub fn of(result: Result<String, String>) -> Self {
        let (success, message) = result.map_or_else(|error| (false, error), |message| (true, message));
        AppAnswer { success, message, ..AppAnswer::default() }
    }

    pub fn with_json(json: impl ToString) -> Self {
        AppAnswer { success: true, json: Some(json.to_string()), ..AppAnswer::default() }
    }
}
