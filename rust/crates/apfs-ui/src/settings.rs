//! The settings of the window and the tray: `tray-settings.json`, starting with Windows, and the
//! theme of Windows.

use std::path::{Path, PathBuf};

use apfs_json::NetDateTime as DateTime;
use apfs_win::registry::{user_text, RUN_KEY, RUN_VALUE, WITH_WINDOWS};
use apfs_win::wide::to_wide_nul as wide;
use serde_json::{Map, Value};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_DWORD,
};

use crate::words;

const LAST_CHECK: &str = "LastAutoUpdateCheckUtc";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn name(self) -> &'static str {
        ["System", "Light", "Dark"][self as usize]
    }

    pub fn is_dark(self) -> bool {
        match self {
            ThemeMode::System => system_is_dark(),
            mode => mode == ThemeMode::Dark,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Only for a start together with Windows.
    pub start_minimized: bool,
    pub show_tips: bool,
    pub theme: ThemeMode,
    /// One of `words::choices`.
    pub language: &'static str,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { start_minimized: false, show_tips: true, theme: ThemeMode::System, language: words::SYSTEM }
    }
}


/// Where the settings are kept.
pub struct Store {
    file: PathBuf,
    /// The key and file for starting with Windows; `None` in a private copy.
    startup: Option<Startup>,
}

struct Startup {
    key: String,
    /// What Windows starts.
    program: PathBuf,
    /// Written by releases that could not use the registry.
    shortcut: PathBuf,
}

impl Startup {
    fn line(&self) -> String {
        format!("\"{}\" {WITH_WINDOWS}", self.program.display())
    }
}

fn members(file: &Path) -> Map<String, Value> {
    let read = || match serde_json::from_slice(&std::fs::read(file).ok()?).ok()? {
        Value::Object(members) => Some(members),
        _ => None,
    };
    read().unwrap_or_default()
}

impl Store {
    /// The real settings of this user.
    pub fn of_user() -> Self {
        let folder = |name: &str| PathBuf::from(std::env::var_os(name).unwrap_or_default());
        let startup = Startup {
            key: RUN_KEY.into(),
            program: launcher(),
            shortcut: folder("APPDATA").join(r"Microsoft\Windows\Start Menu\Programs\Startup\APFS Access.lnk"),
        };
        Store { file: folder("LOCALAPPDATA").join(r"ApfsAccess\tray-settings.json"), startup: Some(startup) }
    }

    /// Settings in one folder that change nothing else on this PC. A test build may try starting
    /// with Windows under a key of its own, which Windows does not read.
    pub fn private(folder: &Path) -> Self {
        let key = std::env::var("APFSACCESS_TEST_RUN_KEY").ok().filter(|_| cfg!(feature = "test-window"));
        let startup = key.map(|key| Startup { key, program: launcher(), shortcut: folder.join("APFS Access.lnk") });
        Store { file: folder.join("tray-settings.json"), startup }
    }

    /// A missing or damaged file means the defaults.
    pub fn load(&self) -> Settings {
        let members = members(&self.file);
        let text = |name: &str| members.get(name).and_then(Value::as_str).unwrap_or_default();
        Settings {
            start_minimized: members.get("StartMinimized").and_then(Value::as_bool).unwrap_or(false),
            show_tips: members.get("ShowTips").and_then(Value::as_bool).unwrap_or(true),
            theme: [ThemeMode::Light, ThemeMode::Dark].into_iter().find(|t| t.name().eq_ignore_ascii_case(text("ThemeMode"))).unwrap_or_default(),
            language: words::choice(text("Language")).unwrap_or(words::SYSTEM),
        }
    }

    /// Keeps whatever else is in the file, such as the time of the last update check.
    pub fn save(&self, settings: &Settings) -> std::io::Result<()> {
        self.write(|members| {
            members.insert("StartMinimized".into(), settings.start_minimized.into());
            members.insert("ShowTips".into(), settings.show_tips.into());
            members.insert("ThemeMode".into(), settings.theme.name().into());
            members.insert("Language".into(), settings.language.into());
            members.entry(LAST_CHECK).or_insert(Value::Null);
        })
    }

    /// Whether a week has passed since the last automatic look for an update.
    pub fn is_update_check_due(&self) -> bool {
        const WEEK_MINUTES: i64 = 7 * 24 * 60;
        let wanted = std::env::var("APFSACCESS_DISABLE_AUTO_UPDATE_CHECK").as_deref() != Ok("1") && self.startup.is_some();
        let last = members(&self.file).get(LAST_CHECK).and_then(Value::as_str).and_then(DateTime::parse);
        wanted && last.is_none_or(|last| last.add_minutes(WEEK_MINUTES) <= DateTime::utc_now())
    }

    pub fn update_was_checked(&self) -> std::io::Result<()> {
        self.write(|members| {
            members.insert(LAST_CHECK.into(), DateTime::utc_now().to_stj_string().into());
        })
    }

    fn write(&self, change: impl FnOnce(&mut Map<String, Value>)) -> std::io::Result<()> {
        let mut members = members(&self.file);
        change(&mut members);
        std::fs::create_dir_all(self.file.parent().unwrap_or(Path::new(".")))?;
        let fresh = self.file.with_extension("json.new");
        std::fs::write(&fresh, serde_json::to_vec_pretty(&members)?)?;
        std::fs::rename(&fresh, &self.file)
    }

    pub fn starts_with_windows(&self) -> bool {
        self.startup.as_ref().is_some_and(|s| s.shortcut.exists() || user_text(&s.key, RUN_VALUE).is_some())
    }

    /// Starting with Windows starts this copy, also when it was set by one that was moved or replaced.
    pub fn follow_program(&self) {
        let Some(startup) = &self.startup else { return };
        let line = startup.line();
        if self.starts_with_windows() && user_text(&startup.key, RUN_VALUE).is_none_or(|set| !set.eq_ignore_ascii_case(&line)) {
            let _ = self.set_starts_with_windows(true);
        }
    }

    pub fn set_starts_with_windows(&self, wanted: bool) -> std::io::Result<()> {
        let Some(startup) = &self.startup else { return Err(std::io::Error::other("Not available in this copy.")) };
        let (key, name) = (wide(&startup.key), wide(RUN_VALUE));
        // SAFETY: all strings are NUL-terminated and outlive the calls.
        let code = unsafe {
            if wanted {
                let line = wide(&startup.line());
                RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), REG_SZ, line.as_ptr().cast(), 2 * line.len() as u32)
            } else {
                match RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) {
                    ERROR_FILE_NOT_FOUND => ERROR_SUCCESS,
                    code => code,
                }
            }
        };
        if code != ERROR_SUCCESS {
            return Err(std::io::Error::from_raw_os_error(code as i32));
        }
        match std::fs::remove_file(&startup.shortcut) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// The program people start: the launcher of the package, or this program when there is none.
pub fn launcher() -> PathBuf {
    let own = std::env::current_exe().unwrap_or_default();
    let named = std::env::var_os("APFSACCESS_LAUNCHER_PATH").map(PathBuf::from);
    let beside = own.ancestors().skip(1).take(9).map(|folder| folder.join("APFS Access.exe"));
    named.into_iter().chain(beside).find(|path| path.is_file()).unwrap_or(own)
}

fn system_is_dark() -> bool {
    let (key, name) = (wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"), wide("AppsUseLightTheme"));
    let (mut light, mut length) = (1u32, 4u32);
    // SAFETY: the strings are NUL-terminated and the value fits the four bytes named by `length`.
    let code = unsafe {
        let value = (&raw mut light).cast();
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), value, &mut length)
    };
    code == ERROR_SUCCESS && light == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("apfs-ui-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn settings_keep_what_other_parts_wrote() {
        let folder = folder("settings");
        let store = Store::private(&folder);
        assert_eq!(store.load(), Settings::default());
        std::fs::write(&store.file, r#"{"StartMinimized":true,"ThemeMode":"dark","LastAutoUpdateCheckUtc":"2026-12-21T07:16:55+00:00"}"#).unwrap();
        let mut settings = store.load();
        assert_eq!(settings, Settings { start_minimized: true, show_tips: true, theme: ThemeMode::Dark, language: "system" });
        (settings.theme, settings.show_tips, settings.language) = (ThemeMode::Light, false, "ru");
        store.save(&settings).unwrap();
        assert_eq!(store.load(), settings);
        assert_eq!(members(&store.file)["LastAutoUpdateCheckUtc"], "2026-12-21T07:16:55+00:00");
        std::fs::write(&store.file, "{broken").unwrap();
        assert_eq!(store.load(), Settings::default());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_week_passes_between_automatic_update_checks() {
        let folder = folder("updates");
        let startup = Startup { key: String::new(), program: PathBuf::new(), shortcut: PathBuf::new() };
        let store = Store { startup: Some(startup), ..Store::private(&folder) };
        assert!(store.is_update_check_due() && !Store::private(&folder).is_update_check_due());
        store.update_was_checked().unwrap();
        assert!(!store.is_update_check_due());
        store.save(&store.load()).unwrap();
        assert!(!store.is_update_check_due());
        std::fs::write(&store.file, r#"{"LastAutoUpdateCheckUtc":"2026-12-01T07:16:55Z"}"#).unwrap();
        assert!(store.is_update_check_due());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn starting_with_windows_is_written_quoted_and_removed_everywhere() {
        let folder = folder("startup");
        let key = format!(r"Software\ApfsAccessTest-{}", std::process::id());
        let startup = Startup { key: key.clone(), program: r"C:\Program Files\APFS Access.exe".into(), shortcut: folder.join("APFS Access.lnk") };
        let store = Store { startup: Some(startup), ..Store::private(&folder) };
        assert!(!store.starts_with_windows());
        store.follow_program();
        assert!(!store.starts_with_windows(), "nobody asked for it");
        store.set_starts_with_windows(true).unwrap();
        let moved = Startup { key: key.clone(), program: r"D:\New\APFS.Access.exe".into(), shortcut: folder.join("APFS Access.lnk") };
        Store { startup: Some(moved), ..Store::private(&folder) }.follow_program();
        assert_eq!(user_text(&key, RUN_VALUE).as_deref(), Some(r#""D:\New\APFS.Access.exe" --with-windows"#));
        store.follow_program();
        assert_eq!(user_text(&key, RUN_VALUE).as_deref(), Some(r#""C:\Program Files\APFS Access.exe" --with-windows"#));
        std::fs::write(folder.join("APFS Access.lnk"), "old").unwrap();
        store.set_starts_with_windows(false).unwrap();
        assert!(!store.starts_with_windows());
        store.set_starts_with_windows(false).unwrap();
        // SAFETY: the string is NUL-terminated; the key is this test's own.
        unsafe { windows_sys::Win32::System::Registry::RegDeleteKeyW(HKEY_CURRENT_USER, wide(&key).as_ptr()) };
        std::fs::remove_dir_all(folder).unwrap();
    }
}
