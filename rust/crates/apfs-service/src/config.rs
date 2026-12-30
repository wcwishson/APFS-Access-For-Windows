//! Where the service keeps its files and how its settings are put together.
//!
//! Settings come from the `Service` section of `appsettings.json` (and the environment's variant)
//! beside the program, then environment variables and the command line, then
//! `local-settings.json` in the runtime folder, then the environment and command line again.
//! Keys are case-insensitive; `Service__Key` in the environment means `Service:Key`.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use apfs_backend::{Error, Result};
use apfs_model::net::{contains_ignore_case, eq_ignore_case, is_null_or_white_space, starts_with_ignore_case};
use apfs_model::options::ServiceHostOptions;
use serde_json::Value;

/// Folders that a sync client copies while files are in use; working files never go there.
const SYNCED: [&str; 5] = ["SynologyDrive", "OneDrive", "Dropbox", "Google Drive", "iCloudDrive"];
const LETTER_POOL: &str = "Service:MountLetterPool";

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !is_null_or_white_space(Some(value)))
}

fn full(path: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(apfs_model::net::get_full_path(path).map_err(Error::from)?))
}

/// The folder that holds every file the service writes.
pub fn runtime_root(program: &Path) -> Result<PathBuf> {
    if let Some(root) = variable("APFSACCESS_RUNTIME_ROOT") {
        return full(&root);
    }
    let portable = match variable("APFSACCESS_PORTABLE_ROOT") {
        Some(root) => full(&root)?,
        None => {
            let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            match program.parent() {
                Some(parent) if starts_with_ignore_case(&name, "payload-") => parent.to_path_buf(),
                _ => program.join(".apfsaccess-portable"),
            }
        }
    };
    let local = variable("LOCALAPPDATA").map(PathBuf::from);
    let folders = runtime_folders(&portable, local.as_deref());
    let is_usable = |folder: &&PathBuf| {
        std::fs::create_dir_all(folder).is_ok() && apfs_backend::native_apfs_volume_management::validate_store_root(&folder.to_string_lossy()).is_ok()
    };
    Ok(folders.iter().find(is_usable).unwrap_or(&folders[0]).clone())
}

/// Where the runtime folder may be, best first: beside the program unless a sync client watches that place
/// or the path is so long that Windows would refuse the files in it, then on the same drive, then with the
/// other files of this user.
fn runtime_folders(portable: &Path, local: Option<&Path>) -> Vec<PathBuf> {
    // The mount program adds up to 180 characters, and most of Windows stops at 260.
    const LONGEST: usize = 80;
    let text = portable.to_string_lossy();
    let beside = portable.join("runtime");
    let is_good = beside.as_os_str().encode_wide().count() <= LONGEST && !SYNCED.iter().any(|name| contains_ignore_case(&text, name));
    let drive = apfs_model::net::get_path_root(&text).filter(|r| !r.trim().is_empty());
    let drive = drive.map(|drive| Path::new(&drive).join("ApfsAccessScratch").join("AppRuntime"));
    let mut folders: Vec<PathBuf> = is_good.then(|| beside.clone()).into_iter().chain(drive).collect();
    folders.extend(local.map(|local| local.join("ApfsAccessPortable").join("runtime")));
    if folders.is_empty() { vec![beside] } else { folders }
}

/// Creates the runtime folders and points this process and the mount programs it starts at them.
/// Must run before other threads exist, because it changes the process environment.
pub fn prepare_environment(root: &Path) -> Result<()> {
    let temp = root.join("temp");
    let spool = match variable("APFSACCESS_SPOOL_ROOT") {
        Some(path) => full(&path)?,
        None => root.join("payload-spool"),
    };
    for directory in [root, &temp, &spool] {
        std::fs::create_dir_all(directory)?;
    }
    for (name, value) in [
        ("TEMP", temp.as_path()),
        ("TMP", temp.as_path()),
        ("APFSACCESS_SPOOL_ROOT", spool.as_path()),
        ("APFSACCESS_RUNTIME_ROOT", root),
    ] {
        std::env::set_var(name, value);
    }
    Ok(())
}

/// Where the mount programs note whether a volume was closed cleanly: the named folder, the one
/// of the settings, or the folder `ResolveRecoveryRoot` in the mount program takes without either.
pub(crate) fn recovery_root(configured: Option<String>, variable: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let filled = |name| variable(name).filter(|value| !value.trim().is_empty()).map(PathBuf::from);
    filled("APFSACCESS_RECOVERY_ROOT")
        .or(configured.map(PathBuf::from))
        .or_else(|| Some(filled("LOCALAPPDATA")?.join("ApfsAccess").join("Recovery")))
}

/// Ordered `(key, value)` pairs of one source; `None` is an explicit null.
type Layer = Vec<(String, Option<String>)>;

fn flatten(prefix: &str, value: &Value, layer: &mut Layer) {
    let join = |key: &str| if prefix.is_empty() { key.to_string() } else { format!("{prefix}:{key}") };
    match value {
        Value::Object(members) => members.iter().for_each(|(key, value)| flatten(&join(key), value, layer)),
        Value::Array(items) => items.iter().enumerate().for_each(|(i, value)| flatten(&join(&i.to_string()), value, layer)),
        Value::Null => layer.push((prefix.to_string(), None)),
        Value::String(text) => layer.push((prefix.to_string(), Some(text.clone()))),
        other => layer.push((prefix.to_string(), Some(other.to_string()))),
    }
}

fn json_layer(path: &Path) -> Result<Layer> {
    let mut layer = Layer::new();
    match std::fs::read(path) {
        Ok(bytes) => {
            let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
            let value: Value = serde_json::from_slice(bytes)
                .map_err(|e| Error::invalid_data(format!("Failed to load configuration from file '{}': {e}", path.display())))?;
            flatten("", &value, &mut layer);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(layer)
}

fn environment_layer() -> Layer {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?.replace("__", ":"), Some(v.into_string().ok()?))))
        .collect()
}

/// `--Key=value`, `--Key value`, `/Key value` and `Key=value`.
fn argument_layer(arguments: &[String]) -> Layer {
    let mut layer = Layer::new();
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let named = argument.strip_prefix("--").or_else(|| argument.strip_prefix('/')).filter(|key| !key.is_empty());
        match (named, named.unwrap_or(argument).split_once('=')) {
            (_, Some((key, value))) => layer.push((key.to_string(), Some(value.to_string()))),
            (Some(key), None) if key.contains(':') => {
                if let Some(value) = rest.next() {
                    layer.push((key.to_string(), Some(value.clone())));
                }
            }
            _ => {}
        }
    }
    layer
}

/// The settings plus the two values that are not options of the backend.
pub struct Settings {
    pub options: ServiceHostOptions,
    /// `Service:NativeRecoveryRoot`: where the mount programs keep recovery files.
    pub recovery_root: Option<String>,
}

/// Reads the settings for the program in `program` with its files in `root`.
pub fn load(program: &Path, root: &Path, arguments: &[String]) -> Result<Settings> {
    let mut layers = vec![json_layer(&program.join("appsettings.json"))?];
    if let Some(name) = variable("DOTNET_ENVIRONMENT") {
        layers.push(json_layer(&program.join(format!("appsettings.{name}.json")))?);
    }
    let outer = [environment_layer(), argument_layer(arguments)];
    layers.extend(outer.clone());
    layers.push(json_layer(&root.join("local-settings.json"))?);
    layers.extend(outer);
    bind(&layers)
}

/// The value of `key`: the last source that has it wins.
fn find<'a>(layers: &'a [Layer], key: &str) -> Option<&'a str> {
    layers.iter().rev().find_map(|l| l.iter().rev().find(|(k, _)| eq_ignore_case(k, key)))?.1.as_deref()
}

fn bind(layers: &[Layer]) -> Result<Settings> {
    let defaults = serde_json::to_value(ServiceHostOptions::default()).map_err(|e| Error::json(e.to_string()))?;
    let Value::Object(mut options) = defaults else { unreachable!("options are an object") };
    for (name, current) in options.iter_mut() {
        let key = format!("Service:{name}");
        if let Value::Array(items) = current {
            let given = if eq_ignore_case(&key, LETTER_POOL) { letter_pool(layers)? } else { indexed(layers, &key) };
            if let Some(given) = given {
                *items = given.into_iter().map(Value::String).collect();
            }
            continue;
        }
        let Some(text) = find(layers, &key) else { continue };
        let invalid = || Error::invalid_operation(format!("Failed to convert configuration value at '{key}'."));
        *current = match current {
            Value::Bool(_) => Value::Bool(match text.trim() {
                t if eq_ignore_case(t, "true") => true,
                t if eq_ignore_case(t, "false") => false,
                _ => return Err(invalid()),
            }),
            Value::Number(_) => Value::from(text.trim().parse::<i32>().map_err(|_| invalid())?),
            Value::Null if text.is_empty() => Value::Null,
            _ => Value::String(text.to_string()),
        };
    }
    let options = serde_json::from_value(Value::Object(options)).map_err(|e| Error::invalid_operation(e.to_string()))?;
    let recovery_root = find(layers, "Service:NativeRecoveryRoot").filter(|v| !v.trim().is_empty()).map(str::to_string);
    Ok(Settings { options, recovery_root })
}

/// A list merged by position over every source, as `Key:0`, `Key:1` and so on.
fn indexed(layers: &[Layer], key: &str) -> Option<Vec<String>> {
    let values: Vec<String> = (0..).map_while(|i| find(layers, &format!("{key}:{i}")).map(str::to_string)).collect();
    (!values.is_empty()).then_some(values)
}

/// The letter pool is taken whole from the last source that has one, never merged.
fn letter_pool(layers: &[Layer]) -> Result<Option<Vec<String>>> {
    let prefix = format!("{LETTER_POOL}:");
    let Some(layer) = layers
        .iter()
        .rev()
        .find(|l| l.iter().any(|(k, _)| eq_ignore_case(k, LETTER_POOL) || starts_with_ignore_case(k, &prefix)))
    else {
        return Ok(None);
    };
    let mut letters = Vec::new();
    for (key, value) in layer.iter().filter(|(k, _)| starts_with_ignore_case(k, LETTER_POOL)) {
        match (key.get(prefix.len()..).and_then(|i| i.parse::<u32>().ok()), value) {
            (Some(index), Some(letter)) => letters.push((index, letter.clone())),
            (None, value) if key.len() == LETTER_POOL.len() && value.as_deref().is_none_or(str::is_empty) => {}
            _ => return Err(Error::invalid_operation(format!("{LETTER_POOL} requires direct string array values."))),
        }
    }
    letters.sort();
    Ok(Some(letters.into_iter().map(|(_, letter)| letter).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Layer {
        let mut layer = Layer::new();
        flatten("", &serde_json::from_str(text).unwrap(), &mut layer);
        layer
    }

    /// Without a folder every volume that was written once counts as unfinished: no resize, no new volume.
    #[test]
    fn the_recovery_folder_is_known_without_any_setting() {
        let local = |name: &str| (name == "LOCALAPPDATA").then(|| r"C:\Local".to_string());
        assert_eq!(recovery_root(None, local), Some(PathBuf::from(r"C:\Local\ApfsAccess\Recovery")));
        assert_eq!(recovery_root(Some(r"D:\Set".into()), local), Some(PathBuf::from(r"D:\Set")));
        let named = |name: &str| (name == "APFSACCESS_RECOVERY_ROOT").then(|| r"D:\Named".to_string());
        assert_eq!(recovery_root(Some(r"D:\Set".into()), named), Some(PathBuf::from(r"D:\Named")));
    }

    #[test]
    fn later_sources_win_and_keep_their_types() {
        let base = json(r#"{"Service":{"PollSeconds":2,"BackendMode":"Native","AutoMountEnabled":true,"NativeFsHostPath":""}}"#);
        let arguments = ["--service:pollseconds=7", "/Service:AutoMountEnabled", "FALSE", "--app-flag", "Service:WriteBackendMode=Native"];
        let options = bind(&[base, argument_layer(&arguments.map(String::from))]).unwrap().options;
        assert_eq!((options.poll_seconds, options.auto_mount_enabled), (7, false));
        assert_eq!((options.backend_mode.as_str(), options.write_backend_mode.as_str()), ("Native", "Native"));
        assert_eq!(options.native_fs_host_path, None);
        assert!(bind(&[json(r#"{"Service":{"PollSeconds":"soon"}}"#)]).is_err());
    }

    #[test]
    fn the_shipped_settings_find_and_write_to_real_drives() {
        let shipped = include_str!("../appsettings.json");
        let options = bind(&[json(shipped)]).unwrap().options;
        assert!(options.enable_native_write && options.native_write_allow_raw_physical_devices && options.native_auto_discover_physical_drives);
        assert_eq!((options.poll_seconds, options.native_host_startup_timeout_seconds, options.native_host_stop_timeout_seconds), (2, 120, 30));
        assert_eq!(options.mount_letter_pool.len(), 23);
    }

    #[test]
    fn the_letter_pool_is_replaced_and_other_lists_merge() {
        let base = json(r#"{"Service":{"MountLetterPool":["D","E","F"],"NativeDeviceCandidates":["a","b"]}}"#);
        let local = json(r#"{"Service":{"MountLetterPool":["X"],"NativeDeviceCandidates":["c"]}}"#);
        let options = bind(&[base.clone(), local]).unwrap().options;
        assert_eq!(options.mount_letter_pool, ["X"]);
        assert_eq!(options.native_device_candidates, ["c", "b"]);
        let nested = json(r#"{"Service":{"MountLetterPool":[["X"]]}}"#);
        let error = bind(&[base, nested]).err().unwrap();
        assert_eq!(error.message(), "Service:MountLetterPool requires direct string array values.");
    }

    #[test]
    fn working_files_go_where_windows_can_keep_them() {
        let first = |portable: &str| runtime_folders(Path::new(portable), Some(Path::new(r"C:\Users\a\AppData\Local")))[0].to_string_lossy().into_owned();
        assert_eq!(first(r"D:\Tools\APFS Access\.apfsaccess-portable"), r"D:\Tools\APFS Access\.apfsaccess-portable\runtime");
        assert_eq!(first(r"C:\Users\a\OneDrive\Tools\.apfsaccess-portable"), r"C:\ApfsAccessScratch\AppRuntime");
        assert_eq!(first(r"C:\Users\john.smith\Documents\Tools\APFSAccess-2.0.0-win-x64-click-run\.apfsaccess-portable"), r"C:\ApfsAccessScratch\AppRuntime");
        let all = runtime_folders(Path::new(r"\\nas\tools\.apfsaccess-portable"), Some(Path::new(r"C:\Local")));
        assert_eq!(all.last().unwrap(), Path::new(r"C:\Local\ApfsAccessPortable\runtime"));
    }
}
