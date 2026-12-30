//! Where the programs that come with this one are.

use crate::dotnet::{combine, combine_all, file_exists, get_full_path};
use crate::ordinal::{is_white_space_only, starts_with_ignore_case};

pub const OBSERVER_EXE_NAME: &str = "ApfsObserver.exe";

/// `AppContext.BaseDirectory`: the directory of the running executable with a trailing `\`.
pub fn app_base_directory() -> String {
    let Ok(exe) = std::env::current_exe() else { return String::new() };
    let Some(parent) = exe.parent() else { return String::new() };
    let mut text = parent.display().to_string();
    if !text.ends_with('\\') && !text.ends_with('/') {
        text.push('\\');
    }
    text
}

/// `FirstExistingPath(candidate)`: the full path when it names an existing file.
fn first_existing_path(candidate: Option<&str>) -> Option<String> {
    let candidate = candidate.filter(|text| !is_white_space_only(text))?;
    let full = get_full_path(candidate).ok()?;
    file_exists(&full).then_some(full)
}

/// The program named in the settings if it exists, else the packaged one.
pub fn resolve_tool(configured: Option<&str>, exe_name: &str, base_directory: Option<&str>) -> Option<String> {
    first_existing_path(configured).or_else(|| resolve_packaged_tool(exe_name, base_directory))
}

/// `NativeApfsObserver.IsPackagedObserverPath(path, baseDirectory)`: the full path is the base
/// directory (trailing separators trimmed) or lies under it (OrdinalIgnoreCase prefix
/// followed by a separator).
pub fn is_packaged_observer_path(observer_path: Option<&str>, base_directory: Option<&str>) -> bool {
    let Some(observer_path) = observer_path.filter(|path| !is_white_space_only(path)) else { return false };
    let base = match base_directory {
        Some(base) => base.to_string(),
        None => app_base_directory(),
    };
    let (Ok(base), Ok(full)) = (get_full_path(&base), get_full_path(observer_path)) else { return false };
    let base = base.trim_end_matches(['\\', '/']);
    let base_units = base.encode_utf16().count();
    let full_units: Vec<u16> = full.encode_utf16().collect();
    if full_units.len() < base_units || !starts_with_ignore_case(&full, base) {
        return false;
    }
    full_units.len() == base_units || full_units[base_units] == u16::from(b'\\') || full_units[base_units] == u16::from(b'/')
}

/// Packaged-only resolution: `base\{exe}` then `base\native\{exe}`, the first that exists
/// **and** passes [`is_packaged_observer_path`] (callers then run
/// [`crate::paths::validate_local_file`]).
pub fn resolve_packaged_tool(exe_name: &str, base_directory: Option<&str>) -> Option<String> {
    let base = match base_directory {
        Some(base) => base.to_string(),
        None => app_base_directory(),
    };
    [combine(&base, exe_name), combine_all(&[&base, "native", exe_name])]
        .into_iter()
        .find(|path| file_exists(path) && is_packaged_observer_path(Some(path), Some(&base)))
}
