//! Which copy of a packaged program is used.

mod common;

use apfs_win::dotnet::get_full_path;
use apfs_win::tool_location::{is_packaged_observer_path, resolve_packaged_tool, resolve_tool};
use common::TestDir;

fn touch_exe(path: &str) {
    let parent = std::path::Path::new(path).parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    std::fs::write(path, [0x4D, 0x5A]).unwrap();
}

fn resolve(configured: Option<&str>, base: &str) -> Option<String> {
    resolve_tool(configured, "ApfsObserver.exe", Some(base))
}

#[test]
fn missing_everywhere_returns_none() {
    let temp = TestDir::new("observer-missing");
    let base = temp.join("empty-base");
    assert_eq!(resolve(None, &base), None);
    std::fs::create_dir_all(&base).unwrap();
    assert_eq!(resolve(None, &base), None);
}

#[test]
fn configured_path_wins_over_base_directory_candidates() {
    let temp = TestDir::new("observer-configured");
    let base = temp.join("base");
    touch_exe(&format!(r"{base}\ApfsObserver.exe"));
    let configured = temp.join(r"custom\Observer.exe");
    touch_exe(&configured);
    assert_eq!(resolve(Some(&configured), &base), Some(get_full_path(&configured).unwrap()));
}

#[test]
fn missing_configured_path_falls_through_to_base_directory() {
    let temp = TestDir::new("observer-fallback");
    let base = temp.join("base");
    let base_exe = format!(r"{base}\ApfsObserver.exe");
    touch_exe(&base_exe);
    assert_eq!(resolve(Some(&temp.join("does-not-exist.exe")), &base), Some(base_exe));
}

#[test]
fn base_directory_exe_beats_native_subdir() {
    let temp = TestDir::new("observer-basedir");
    let base = temp.join("base");
    let base_exe = format!(r"{base}\ApfsObserver.exe");
    touch_exe(&base_exe);
    touch_exe(&format!(r"{base}\native\ApfsObserver.exe"));
    assert_eq!(resolve(None, &base), Some(base_exe));
}

#[test]
fn native_subdir_is_used_but_nothing_outside_the_base() {
    let temp = TestDir::new("observer-native");
    let repo = temp.join("repo");
    let base = format!(r"{repo}\bin");
    std::fs::create_dir_all(&base).unwrap();
    touch_exe(&format!(r"{repo}\build\ApfsAccess.ApfsRwEngine\Release\ApfsObserver.exe"));
    touch_exe(&format!(r"{repo}\artifacts\native\Release\ApfsObserver.exe"));
    assert_eq!(resolve(None, &base), None);
    let native_exe = format!(r"{base}\native\ApfsObserver.exe");
    touch_exe(&native_exe);
    assert_eq!(resolve(None, &base), Some(native_exe));
}

#[test]
fn provenance_packaged_path_is_under_base_override_is_not() {
    let temp = TestDir::new("provenance");
    let packaged_base = temp.join("pkgbase");
    let packaged_exe = format!(r"{packaged_base}\ApfsObserver.exe");
    touch_exe(&packaged_exe);
    let override_exe = temp.join("elsewhere.exe");
    touch_exe(&override_exe);
    let resolved = resolve(None, &packaged_base).unwrap();
    assert_eq!(resolved, packaged_exe);
    assert!(is_packaged_observer_path(Some(&resolved), Some(&packaged_base)));
    assert!(!is_packaged_observer_path(Some(&override_exe), Some(&packaged_base)));
}

#[test]
fn packaged_tool_resolution_ignores_everything_outside_the_base() {
    let temp = TestDir::new("packaged-tool");
    let base = temp.join("base");
    std::fs::create_dir_all(&base).unwrap();
    touch_exe(&temp.join(r"repo\build\ApfsAccess.ApfsRwEngine\Release\DriveCheck.exe"));
    assert_eq!(resolve_packaged_tool("DriveCheck.exe", Some(&base)), None);
    let native = format!(r"{base}\native\DriveCheck.exe");
    touch_exe(&native);
    assert_eq!(resolve_packaged_tool("DriveCheck.exe", Some(&base)), Some(native));
    let direct = format!(r"{base}\DriveCheck.exe");
    touch_exe(&direct);
    assert_eq!(resolve_packaged_tool("DriveCheck.exe", Some(&base)), Some(direct));
}
