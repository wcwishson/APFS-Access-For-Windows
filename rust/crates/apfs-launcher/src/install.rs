//! Unpacks the program and decides where it keeps its files.

use std::fs;
use std::io::{Error, Result};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use apfs_model::net::{hex_upper, sha256};
use apfs_win::sentinels::new_guid_n;

use crate::package::{self, File};

const REPARSE_POINT: u32 = 0x400;
/// Beside the unpacked program: the launcher and the folder for everything the program writes.
const ORIGIN: &str = "origin.txt";

fn name_of(package: &[u8]) -> String {
    format!("payload-{}", &hex_upper(&sha256(package))[..16])
}

/// Exactly these files are in the folder, unchanged and without links.
fn holds(folder: &Path, files: &[File]) -> bool {
    fn count(folder: &Path) -> Option<usize> {
        let mut found = 0;
        for entry in fs::read_dir(folder).ok()? {
            let entry = entry.ok()?;
            let metadata = entry.metadata().ok()?;
            if metadata.file_attributes() & REPARSE_POINT != 0 {
                return None;
            }
            found += if metadata.is_dir() { count(&entry.path())? } else { 1 };
        }
        Some(found)
    }
    let is_plain = fs::symlink_metadata(folder).is_ok_and(|m| m.file_attributes() & REPARSE_POINT == 0);
    is_plain
        && count(folder) == Some(files.len())
        && files.iter().all(|(name, content)| fs::read(folder.join(name)).is_ok_and(|found| found == *content))
}

/// The unpacked program below `root`, if it is there and complete.
pub fn installed(package: &[u8], root: &Path) -> Result<Option<PathBuf>> {
    let folder = root.join(name_of(package));
    Ok(holds(&folder, &package::unpack(package)?).then_some(folder))
}

/// Unpacks the program below `root` unless it is there already. A folder appears under its final
/// name only when it is complete.
pub fn install(package: &[u8], root: &Path) -> Result<PathBuf> {
    let files = package::unpack(package)?;
    let folder = root.join(name_of(package));
    if holds(&folder, &files) {
        return Ok(folder);
    }
    let staging = root.join(format!("staging-{}", new_guid_n()));
    let unpacked = files.iter().try_for_each(|(name, content)| {
        let file = staging.join(name);
        fs::create_dir_all(file.parent().unwrap_or(root))?;
        fs::write(file, content)
    });
    let unpacked = unpacked.and_then(|()| {
        if folder.exists() {
            let text = "Files of APFS Access were changed while it is running. Quit APFS Access and start it again.";
            fs::rename(&folder, root.join(format!("stale-{}", new_guid_n()))).map_err(|error| Error::new(error.kind(), text))?;
        }
        fs::rename(&staging, &folder)
    });
    if let Err(error) = unpacked {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    Ok(folder)
}

/// Deletes the unpacked programs of other versions, as far as nothing uses them.
pub fn clean(root: &Path, keep: &Path) {
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_ours = ["payload-", "staging-", "stale-"].iter().any(|start| name.starts_with(start));
        if !is_ours || entry.path() == keep || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        // A folder with a running program cannot be renamed, and is then left whole.
        let old = root.join(format!("stale-{}", new_guid_n()));
        if fs::rename(entry.path(), &old).is_ok() {
            let _ = fs::remove_dir_all(old);
        }
    }
}

/// The folder for everything the program writes: the first that was used before, otherwise the
/// first that can be used. Earlier versions unpacked the program there as well.
pub fn data_folder(launcher: &Path) -> Result<PathBuf> {
    if let Some(chosen) = std::env::var_os("APFSACCESS_PORTABLE_ROOT").filter(|root| !root.is_empty()) {
        return std::path::absolute(chosen);
    }
    let beside = launcher.parent().map(|folder| folder.join(".apfsaccess-portable"));
    let drive = launcher.ancestors().last().map(|root| root.join("ApfsAccessScratch").join("PortablePayload"));
    let user = std::env::var_os("LOCALAPPDATA").map(|folder| PathBuf::from(folder).join("ApfsAccessPortable"));
    let folders: Vec<PathBuf> = [beside, drive, user].into_iter().flatten().collect();
    let used = folders.iter().find(|folder| folder.join("runtime").is_dir());
    let usable = || folders.iter().find(|folder| fs::create_dir_all(folder.join("runtime")).is_ok());
    used.or_else(usable).cloned().ok_or_else(|| Error::other("APFS Access found no folder it can write to."))
}

/// Remembers launcher and data folder for a program that is started without the launcher, as the
/// command line does.
pub fn write_origin(root: &Path, launcher: &Path, data: &Path) -> Result<()> {
    let text = format!("{}\n{}\n", launcher.display(), data.display());
    let file = root.join(ORIGIN);
    if fs::read_to_string(&file).is_ok_and(|found| found == text) { Ok(()) } else { fs::write(file, text) }
}

/// Launcher and data folder of the unpacked program in `program`.
pub fn origin(program: &Path) -> Option<(PathBuf, PathBuf)> {
    let is_unpacked = program.file_name()?.to_string_lossy().starts_with("payload-");
    let text = fs::read_to_string(program.parent().filter(|_| is_unpacked)?.join(ORIGIN)).ok()?;
    let (launcher, data) = text.trim_end().split_once('\n')?;
    Some((launcher.into(), data.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("apfs-launcher-{name}-{}", new_guid_n()));
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn package_of(files: &[(&str, &str)]) -> Vec<u8> {
        let source = folder("source");
        for (name, text) in files {
            fs::create_dir_all(source.join(name).parent().unwrap()).unwrap();
            fs::write(source.join(name), text).unwrap();
        }
        let package = package::pack(&source).unwrap();
        assert_eq!(package, package::pack(&source).unwrap());
        fs::remove_dir_all(source).unwrap();
        package
    }

    fn folders(root: &Path) -> usize {
        fs::read_dir(root).unwrap().count()
    }

    #[test]
    fn a_changed_missing_or_added_file_is_repaired() {
        let root = folder("install");
        let package = package_of(&[("app.exe", "program"), ("licenses/a.txt", "text"), ("empty", "")]);
        assert_eq!(installed(&package, &root).unwrap(), None);
        let program = install(&package, &root).unwrap();
        assert_eq!(fs::read_to_string(program.join("licenses/a.txt")).unwrap(), "text");
        let changes: [&dyn Fn(); 3] = [
            &|| fs::write(program.join("app.exe"), "prOgram").unwrap(),
            &|| fs::remove_file(program.join("licenses/a.txt")).unwrap(),
            &|| fs::write(program.join("licenses/version.dll"), "planted").unwrap(),
        ];
        for change in changes {
            change();
            assert_eq!(installed(&package, &root).unwrap(), None);
            assert_eq!(install(&package, &root).unwrap(), program);
            assert_eq!(installed(&package, &root).unwrap(), Some(program.clone()));
        }
        clean(&root, &program);
        assert_eq!(folders(&root), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_unused_old_versions_are_deleted() {
        let root = folder("clean");
        let old = install(&package_of(&[("app.exe", "1")]), &root).unwrap();
        let new = install(&package_of(&[("app.exe", "2")]), &root).unwrap();
        fs::create_dir_all(root.join("runtime")).unwrap();
        let running = fs::File::open(old.join("app.exe")).unwrap();
        clean(&root, &new);
        assert!(old.join("app.exe").exists());
        drop(running);
        clean(&root, &new);
        assert!(!old.exists() && new.exists() && root.join("runtime").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_damaged_package_is_refused() {
        let good = package_of(&[("a", "one"), ("b/c", "two")]);
        assert_eq!(package::unpack(&good).unwrap(), [("a".to_string(), b"one".to_vec()), ("b/c".to_string(), b"two".to_vec())]);
        let replaced = |from: &str, to: &str| {
            let at = good.windows(from.len()).position(|w| w == from.as_bytes()).unwrap();
            let mut bad = good.clone();
            bad[at..at + from.len()].copy_from_slice(to.as_bytes());
            bad
        };
        for bad in [&[][..], &good[..20], &good[..good.len() - 1], &replaced("b/c", "../"), &replaced("3 a", "9 a"), &replaced("3 a", "2 a")] {
            assert!(package::unpack(bad).is_err());
        }
    }

    #[test]
    fn a_program_finds_its_launcher_and_its_files() {
        let root = folder("origin");
        let data = root.join("beside");
        fs::create_dir_all(data.join(".apfsaccess-portable/runtime")).unwrap();
        let launcher = data.join("APFS Access.exe");
        let found = data_folder(&launcher).unwrap();
        assert_eq!(found, data.join(".apfsaccess-portable"));
        write_origin(&root, &launcher, &found).unwrap();
        assert_eq!(origin(&root.join("payload-1")), Some((launcher, found)));
        assert_eq!(origin(&root.join("other")), None);
        fs::remove_dir_all(root).unwrap();
    }
}
