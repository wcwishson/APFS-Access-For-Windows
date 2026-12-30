//! Journals of another copy of the app. The journal of a volume lies in the runtime folder, usually beside
//! the program, while the marker that says whether the last mount ended cleanly belongs to the user. After a
//! crash, a copy that was started from another folder would find the marker without the journal, and what
//! was accepted but had not reached the drive would be forgotten. So the folders are remembered, and such a
//! journal moves to the copy that runs now.

use std::fs;
use std::io::{Error, Result};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const FOLDERS: &str = "journal-folders.txt";
const MARKER: &str = "_Native.state";
const REMEMBERED: usize = 16;

fn same(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Moves the journals of volumes that were not closed cleanly from other copies' folders to `spool`, and
/// remembers `spool` for the next copy. `recovery` holds the markers.
pub(crate) fn gather(recovery: &Path, spool: &Path) -> Result<()> {
    let list = recovery.join(FOLDERS);
    let text = fs::read_to_string(&list).unwrap_or_default();
    let mut folders: Vec<PathBuf> = text.lines().filter(|line| !line.trim().is_empty()).map(PathBuf::from).collect();
    folders.retain(|folder| !same(folder, spool));
    let open = |marker: &fs::DirEntry| {
        let name = marker.file_name().to_string_lossy().into_owned();
        let is_clean = || fs::read_to_string(marker.path()).is_ok_and(|text| crate::unfinished::clean_checkpoint(&text).is_some());
        name.strip_suffix(MARKER).filter(|_| !is_clean()).map(str::to_string)
    };
    let keys: Vec<String> = fs::read_dir(recovery).into_iter().flatten().flatten().filter_map(|marker| open(&marker)).collect();
    for key in keys {
        let last_written = |root: &Path| -> Option<SystemTime> { fs::metadata(root.join(&key).join("write-ahead.wal")).ok()?.modified().ok() };
        // The journal of the crash is the one that was written last.
        let found = folders.iter().filter_map(|folder| Some((last_written(folder)?, folder))).max_by_key(|(written, _)| *written);
        let Some((written, folder)) = found else { continue };
        if last_written(spool).is_none_or(|own| own < written) {
            take(&folder.join(&key), &spool.join(&key))?;
        }
    }
    folders.insert(0, spool.to_path_buf());
    folders.truncate(REMEMBERED);
    let lines: String = folders.iter().map(|folder| format!("{}\n", folder.display())).collect();
    if lines == text { Ok(()) } else { fs::write(list, lines) }
}

/// Moves a folder of files, also to another drive. An older one in its place is kept beside it.
fn take(from: &Path, to: &Path) -> Result<()> {
    let new = |what: &str| to.with_file_name(format!("{}.{what}-{}", to.file_name().unwrap_or_default().to_string_lossy(), apfs_model::net::Guid::new_v4().to_n()));
    if to.exists() {
        fs::rename(to, new("older"))?;
    }
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    // Complete under another name first: half a journal must not look like a whole one.
    let copy = new("coming");
    fs::create_dir_all(&copy)?;
    for file in fs::read_dir(from)? {
        let file = file?;
        if !file.file_type()?.is_file() {
            return Err(Error::other(format!("'{}' holds something unexpected.", from.display())));
        }
        let place = copy.join(file.file_name());
        fs::copy(file.path(), &place)?;
        fs::File::options().write(true).open(place)?.sync_all()?;
    }
    fs::rename(&copy, to)?;
    // It counts here now. Left in the old place it could be used a second time.
    let done = from.with_extension("moved");
    fs::rename(from, &done).and_then(|()| fs::remove_dir_all(done))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journal_follows_after_a_crash_but_not_after_a_clean_end() {
        let root = std::env::temp_dir().join(format!("apfs-journals-{}", std::process::id()));
        let [recovery, first, second, third] = ["recovery", "first", "second", "third"].map(|name| root.join(name));
        [&recovery, &first, &second, &third].iter().for_each(|folder| fs::create_dir_all(folder).unwrap());
        let write = |spool: &Path, key: &str, text: &str| {
            fs::create_dir_all(spool.join(key)).unwrap();
            fs::write(spool.join(key).join("write-ahead.wal"), text).unwrap();
        };
        let read = |spool: &Path, key: &str| fs::read_to_string(spool.join(key).join("write-ahead.wal")).ok();
        let marker = |key: &str, text: &str| fs::write(recovery.join(format!("{key}{MARKER}")), text).unwrap();
        gather(&recovery, &first).unwrap();
        write(&first, "crashed", "accepted");
        write(&first, "clean", "done");
        marker("crashed", "dirty=1\nlastCommitXid=5\n");
        marker("clean", "dirty=0\nlastCommitXid=5\n");

        gather(&recovery, &second).unwrap();
        assert_eq!((read(&second, "crashed").as_deref(), read(&first, "crashed")), (Some("accepted"), None));
        assert_eq!((read(&second, "clean"), read(&first, "clean").as_deref()), (None, Some("done")));

        // The newest journal wins, and an older one in its place is kept.
        write(&third, "crashed", "old");
        std::thread::sleep(std::time::Duration::from_millis(30));
        write(&second, "crashed", "newer");
        gather(&recovery, &third).unwrap();
        assert_eq!(read(&third, "crashed").as_deref(), Some("newer"));
        assert!(fs::read_dir(&third).unwrap().flatten().any(|f| f.file_name().to_string_lossy().starts_with("crashed.older-")));
        gather(&recovery, &second).unwrap();
        gather(&recovery, &second).unwrap();
        assert_eq!(read(&second, "crashed").as_deref(), Some("newer"));
        let list = fs::read_to_string(recovery.join(FOLDERS)).unwrap();
        assert_eq!(list.lines().map(PathBuf::from).collect::<Vec<_>>(), [second, third, first]);
        fs::remove_dir_all(root).unwrap();
    }
}
