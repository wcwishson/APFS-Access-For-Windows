//! What earlier mounts left behind. A volume may only be changed outside its mount program when
//! that program finished: accepted writes that still wait to be replayed would otherwise meet a
//! container that has moved on.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use apfs_backend::native_recovery_storage::build_recovery_storage_key;
use apfs_backend::Result;
use apfs_model::net::parse_canonical_u64;

/// The checkpoint named by the marker of a mount that ended cleanly.
pub(crate) fn clean_checkpoint(marker: &str) -> Option<u64> {
    let xid = marker.strip_prefix("dirty=0\nlastCommitXid=")?.strip_suffix('\n')?;
    parse_canonical_u64(xid).filter(|xid| *xid != 0)
}

fn folder(variable: &str) -> Option<PathBuf> {
    std::env::var_os(variable).filter(|root| !root.is_empty()).map(PathBuf::from)
}

/// Whether the last mount of the volume, if any, wrote everything it had accepted.
/// `checkpoint` is the newest one in the container.
pub(crate) fn is_finished(recovery_identity: &str, checkpoint: u64) -> Result<bool> {
    let roots = (folder("APFSACCESS_SPOOL_ROOT"), folder("APFSACCESS_RECOVERY_ROOT"));
    finished_in(roots.0.as_deref(), roots.1.as_deref(), &build_recovery_storage_key(recovery_identity)?, checkpoint)
}

fn finished_in(spool: Option<&Path>, recovery: Option<&Path>, key: &str, checkpoint: u64) -> Result<bool> {
    let marker = match recovery.map(|root| std::fs::read(root.join(format!("{key}_Native.state")))) {
        None => None,
        Some(Ok(bytes)) => Some(bytes),
        Some(Err(error)) if error.kind() == ErrorKind::NotFound => None,
        Some(Err(error)) => return Err(error.into()),
    };
    let closed = match &marker {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes).unwrap_or_default();
            if !clean_checkpoint(text).is_some_and(|xid| xid <= checkpoint) {
                return Ok(false);
            }
            true
        }
        None => false,
    };
    // A shortened journal leaves helper files next to it. Without the journal in its place they are all there is of it.
    // Without a marker the journal was written for another user of Windows or on another PC. The program that
    // changes the drive reads the journal itself and refuses when something in it still waits.
    let whole = (closed || marker.is_none()) && spool.is_some_and(|root| root.join(key).join("write-ahead.wal").is_file());
    let files = match spool.map(|root| std::fs::read_dir(root.join(key))) {
        None => return Ok(true),
        Some(Err(error)) if error.kind() == ErrorKind::NotFound => return Ok(true),
        Some(files) => files?,
    };
    for file in files {
        let file = file?;
        // The journal keeps its last entries after a clean end; the payload files must be empty.
        let name = file.file_name().to_string_lossy().into_owned();
        let journal = name == "write-ahead.wal" || name.starts_with("write-ahead.wal.compact.");
        let settled = if journal { whole || name == "write-ahead.wal" && file.metadata()?.len() == 0 } else { file.metadata()?.len() == 0 };
        if !file.file_type()?.is_file() || !settled {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cleanly_ended_mounts_are_finished() {
        let root = std::env::temp_dir().join(format!("apfs-unfinished-{}", std::process::id()));
        let (spool, recovery) = (root.join("spool"), root.join("recovery"));
        std::fs::create_dir_all(spool.join("key")).unwrap();
        std::fs::create_dir_all(&recovery).unwrap();
        let finished = || finished_in(Some(&spool), Some(&recovery), "key", 10).unwrap();
        let marker = |text: &str| std::fs::write(recovery.join("key_Native.state"), text).unwrap();
        let wal = spool.join("key").join("write-ahead.wal");
        let payload = spool.join("key").join("payload-spool.bin");

        assert!(finished(), "never mounted for writing");
        std::fs::write(&wal, "").unwrap();
        assert!(finished());
        std::fs::write(&wal, "entries").unwrap();
        assert!(finished(), "a journal of another user or PC, which the changing program judges");
        std::fs::write(&payload, "data").unwrap();
        assert!(!finished(), "waiting file contents without a marker");
        std::fs::remove_file(&payload).unwrap();
        marker("dirty=0\nlastCommitXid=10\n");
        assert!(finished());
        for bad in ["dirty=1\nlastCommitXid=10\n", "dirty=0\nlastCommitXid=11\n", "dirty=0\nlastCommitXid=010\n", "dirty=0\nlastCommitXid=0\n", "dirty=0", ""] {
            marker(bad);
            assert!(!finished(), "{bad:?}");
        }
        marker("dirty=0\nlastCommitXid=9\n");
        std::fs::write(&payload, "").unwrap();
        assert!(finished());
        std::fs::write(&payload, "data").unwrap();
        assert!(!finished(), "waiting file contents");
        std::fs::remove_file(&payload).unwrap();
        let intent = spool.join("key").join("write-ahead.wal.compact.intent");
        std::fs::write(&intent, "done").unwrap();
        std::fs::write(spool.join("key").join("write-ahead.wal.compact.predecessor.7"), "").unwrap();
        assert!(finished(), "a journal that was shortened");
        std::fs::rename(&wal, spool.join("key").join("write-ahead.wal.compact.predecessor.8")).unwrap();
        assert!(!finished(), "a journal that was being shortened");
        std::fs::rename(spool.join("key").join("write-ahead.wal.compact.predecessor.8"), &wal).unwrap();
        marker("dirty=1\nlastCommitXid=9\n");
        assert!(!finished(), "shortened, but not ended cleanly");
        marker("dirty=0\nlastCommitXid=9\n");
        std::fs::create_dir(spool.join("key").join("other")).unwrap();
        assert!(!finished());
        std::fs::remove_dir_all(root).unwrap();
    }
}
