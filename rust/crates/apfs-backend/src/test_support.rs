//! Test helpers: D:-rooted temporary directories (the 1.0.7 `DTempDirectory`).

use std::path::PathBuf;

/// A directory `<root>\<prefix>-<guid>\<prefix>` under `%APFSACCESS_TEST_ROOT%` (default
/// `D:\Temp\ApfsAccessTests`), removed on drop.
///
/// The extra per-test level matters: the code under test pins every ancestor of a source, and
/// renaming a directory needs write access to its parent. With all tests directly under the
/// shared root, one test's ancestor pin on the root made other tests' renames fail with a
/// sharing violation once tests ran in parallel (xUnit ran each 1.0.7 class serially).
pub(crate) struct TempDir {
    outer: PathBuf,
    path: PathBuf,
}

impl TempDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let root = std::env::var("APFSACCESS_TEST_ROOT").unwrap_or_else(|_| r"D:\Temp\ApfsAccessTests".to_string());
        std::fs::create_dir_all(&root).expect("create test root");
        let outer = PathBuf::from(root).join(format!("{prefix}-{}", apfs_win::sentinels::new_guid_n()));
        let path = outer.join(prefix);
        std::fs::create_dir_all(&path).expect("create test directory");
        Self { outer, path }
    }

    pub(crate) fn path(&self) -> &str {
        self.path.to_str().expect("UTF-8 test path")
    }

    pub(crate) fn join(&self, name: &str) -> String {
        self.path.join(name).to_str().expect("UTF-8 test path").to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // A child process that was just stopped can hold its files for a moment longer.
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.outer).is_ok() || !self.outer.exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

/// The 1.0.7 tests' `ScriptRunner`: canned results in order, every argument vector recorded, and an
/// optional action run when a given call (1-based) arrives.
pub(crate) struct ScriptRunner {
    queue: std::sync::Mutex<std::collections::VecDeque<apfs_win::tool_runner::ToolRunResult>>,
    calls: std::sync::Mutex<Vec<Vec<String>>>,
}

impl ScriptRunner {
    pub(crate) fn new(results: &[(i32, &str, &str)]) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::build(results))
    }

    fn build(results: &[(i32, &str, &str)]) -> Self {
        let queue = results
            .iter()
            .map(|(exit_code, stdout, stderr)| apfs_win::tool_runner::ToolRunResult {
                exit_code: *exit_code,
                stdout: (*stdout).into(),
                stderr: (*stderr).into(),
            })
            .collect();
        Self { queue: std::sync::Mutex::new(queue), calls: std::sync::Mutex::new(Vec::new()) }
    }

    /// `AllArguments`.
    pub(crate) fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl apfs_win::tool_runner::ToolRunner for ScriptRunner {
    fn run(
        &self,
        _tool: &str,
        arguments: &[String],
        _cancel: &dyn apfs_win::cancel::CancellationSignal,
    ) -> Result<apfs_win::tool_runner::ToolRunResult, apfs_win::tool_runner::ToolRunError> {
        self.calls.lock().unwrap().push(arguments.to_vec());
        Ok(self.queue.lock().unwrap().pop_front().expect("ScriptRunner queue is empty"))
    }
}
