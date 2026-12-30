//! Port of `ObserverRunnerHardeningTests` (real processes, no GUI) plus the runner's
//! error-path contract: exact exception texts, cancellation, tree termination, input.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use apfs_win::tool_runner::{
    DEFAULT_KILL_GRACE_PERIOD, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_TIMEOUT, KILL_GRACE_OUT_OF_RANGE, MAX_OUTPUT_BYTES_OUT_OF_RANGE,
    NO_CREDENTIAL_TRANSPORT, OBSERVER_PATH_BLANK, OUTPUT_NOT_UTF8,
};
use apfs_win::{CancellationSignal, NeverCancelled, ProcessToolRunner, ToolInput, ToolRunError, ToolRunOptions, ToolRunResult, ToolRunner};
use common::{child_exe, pid_absent, spin_until, system_exe, TestDir};

fn with_options(options: ToolRunOptions) -> ProcessToolRunner {
    ProcessToolRunner { options }
}

trait RunSimple {
    fn run_simple(&self, tool: &str, arguments: &[String]) -> Result<ToolRunResult, ToolRunError>;
}

impl RunSimple for ProcessToolRunner {
    fn run_simple(&self, tool: &str, arguments: &[String]) -> Result<ToolRunResult, ToolRunError> {
        self.run(tool, arguments, &NeverCancelled)
    }
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}

fn runner_with(timeout: Duration, max_output_bytes: i64) -> ProcessToolRunner {
    with_options(ToolRunOptions { timeout, max_output_bytes, ..ToolRunOptions::default() })
}

/// `ParsePid(message)`: the number after `pid`.
fn parse_pid(message: &str) -> u32 {
    let tail = message.split("(pid ").nth(1).unwrap_or_else(|| panic!("no pid in {message:?}"));
    tail.split(')').next().unwrap().parse().unwrap()
}

fn strict_utf8(stderr: bool) {
    let directory = TestDir::new("observer-utf8");
    let path = directory.join("wire.bin");
    let runner = ProcessToolRunner::new();
    let arguments = if stderr { args(&["/d", "/c", "type", &path, "1>&2"]) } else { args(&["/d", "/c", "type", &path]) };
    std::fs::write(&path, "legal~\u{FFFD}\u{1F600}".as_bytes()).unwrap();
    let result = runner.run_simple("cmd.exe", &arguments).unwrap();
    assert_eq!(if stderr { &result.stderr } else { &result.stdout }, "legal~\u{FFFD}\u{1F600}");
    std::fs::write(&path, [0xED, 0xA0, 0x80]).unwrap();
    match runner.run_simple("cmd.exe", &arguments) {
        Err(ToolRunError::InvalidData(message)) => assert_eq!(message, OUTPUT_NOT_UTF8),
        other => panic!("expected InvalidDataException, got {other:?}"),
    }
}

#[test]
fn strict_utf8_protocol_preserves_literal_replacement_and_rejects_malformed_bytes_stdout() {
    strict_utf8(false);
}

#[test]
fn strict_utf8_protocol_preserves_literal_replacement_and_rejects_malformed_bytes_stderr() {
    strict_utf8(true);
}

#[test]
fn utf8_bom_is_kept_as_u_feff() {
    let result = ProcessToolRunner::new().run_simple(&child_exe(), &args(&["--stdout-bytes", "efbbbf6869", "--exit", "0"])).unwrap();
    assert_eq!(result.stdout, "\u{FEFF}hi");
}

#[test]
fn runner_defaults_match_csharp() {
    let options = ToolRunOptions::default();
    assert_eq!(options.max_output_bytes, 64 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_OUTPUT_BYTES, 64 * 1024 * 1024);
    assert_eq!(options.timeout, Duration::from_secs(60));
    assert_eq!(DEFAULT_TIMEOUT, Duration::from_secs(60));
    assert_eq!(options.kill_grace_period, Duration::from_secs(2));
    assert_eq!(DEFAULT_KILL_GRACE_PERIOD, Duration::from_secs(2));
}

#[test]
fn parallel_short_output_always_captures_content_and_exit() {
    const COUNT: usize = 24;
    let results: Vec<ToolRunResult> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..COUNT)
            .map(|index| {
                scope.spawn(move || {
                    ProcessToolRunner::new().run_simple("cmd.exe", &args(&["/d", "/c", "echo", &format!("observer-output-{index}")])).unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|handle| handle.join().unwrap()).collect()
    });
    for (index, result) in results.iter().enumerate() {
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, format!("observer-output-{index}\r\n"));
        assert_eq!(result.stderr, "");
    }
}

#[test]
fn hanging_process_with_short_timeout_throws_timeout_and_kills_tree() {
    let runner = runner_with(Duration::from_secs(2), DEFAULT_MAX_OUTPUT_BYTES);
    let ping = system_exe("PING.EXE");
    assert!(std::path::Path::new(&ping).exists(), "Windows ping binary is missing: {ping}");
    let error = runner.run_simple(&ping, &args(&["-n", "30", "127.0.0.1"])).unwrap_err();
    let ToolRunError::Timeout(message) = &error else { panic!("expected TimeoutException, got {error:?}") };
    let pid = parse_pid(message);
    assert_eq!(message, &format!("ApfsObserver.exe (pid {pid}) did not complete within 2 seconds; owned process exit confirmed."));
    assert!(spin_until(Duration::from_secs(5), || pid_absent(pid)), "process {pid} is still alive after timeout kill");
}

#[test]
fn timeout_terminates_descendants_holding_the_output_pipes() {
    let root = TestDir::new("observer-tree");
    let ready = root.join("sleeper.txt");
    let runner = runner_with(Duration::from_secs(2), DEFAULT_MAX_OUTPUT_BYTES);
    let error = runner.run_simple(&child_exe(), &args(&["--spawn-sleeper", &ready, "--sleep", "30000"])).unwrap_err();
    assert!(matches!(error, ToolRunError::Timeout(_)), "{error:?}");
    let sleeper: u32 = std::fs::read_to_string(&ready).unwrap().parse().unwrap();
    assert!(spin_until(Duration::from_secs(5), || pid_absent(sleeper)), "descendant {sleeper} survived the tree kill");
}

#[test]
fn output_cap_with_tiny_limit_kills_and_throws() {
    let runner = runner_with(Duration::from_secs(20), 1024);
    let error = runner
        .run_simple("cmd.exe", &args(&["/c", "for", "/L", "%i", "in", "(1,1,100000)", "do", "@echo", "line-%i01234567890123456789"]))
        .unwrap_err();
    let ToolRunError::OutputLimit(message) = &error else { panic!("expected InvalidOperationException, got {error:?}") };
    assert!(message.contains("MaxOutputBytes"), "{message}");
    let pid = parse_pid(message);
    assert_eq!(message, &format!("ApfsObserver.exe (pid {pid}) exceeded MaxOutputBytes (1024 bytes); owned process stopped."));
}

#[test]
fn parallel_stdout_stderr_flood_completes_without_deadlock() {
    let runner = runner_with(Duration::from_secs(60), DEFAULT_MAX_OUTPUT_BYTES);
    let result = runner
        .run_simple("cmd.exe", &args(&["/c", "for", "/L", "%i", "in", "(1,1,20000)", "do", "@(echo", "out-%i", "&", "echo", "err-%i", "1>&2)"]))
        .unwrap();
    assert_eq!(result.exit_code, 0);
    assert!(result.stdout.contains("out-20000"));
    assert!(result.stderr.contains("err-20000"));
}

#[test]
fn large_single_stream_output_is_captured_whole() {
    let result = ProcessToolRunner::new().run_simple(&child_exe(), &args(&["--flood", "3000000", "--exit", "0"])).unwrap();
    assert_eq!(result.stdout.len(), 3_000_000);
}

#[test]
fn exit_code_and_both_streams_are_returned() {
    let result =
        ProcessToolRunner::new().run_simple(&child_exe(), &args(&["--stdout", "out text", "--stderr", "err text", "--exit", "5"])).unwrap();
    assert_eq!(result.exit_code, 5);
    assert_eq!(result.stdout, "out text");
    assert_eq!(result.stderr, "err text");
    let negative = ProcessToolRunner::new().run_simple(&child_exe(), &args(&["--exit", "-2"])).unwrap();
    assert_eq!(negative.exit_code, -2);
}

#[test]
fn caller_cancellation_stops_the_process_and_reports_confirmed_exit() {
    let cancel = AtomicBool::new(false);
    let ping = system_exe("PING.EXE");
    let outcome = std::thread::scope(|scope| {
        let worker = scope.spawn(|| ProcessToolRunner::new().run(&ping, &args(&["-n", "30", "127.0.0.1"]), &cancel));
        std::thread::sleep(Duration::from_millis(300));
        cancel.store(true, Ordering::SeqCst);
        worker.join().unwrap()
    });
    let error = outcome.unwrap_err();
    let ToolRunError::Canceled(message) = &error else { panic!("expected OperationCanceledException, got {error:?}") };
    let pid = parse_pid(message);
    assert_eq!(message, &format!("ApfsObserver.exe (pid {pid}) cancelled; owned process exit confirmed."));
    assert!(spin_until(Duration::from_secs(5), || pid_absent(pid)));
}

#[test]
fn already_cancelled_token_fails_before_start() {
    let cancel = AtomicBool::new(true);
    assert!(cancel.is_cancelled());
    match ProcessToolRunner::new().run(&child_exe(), &[], &cancel) {
        Err(ToolRunError::Canceled(message)) => assert_eq!(message, "The operation was canceled."),
        other => panic!("{other:?}"),
    }
}

#[test]
fn argument_validation_matches_csharp_texts() {
    match ProcessToolRunner::new().run_simple("  ", &[]) {
        Err(ToolRunError::Argument(message)) => assert_eq!(message, OBSERVER_PATH_BLANK),
        other => panic!("{other:?}"),
    }
    match runner_with(Duration::from_secs(1), 0).run_simple(&child_exe(), &[]) {
        Err(ToolRunError::Argument(message)) => assert_eq!(message, MAX_OUTPUT_BYTES_OUT_OF_RANGE),
        other => panic!("{other:?}"),
    }
    let zero_grace = with_options(ToolRunOptions { kill_grace_period: Duration::ZERO, ..ToolRunOptions::default() });
    match zero_grace.run_simple(&child_exe(), &[]) {
        Err(ToolRunError::Argument(message)) => assert_eq!(message, KILL_GRACE_OUT_OF_RANGE),
        other => panic!("{other:?}"),
    }
}

#[test]
fn missing_tool_reports_dotnet_start_error() {
    let root = TestDir::new("observer-missing");
    let tool = root.join("absent.exe");
    match ProcessToolRunner::new().run_simple(&tool, &[]) {
        Err(ToolRunError::Start { code, message }) => {
            assert_eq!(code, 2);
            assert_eq!(
                message,
                format!(
                    "An error occurred trying to start process '{tool}' with working directory '{}'. The system cannot find the file specified.",
                    root.path()
                )
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn input_is_written_to_stdin_then_closed() {
    let payload = b"credential-bytes".to_vec();
    let result = ProcessToolRunner::new().run_with_input(&child_exe(), &args(&["--echo-stdin", "--exit", "0"]), &payload, &NeverCancelled).unwrap();
    assert_eq!(result.stdout, "credential-bytes");
}

#[test]
fn runner_without_transport_refuses_input() {
    struct Plain;
    impl ToolRunner for Plain {
        fn run(&self, _: &str, _: &[String], _: &dyn CancellationSignal) -> Result<ToolRunResult, ToolRunError> {
            unreachable!()
        }
    }
    let input: &dyn ToolInput = &b"x".to_vec();
    match Plain.run_with_input("x", &[], input, &NeverCancelled) {
        Err(ToolRunError::NotSupported(message)) => assert_eq!(message, NO_CREDENTIAL_TRANSPORT),
        other => panic!("{other:?}"),
    }
}
