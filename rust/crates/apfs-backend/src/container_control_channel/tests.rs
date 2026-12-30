//! Port of `ContainerControlChannelTests`: a responder thread plays the container owner.

use super::*;
use crate::test_support::TempDir;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

fn token(c: char) -> String {
    c.to_string().repeat(64)
}

fn lines(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| v.to_string()).collect()
}

/// Polls for the published request (sharing violations while the sender holds it are retried).
fn read_published_request(request_path: &str, done: &AtomicBool) -> Option<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if done.load(Ordering::SeqCst) && !file_exists(request_path) {
            return None;
        }
        if file_exists(request_path) {
            match std::fs::read(request_path) {
                Ok(bytes) => return Some(bytes),
                Err(error) if error.raw_os_error() == Some(32) => {}
                Err(_) => {}
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    None
}

fn publish_response(request_path: &str, text: &str) {
    let response = format!("{request_path}.response");
    let temporary = format!("{response}.tmp-{}", new_guid_n());
    std::fs::write(&temporary, text.as_bytes()).unwrap();
    win::file_move(&temporary, &response, false).unwrap();
}

/// `RespondAsync`: checks the envelope shape, then answers with `outcome` / `code`.
fn respond(
    request_path: String,
    done: Arc<AtomicBool>,
    outcome: &'static str,
    code: &'static str,
    request_id_override: Option<String>,
    expected_lines: usize,
    extra_lines: Option<Vec<String>>,
) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let raw = read_published_request(&request_path, &done).expect("request published");
        let text = String::from_utf8(raw.clone()).unwrap();
        let fields: Vec<&str> = text.strip_suffix('\n').unwrap().split('\n').collect();
        assert_eq!(fields[0], PROTOCOL);
        assert_eq!(fields.len(), expected_lines);
        assert_eq!(fields[1].len(), 32);
        assert_eq!(fields[2].len(), 64);
        if let Some(extra) = extra_lines {
            assert_eq!(fields[5..].iter().map(|f| f.to_string()).collect::<Vec<_>>(), extra);
        }
        let id = request_id_override.unwrap_or_else(|| fields[1].to_string());
        publish_response(&request_path, &format!("{PROTOCOL}\n{id}\n{outcome}\n{code}\n"));
        raw
    })
}

// `send`'s own arguments plus the completion flag the test polls.
#[allow(clippy::too_many_arguments)]
fn send_in_thread(
    request_path: &str,
    token: String,
    action: ContainerControlAction,
    oid: u64,
    timeout: Duration,
    cancel: CancelToken,
    extra: Option<Vec<String>>,
    done: Arc<AtomicBool>,
) -> JoinHandle<Result<ContainerControlResult>> {
    let path = request_path.to_string();
    std::thread::spawn(move || {
        let result = send(&path, &token, action, oid, timeout, &cancel, extra.as_deref());
        done.store(true, Ordering::SeqCst);
        result
    })
}

fn assert_no_endpoints(request_path: &str) {
    assert!(!file_exists(request_path));
    assert!(!file_exists(&format!("{request_path}.response")));
    let directory = get_directory_name(request_path).unwrap();
    let prefix = format!("{}.tmp-", get_file_name(request_path));
    let leftovers: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

fn round_trip(
    action: ContainerControlAction,
    extra: Option<Vec<String>>,
    code: &'static str,
    expected_lines: usize,
    check_extra: bool,
) -> (ContainerControlResult, Vec<u8>) {
    let temp = TempDir::new("container-control");
    let request_path = temp.join("request.control");
    let done = Arc::new(AtomicBool::new(false));
    let sender = send_in_thread(
        &request_path,
        token('a'),
        action,
        101,
        Duration::from_secs(3),
        CancelToken::new(),
        extra.clone(),
        done.clone(),
    );
    let responder = respond(
        request_path.clone(),
        done,
        "ok",
        code,
        None,
        expected_lines,
        if check_extra { extra } else { None },
    );
    let result = sender.join().unwrap().unwrap();
    let raw = responder.join().unwrap();
    assert_no_endpoints(&request_path);
    (result, raw)
}

#[test]
fn accepts_only_matching_response_and_cleans_endpoints() {
    let (result, _) = round_trip(ContainerControlAction::Detach, None, "Detached", 5, false);
    assert!(result.success, "{}", result.code);
    assert_eq!(result.code, "Detached");
}

#[test]
fn rejects_mismatched_request_id_and_cleans_endpoints() {
    let temp = TempDir::new("container-control-correlation");
    let request_path = temp.join("request.control");
    let done = Arc::new(AtomicBool::new(false));
    let sender = send_in_thread(
        &request_path,
        token('b'),
        ContainerControlAction::Detach,
        102,
        Duration::from_secs(3),
        CancelToken::new(),
        None,
        done.clone(),
    );
    let responder = respond(request_path.clone(), done, "ok", "Detached", Some(new_guid_n()), 5, None);
    let result = sender.join().unwrap().unwrap();
    responder.join().unwrap();
    assert!(!result.success);
    assert_eq!(result.code, CODE_RESPONSE_INVALID);
    assert_no_endpoints(&request_path);
}

#[test]
fn times_out_and_removes_published_request() {
    let temp = TempDir::new("container-control-timeout");
    let request_path = temp.join("request.control");
    let result = send(
        &request_path,
        &token('c'),
        ContainerControlAction::Attach,
        103,
        Duration::from_millis(100),
        &CancelToken::new(),
        None,
    )
    .unwrap();
    assert!(!result.success);
    assert_eq!(result.code, CODE_RESPONSE_TIMEOUT);
    assert_no_endpoints(&request_path);
}

#[test]
fn cancel_after_publication_returns_ambiguous_failure_and_cleans_endpoints() {
    let temp = TempDir::new("container-control-cancel-published");
    let request_path = temp.join("request.control");
    let cancel = CancelToken::new();
    let done = Arc::new(AtomicBool::new(false));
    let sender = send_in_thread(
        &request_path,
        token('e'),
        ContainerControlAction::Attach,
        105,
        Duration::from_secs(3),
        cancel.clone(),
        None,
        done.clone(),
    );
    while !file_exists(&request_path) && !done.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(file_exists(&request_path), "control request completed before publication was observed");
    cancel.cancel();
    let result = sender.join().unwrap().unwrap();
    assert!(!result.success);
    assert_eq!(result.code, CODE_CANCELED_AFTER_PUBLISH);
    assert_no_endpoints(&request_path);
}

#[test]
fn cancel_before_publication_throws() {
    let temp = TempDir::new("container-control-cancel-early");
    let request_path = temp.join("request.control");
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = send(&request_path, &token('e'), ContainerControlAction::Attach, 105, Duration::from_secs(1), &cancel, None)
        .unwrap_err();
    assert!(error.is_cancelled());
    assert_no_endpoints(&request_path);
}

#[test]
fn refuses_reparse_point_parent() {
    let temp = TempDir::new("container-control-reparse");
    let target = temp.join("target");
    let link = temp.join("link");
    std::fs::create_dir_all(&target).unwrap();
    if std::os::windows::fs::symlink_dir(&target, &link).is_err() {
        // Creating symbolic links needs Developer Mode or the privilege; nothing to test.
        return;
    }
    let request_path = format!(r"{link}\request.control");
    let error = send(&request_path, &token('d'), ContainerControlAction::Detach, 104, Duration::from_secs(1), &CancelToken::new(), None)
        .unwrap_err();
    assert!(error.is_io_exception(), "{error}");
    assert!(!file_exists(&format!(r"{target}\request.control")));
}

#[test]
fn retries_locked_response_within_existing_timeout() {
    use std::os::windows::fs::OpenOptionsExt;
    let temp = TempDir::new("container-control-response-locked");
    let request_path = temp.join("request.control");
    let done = Arc::new(AtomicBool::new(false));
    let sender = send_in_thread(
        &request_path,
        token('a'),
        ContainerControlAction::Attach,
        101,
        Duration::from_secs(3),
        CancelToken::new(),
        None,
        done.clone(),
    );
    let raw = read_published_request(&request_path, &done).unwrap();
    let text = String::from_utf8(raw).unwrap();
    let request_id = text.split('\n').nth(1).unwrap().to_string();
    let response_path = format!("{request_path}.response");
    let temporary = format!("{response_path}.tmp-held");
    std::fs::write(&temporary, format!("{PROTOCOL}\n{request_id}\nok\nAttached\n")).unwrap();
    {
        // FileShare.Delete only: the sender's reads hit a sharing violation until released.
        let _held = std::fs::OpenOptions::new().read(true).share_mode(4).open(&temporary).unwrap();
        win::file_move(&temporary, &response_path, false).unwrap();
        let sharing = std::fs::read(&response_path).unwrap_err();
        assert_eq!(sharing.raw_os_error(), Some(32));
        std::thread::sleep(Duration::from_millis(150));
        assert!(!done.load(Ordering::SeqCst));
    }
    let result = sender.join().unwrap().unwrap();
    assert!(result.success, "{}", result.code);
    assert_eq!(result.code, "Attached");
    assert_no_endpoints(&request_path);
}

#[test]
fn non_sharing_response_error_still_propagates() {
    let temp = TempDir::new("container-control-response-reparse");
    let request_path = temp.join("request.control");
    let done = Arc::new(AtomicBool::new(false));
    let target = temp.join("response-target");
    std::fs::write(&target, format!("{PROTOCOL}\n")).unwrap();
    let probe = temp.join("probe-link");
    if std::os::windows::fs::symlink_file(&target, &probe).is_err() {
        return;
    }
    std::fs::remove_file(&probe).unwrap();
    let sender = send_in_thread(
        &request_path,
        token('b'),
        ContainerControlAction::Attach,
        101,
        Duration::from_secs(3),
        CancelToken::new(),
        None,
        done.clone(),
    );
    read_published_request(&request_path, &done).unwrap();
    std::os::windows::fs::symlink_file(&target, format!("{request_path}.response")).unwrap();
    let error = sender.join().unwrap().unwrap_err();
    assert!(error.is_io_exception(), "{error}");
    assert!(error.message().to_lowercase().contains("unsafe"), "{error}");
    assert_no_endpoints(&request_path);
    assert!(file_exists(&target));
}

fn refused(action: ContainerControlAction, extra: Option<Vec<String>>) {
    let temp = TempDir::new("container-control-refused");
    let request_path = temp.join("request.control");
    let error =
        send(&request_path, &token('e'), action, 101, Duration::from_secs(1), &CancelToken::new(), extra.as_deref()).unwrap_err();
    assert!(error.is_argument_exception(), "{error}");
    assert!(!file_exists(&request_path));
}

#[test]
fn bare_actions_refuse_trailing_lines() {
    refused(ContainerControlAction::SnapshotList, Some(lines(&["extra"])));
    refused(ContainerControlAction::Attach, Some(lines(&["trailing"])));
}

#[test]
fn argument_validation_precedes_any_io() {
    let cancel = CancelToken::new();
    let blank = send("  ", &token('a'), ContainerControlAction::Attach, 1, Duration::from_secs(1), &cancel, None).unwrap_err();
    assert_eq!(blank.message(), REQUEST_PATH_BLANK);
    for (t, oid, timeout) in [
        ("A".repeat(64), 1, Duration::from_secs(1)),
        (token('a'), 0, Duration::from_secs(1)),
        (token('a'), 1, Duration::ZERO),
        ("a".repeat(63), 1, Duration::from_secs(1)),
    ] {
        let error = send(r"D:\x\request.control", &t, ContainerControlAction::Attach, oid, timeout, &cancel, None).unwrap_err();
        assert_eq!(error.message(), ARGUMENTS_INVALID);
    }
}

#[test]
fn busy_endpoint_is_refused_without_touching_existing_files() {
    let temp = TempDir::new("container-control-busy");
    let request_path = temp.join("request.control");
    std::fs::write(format!("{request_path}.response"), b"stale").unwrap();
    let result =
        send(&request_path, &token('a'), ContainerControlAction::Attach, 1, Duration::from_secs(1), &CancelToken::new(), None)
            .unwrap();
    assert_eq!(result.code, CODE_ENDPOINT_BUSY);
    assert_eq!(std::fs::read(format!("{request_path}.response")).unwrap(), b"stale");
}
