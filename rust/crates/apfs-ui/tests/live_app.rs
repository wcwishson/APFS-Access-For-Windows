//! The whole program on a private copy of an image file: started in the background as the command
//! line does, it mounts, answers the pipe, refuses a second copy and quits on request.
//!
//! Ignored by default; needs the variables of `apfs-service/tests/live_service.rs`, then
//! `cargo test -p apfs-ui --test live_app -- --ignored --nocapture`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use apfs_ipc::cancel::{Linked, NeverCancelled};
use apfs_ipc::codec;
use apfs_ipc::constants::{commands, message_types, schema};
use apfs_ipc::messages::{ControlOperationRequestPayload, OperationResultPayload, StatusChangedPayload};
use apfs_ipc::pipe::NamedPipeMessageClient;
use apfs_json::NetDateTime as DateTime;
use apfs_model::net::Guid;

fn setting(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} is not set")))
}

/// Ends the program when the test fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[test]
#[ignore = "needs WinFsp, a native build and an APFS image"]
fn the_program_runs_in_the_background_until_it_is_told_to_quit() {
    let root = setting("APFSACCESS_LIVE_ROOT").join(format!("app-{}", std::process::id()));
    let (package, runtime, recovery) = (root.join("package"), root.join("runtime"), root.join("recovery"));
    for folder in [&package.join("native"), &runtime, &recovery] {
        std::fs::create_dir_all(folder).unwrap();
    }
    let program = package.join("ApfsAccess.Tray.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_apfs-tray"), &program).unwrap();
    for tool in ["ApfsAccess.FsHost.exe", "ApfsObserver.exe"] {
        std::fs::copy(setting("APFSACCESS_LIVE_TOOLS").join(tool), package.join("native").join(tool)).unwrap();
    }
    let image = root.join("live.img");
    std::fs::copy(setting("APFSACCESS_LIVE_IMAGE"), &image).unwrap();
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../apfs-service/appsettings.json");
    let mut settings: serde_json::Value = serde_json::from_slice(&std::fs::read(shipped).unwrap()).unwrap();
    settings["Service"]["NativeDeviceCandidates"] = serde_json::json!([image]);
    settings["Service"]["NativeAutoDiscoverPhysicalDrives"] = false.into();
    settings["Service"]["NativeWriteAllowRawPhysicalDevices"] = false.into();
    settings["Service"]["MountLetterPool"] = serde_json::json!(["R"]);
    std::fs::write(package.join("appsettings.json"), settings.to_string()).unwrap();
    assert!(!Path::new("R:\\").exists(), "drive R: is in use");

    let id = Guid::new_v4().to_n();
    // An update waits for these reports of the new version.
    let (token, receipt) = ("0A".repeat(32), root.join("receipt.json"));
    let start = || {
        let mut command = Command::new(&program);
        command.args(["--private-instance", &id, "--background"]).stderr(Stdio::piped());
        command.env("APFSACCESS_RUNTIME_ROOT", &runtime).env("APFSACCESS_RECOVERY_ROOT", &recovery);
        command.env("APFSACCESS_UPDATE_TOKEN", &token).env("APFSACCESS_UPDATE_EXPECTED_VERSION", env!("CARGO_PKG_VERSION"));
        command.env("APFSACCESS_UPDATE_RECEIPT_PATH", &receipt);
        command.spawn().unwrap()
    };
    let clock = Instant::now();
    let mut running = Running(start());
    let client = NamedPipeMessageClient::connect(&format!("ApfsAccess.Private.{id}"), 10_000, &NeverCancelled).unwrap();
    let read = || {
        let limit = Linked::with_timeout(&NeverCancelled, Duration::from_secs(60));
        client.read_message(&limit).unwrap().expect("the app closed the connection")
    };
    loop {
        let message = read();
        let status = Some(&message).filter(|m| m.message_type == message_types::STATUS_CHANGED);
        if status.and_then(codec::try_get_payload::<StatusChangedPayload>).is_some_and(|s| s.mount_points == ["R:\\"] && s.write_enabled) {
            break;
        }
    }
    println!("mounted after {:?}", clock.elapsed());
    std::fs::write("R:\\from the app.txt", "x").unwrap();

    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&receipt).unwrap()).unwrap();
    assert_eq!((report["phase"].as_str(), report["processId"].as_u64()), (Some("ready"), Some(running.0.id().into())));

    let second = start().wait_with_output().unwrap();
    assert_eq!(second.status.code(), Some(17));
    assert_eq!(String::from_utf8_lossy(&second.stderr).trim(), "APFS Access service is already running.");

    let quit = Guid::new_v4().to_d();
    let request = ControlOperationRequestPayload::new(&quit, commands::QUIT, None, None, Some(DateTime::utc_now().add_minutes(2)));
    let request = codec::create(message_types::CONTROL_OPERATION_REQUEST, Some(&request), Some(&quit), schema::SCHEMA2).unwrap();
    client.send(&request, &NeverCancelled).unwrap();
    let result = loop {
        let message = read();
        if message.message_type == message_types::OPERATION_RESULT {
            break codec::try_get_payload::<OperationResultPayload>(&message).unwrap();
        }
    };
    assert!(result.success, "{result:#?}");
    assert_eq!(running.0.wait().unwrap().code(), Some(0));
    assert!(!Path::new("R:\\").exists());
    std::fs::remove_dir_all(root).unwrap();
}
