//! `ApfsAccess.Cli.exe`: the command-line face of the running app.

mod app;
mod browse;
mod containers;
mod control;
mod devices;
mod drives;
mod elevate;
mod encrypted;
mod images;
mod letters;
mod options;
mod output;
mod service;
mod start;
mod verify;
mod xattr;

use output::Outcome;
use std::io::Write;
use std::process::ExitCode;

/// Commands that `verify` replaced.
const VERIFIERS: [&str; 5] =
    ["verify-profile", "verify-profile-history", "verify-profile-snapshots", "marked-owner-space", "marked-reference-space"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    service::catch_interrupt();
    if let Some((pipe, args)) = elevate::child(&args) {
        let done = run(args);
        return ExitCode::from(if elevate::answer(pipe, &done).is_ok() { done.exit } else { output::exit::ELEVATION } as u8);
    }
    let Outcome { stdout, stderr, exit } = run(&args);
    // A closed output pipe must not change the exit code.
    let _ = std::io::stderr().write_all(stderr.as_bytes());
    let _ = std::io::stdout().write_all(stdout.as_bytes());
    ExitCode::from(exit as u8)
}

fn run(args: &[String]) -> Outcome {
    let Some((command, rest)) = args.split_first() else { return control::run(args) };
    let is = |name: &str| command.eq_ignore_ascii_case(name);
    if is("snapshots") {
        return match rest {
            [action, rest @ ..] if action == "browse" => browse::run(rest),
            [action, ..] if action == "space" => verify::replaced(args),
            _ => images::snapshots(rest),
        };
    }
    match command.as_str() {
        _ if is("verify") => verify::run(rest),
        _ if VERIFIERS.iter().any(|old| is(old)) => verify::replaced(args),
        "register-image" | "unlock" | "lock" | "change-password" => encrypted::run(args),
        "container-manage" if rest.first().is_some_and(|a| a == "plan" || a == "apply") => drives::replaced(args),
        "management-plan" | "management-apply" => drives::replaced(args),
        "container-verify" | "container-fix" | "volume-verify" | "snapshot-list" => drives::replaced(args),
        name if name.starts_with("volume-") => drives::replaced(args),
        "drives" => drives::run(rest),
        "images" => encrypted::images(rest),
        "window" | "settings" | "update" | "report" | "eject-all" | "mount-all" => app::run(args),
        "container-mount" | "container-unmount" | "container-manage" => containers::run(args),
        "device-eject" | "rescan" | "device-rescan" => devices::run(args),
        _ if is("drive-letter") => letters::run(rest),
        _ if is("xattr") => xattr::run(rest),
        _ => control::run(args),
    }
}
