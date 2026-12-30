//! window, settings, update, report, eject-all and mount-all: what the app itself does. Nothing here
//! brings its window to the front.

use crate::devices::reconnect;
use crate::output::{envelope, exit, new_operation_id, node, Outcome};
use crate::service::{interrupted, Deadline, Service};
use apfs_ipc::app::{AppAnswer, AppRequest, PART};
use apfs_ipc::constants::{codes, message_types, schema};
use apfs_ipc::{codec, node::JsonNode};
use apfs_model::error::{Error, Result};
use std::collections::BTreeMap;
use std::time::Duration;

const HELP: &str = include_str!("../data/app.txt");
/// Checking a drive before full access is restored, or work on a drive, can take this long.
const WAIT: Duration = Duration::from_secs(4 * 3600);
const START: Duration = Duration::from_secs(30);

pub type Refusal = (i32, String);

pub fn wrong<T>(message: impl Into<String>) -> std::result::Result<T, Refusal> {
    Err((exit::INVALID_ARGUMENTS, message.into()))
}

pub fn broken(error: Error) -> Refusal {
    match error {
        Error::OperationCanceled if interrupted() => (exit::CANCELLED, "Stopped waiting. What was started goes on in APFS Access.".into()),
        Error::OperationCanceled | Error::Timeout(_) => (exit::TIMEOUT, "APFS Access did not answer in time.".into()),
        Error::UnauthorizedAccess(_) => (exit::ELEVATION, "This needs the rights and the program folder of the running APFS Access.".into()),
        _ => (exit::SERVICE_UNAVAILABLE, "APFS Access is not running. Start it, then retry.".into()),
    }
}

pub fn run(args: &[String]) -> Outcome {
    if args.iter().any(|a| a == "--help" || a == "help") {
        return Outcome::text(HELP.trim_end().replace("\r\n", "\n").replace('\n', "\r\n"), exit::OK);
    }
    let is_human = args.iter().any(|a| a == "--human");
    let args: Vec<String> = args.iter().filter(|a| *a != "--human").cloned().collect();
    let done = work(&args[0], &args[1..]);
    let shown = if ["window", "settings"].contains(&args[0].as_str()) { args.get(1).filter(|a| !a.starts_with("--")) } else { None };
    let command = shown.map_or(args[0].clone(), |action| format!("{} {action}", args[0]));
    finish(&command, done, is_human)
}

/// Prints an answer of the app or why there is none.
pub fn finish(command: &str, done: std::result::Result<AppAnswer, Refusal>, is_human: bool) -> Outcome {
    let (code, answer) = match done {
        Ok(answer) if answer.success => (exit::OK, answer),
        Ok(answer) => (exit::FAILED, answer),
        Err((code, message)) => (code, AppAnswer { message, ..AppAnswer::default() }),
    };
    let names: Vec<&str> = answer.encrypted.iter().map(|found| found.name.as_str()).collect();
    if is_human {
        let listed = names.iter().enumerate().map(|(i, name)| format!("{}  {name}\n", i + 1)).collect::<String>();
        let text = [answer.message.as_str(), listed.trim_end(), answer.json.as_deref().unwrap_or_default()];
        let text = text.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("\n");
        return Outcome::text(text.replace("\r\n", "\n").replace('\n', "\r\n"), code);
    }
    let name = match code {
        exit::OK => codes::OPERATION_SUCCEEDED,
        exit::INVALID_ARGUMENTS => codes::INVALID_ARGUMENTS,
        exit::TIMEOUT => codes::TIMEOUT,
        exit::ELEVATION => codes::ELEVATION_FAILED,
        exit::CONFLICT => codes::OPERATION_CONFLICT,
        exit::CANCELLED => codes::OPERATION_CANCELLED,
        exit::SERVICE_UNAVAILABLE => codes::SERVICE_UNAVAILABLE,
        _ => codes::OPERATION_FAILED,
    };
    let mut reply = envelope(command, &new_operation_id(), code, name, Some(&answer.message));
    if let Some(json) = answer.json.as_deref().and_then(|json| JsonNode::parse(json).ok()) {
        reply.insert("answer", json);
    }
    if command == "images find" {
        reply.insert("encrypted", node(&names));
    }
    Outcome::json(&reply, code)
}

fn work(command: &str, args: &[String]) -> std::result::Result<AppAnswer, Refusal> {
    let force = args.iter().any(|a| a == "--force");
    let words: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "--force").collect();
    let press = |parts: &[&str]| AppRequest::Press { id: parts.join(&PART.to_string()), force };
    let request = match (command, &words[..]) {
        ("window", ["page"]) if !force => AppRequest::Page,
        ("window", ["show"]) if !force => AppRequest::Show,
        ("window", ["press", id @ ..]) if !id.is_empty() => press(id),
        ("window", ["close"]) if !force => AppRequest::Answer { values: None },
        ("window", ["answer", given @ ..]) if !force => {
            let mut values = BTreeMap::new();
            for pair in given {
                let Some((name, value)) = pair.split_once('=') else { return wrong("Write each answer like name=value. See: window --help") };
                if values.insert(name.to_string(), value.to_string()).is_some() {
                    return wrong(format!("\"{name}\" is given twice."));
                }
            }
            AppRequest::Answer { values: Some(values) }
        }
        ("settings", []) if !force => AppRequest::Settings,
        ("settings", ["set", name, value]) if !force => AppRequest::Set { name: name.to_string(), value: value.to_lowercase() },
        ("report", []) if !force => AppRequest::Report,
        ("eject-all", []) => press(&["eject-everything"]),
        ("mount-all", ["--device-id", device]) if !force => press(&["mount-all", device]),
        ("mount-all", ["--device-id", device, "--container-id", container]) if !force => press(&["mount-all", device, container]),
        ("update", []) if !force => return update(false, false),
        ("update", ["--install"]) => return update(true, force),
        _ => return wrong(format!("This command line is not complete or not known. See: {command} --help")),
    };
    ask(&request)
}

fn update(installs: bool, force: bool) -> std::result::Result<AppAnswer, Refusal> {
    const INSTALL: &str = "install-update";
    let is_ready = || ask(&AppRequest::Page).map(|page| page.json.is_some_and(|page| page.contains(INSTALL)));
    if !is_ready()? {
        let found = ask(&AppRequest::Press { id: "check-update".into(), force })?;
        if !found.success || !installs || !is_ready()? {
            return Ok(found);
        }
    } else if !installs {
        return Ok(AppAnswer::of(Ok("An update is ready. Install it with: update --install".into())));
    }
    ask(&AppRequest::Press { id: INSTALL.into(), force })
}

/// Asks the app, which is started in the background when it is not running.
pub fn ask(request: &AppRequest) -> std::result::Result<AppAnswer, Refusal> {
    let service = connect()?;
    ask_over(&service, request).map_err(broken)
}

fn connect() -> std::result::Result<Service, Refusal> {
    let started = std::time::Instant::now();
    let mut may_start = true;
    loop {
        match reconnect(Deadline::after(WAIT)) {
            Ok(service) => return Ok(service),
            Err(error @ Error::UnauthorizedAccess(_)) => return Err(broken(error)),
            Err(_) if may_start => {
                may_start = false;
                crate::start::start().map_err(|(code, _, message)| (code, message))?;
            }
            Err(error) if started.elapsed() > START || interrupted() => return Err(broken(error)),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

pub fn ask_over(service: &Service, request: &AppRequest) -> Result<AppAnswer> {
    let id = new_operation_id();
    service.send(message_types::APP_REQUESTED, request, &id, schema::SCHEMA1)?;
    while let Some(reply) = service.read()? {
        if reply.message_type == message_types::APP && reply.request_id.as_deref() == Some(&id) {
            return codec::try_get_payload(&reply).ok_or_else(|| Error::invalid_data("Malformed answer."));
        }
    }
    Err(Error::io("The app closed the connection."))
}

/// Which programs have files open there, as a reason not to go on. Not knowing it stops nobody.
pub fn in_use(service: &Service, device: Option<&str>, container: Option<&str>, volume: Option<&str>) -> Option<String> {
    let own = |text: Option<&str>| text.map(str::to_string);
    let request = AppRequest::InUse { device: own(device), container: own(container), volume: own(volume) };
    let used = ask_over(service, &request).ok().map(|answer| answer.message).filter(|used| !used.is_empty())?;
    Some(format!("{used} Nothing was done. Close the files first, or go on with --force and lose changes that are not saved."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_of_the_window_is_in_the_help() {
        let help = [HELP, include_str!("../data/help.txt"), include_str!("../data/drives.txt")].concat();
        let known = help.split([',', ';', '\n']).map(str::trim).collect::<Vec<_>>();
        for (button, command) in apfs_ipc::app::COMMANDS {
            let first = command.split(' ').next().unwrap();
            let is_listed = known.iter().any(|line| line.trim_start_matches("Commands: ") == first);
            assert!(is_listed, "{first} is not in the list of commands");
            let is_shown = !command.contains(' ') || command.starts_with("settings set ") || help.contains(command) || help.contains(&command.replace(" --install", " [--install"));
            assert!(is_shown, "{button}: '{command}' is not explained");
        }
    }

    #[test]
    fn a_wrong_command_line_never_reaches_the_app() {
        for line in ["window", "window press", "window page x", "window answer x", "settings set theme", "settings --force", "update --force", "eject-all x", "mount-all", "report x"] {
            let args: Vec<String> = line.split(' ').map(str::to_string).collect();
            assert_eq!(run(&args).exit, exit::INVALID_ARGUMENTS, "{line}");
        }
        for line in ["open --image a.img", "open --credential-stdin", "find", "find --image a --device-id b", "open --device-id b --changes --credential-stdin", "find --image a --number 0", "remove --device-id b", "other"] {
            let args: Vec<String> = line.split(' ').map(str::to_string).collect();
            assert_eq!(crate::encrypted::images(&args).exit, exit::INVALID_ARGUMENTS, "images {line}");
        }
    }
}
