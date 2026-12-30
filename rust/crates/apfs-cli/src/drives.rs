//! drives: the Drives page of the window as commands. The app does the work; this asks and waits.

use crate::devices::reconnect;
use crate::options::Options;
use crate::output::{exit, new_operation_id, Outcome};
use crate::service::{interrupted, Deadline, Service};
use apfs_ipc::constants::{message_types, schema};
use apfs_ipc::drives::{read_size, size, Drive, DrivesAnswer, DrivesRequest, Finding, JobKind, NewVolume, Snapshot, Volume};
use apfs_ipc::{codec, node::JsonNode};
use apfs_model::error::{Error, Result};
use std::time::Duration;

const HELP: &str = include_str!("../data/drives.txt");
const QUESTION: Duration = Duration::from_secs(90);

/// Why a command ended without having done its work, and the exit code for it.
type Refusal = (i32, String);

pub fn run(args: &[String]) -> Outcome {
    let (action, rest) = args.split_first().map_or(("list", args), |(action, rest)| (action.as_str(), rest));
    if ["--help", "help"].contains(&action) {
        return Outcome::text(HELP.trim_end().replace("\r\n", "\n").replace('\n', "\r\n"), exit::OK);
    }
    let is_human = args.iter().any(|a| a == "--human");
    let (code, answer) = match manage(action, rest) {
        Ok(answer) => (if answer.success { exit::OK } else { exit::FAILED }, answer),
        Err((code, message)) => (code, DrivesAnswer { message, ..DrivesAnswer::default() }),
    };
    if is_human {
        let text = if action == "list" && answer.success { answer.drives.iter().map(describe).collect() } else { report(&answer) + &answer.snapshots.iter().map(line).collect::<String>() };
        return Outcome::text(text.trim_end().replace('\n', "\r\n"), code);
    }
    let mut reply = crate::object! {
        "schemaVersion" => schema::SCHEMA2, "command" => format!("drives {action}"), "success" => answer.success,
        "exitCode" => code, "message" => answer.message,
    };
    reply.insert("drives", JsonNode::from_serialize(&answer.drives).expect("a record always serializes"));
    if action == "snapshots" {
        reply.insert("snapshots", JsonNode::from_serialize(&answer.snapshots).expect("a record always serializes"));
    }
    Outcome::json(&reply, code)
}

fn line(snapshot: &Snapshot) -> String {
    format!("{}  {}\n", snapshot.number, snapshot.name)
}

fn manage(action: &str, args: &[String]) -> std::result::Result<DrivesAnswer, Refusal> {
    let wrong = |message: String| (exit::INVALID_ARGUMENTS, message);
    let (names, switches): (&[&'static str], &[&'static str]) = match action {
        "list" => (&[], &["--human"]),
        "check" => (&["--drive"], &["--files", "--human"]),
        "resize" => (&["--drive", "--container", "--size"], &["--human"]),
        "add" => (&["--drive", "--container", "--name", "--size"], &["--case-sensitive", "--human"]),
        "delete" => (&["--drive", "--volume", "--confirm"], &["--human"]),
        "snapshots" => (&["--drive", "--volume"], &["--human"]),
        "add-snapshot" => (&["--drive", "--volume", "--name"], &["--human"]),
        "delete-snapshot" => (&["--drive", "--volume", "--number"], &["--human"]),
        "erase" => (&["--drive", "--confirm", "--name", "--second-name"], &["--case-sensitive", "--human"]),
        "rename" => (&["--drive", "--volume", "--name"], &["--human"]),
        "limit" => (&["--drive", "--volume", "--size"], &["--human"]),
        _ => return Err(wrong(format!("There is no action '{action}'. See: drives --help"))),
    };
    let options = Options::scan(args, names, switches).map_err(|_| wrong("An option is unknown, incomplete or given twice. See: drives --help".into()))?;
    let given = |name: &str| options.text(name).ok_or_else(|| wrong(format!("{name} is missing. See: drives --help")));
    let bytes = |text: &str| read_size(text).ok_or_else(|| wrong(format!("'{text}' is not a size. Write it like 500GB.")));
    // Everything the command line alone can get wrong is refused before the app is asked.
    let limit = match (action, options.text("--size")) {
        ("limit", Some("none")) => Some(0),
        ("add", None | Some("none")) => Some(0),
        ("resize", None | Some("max")) | (_, None) => None,
        (_, Some(text)) => Some(bytes(text)?),
    };
    for name in names.iter().filter(|n| !["--container", "--second-name"].contains(n) && !(["resize", "add"].contains(&action) && **n == "--size")) {
        given(name)?;
    }
    let broken = |error: Error| match error {
        Error::OperationCanceled if interrupted() => (exit::CANCELLED, "Stopped waiting. What was started goes on in APFS Access.".to_string()),
        Error::OperationCanceled => (exit::TIMEOUT, "APFS Access did not answer in time.".into()),
        error @ Error::UnauthorizedAccess(_) => crate::app::broken(error),
        _ => (exit::SERVICE_UNAVAILABLE, "APFS Access is not running. Start it, then retry.".into()),
    };
    let listed = ask(&DrivesRequest::List).map_err(broken)?;
    if action == "list" {
        return Ok(listed);
    }
    let unknown = |message: &str| (exit::MISSING_VOLUME, message.to_string());
    let wanted = given("--drive")?;
    let is_wanted = |d: &&Drive| d.id.eq_ignore_ascii_case(wanted) || d.device.eq_ignore_ascii_case(wanted);
    let drive = listed.drives.iter().find(is_wanted).ok_or_else(|| unknown("There is no such drive. See the ids in: drives list"))?;
    let (id, stamp) = (drive.id.clone(), drive.stamp.clone());
    let volume = || -> std::result::Result<&Volume, Refusal> {
        let wanted = given("--volume")?;
        let volumes: Vec<&Volume> = drive.containers.iter().flat_map(|c| &c.volumes).filter(|v| v.id == wanted || v.name == wanted).collect();
        match volumes[..] {
            [volume] => Ok(volume),
            [] => Err(unknown("There is no such volume on the drive. See the names in: drives list")),
            _ => Err(wrong("Several volumes have this name. Use the id from: drives list".into())),
        }
    };
    let container = || {
        let wanted = options.text("--container");
        let mut containers = drive.containers.iter().filter(|c| wanted.is_none_or(|uuid| c.uuid.eq_ignore_ascii_case(uuid)));
        match (containers.next(), containers.next()) {
            (Some(container), None) => Ok(container),
            _ => Err(wrong("Choose one container of the drive with --container. See the ids in: drives list".into())),
        }
    };
    let new = |name: &str| NewVolume { name: name.into(), case_sensitive: options.has("--case-sensitive") };
    let request = match action {
        "check" => DrivesRequest::Check { drive: id, files: options.has("--files") },
        "resize" => {
            let container = container()?;
            DrivesRequest::Resize { drive: id, stamp, container: container.uuid.clone(), size: limit.unwrap_or(container.whole) }
        }
        "add" => DrivesRequest::AddVolume { drive: id, stamp, container: container()?.uuid.clone(), volume: new(given("--name")?), limit: limit.unwrap_or(0) },
        "delete" => DrivesRequest::DeleteVolume { drive: id, stamp, volume: volume()?.id.clone(), name: given("--confirm")?.into() },
        "snapshots" => DrivesRequest::Snapshots { drive: id, volume: volume()?.id.clone() },
        "add-snapshot" => DrivesRequest::AddSnapshot { drive: id, volume: volume()?.id.clone(), name: given("--name")?.into() },
        "delete-snapshot" => DrivesRequest::DeleteSnapshot { drive: id, volume: volume()?.id.clone(), number: given("--number")?.into() },
        "erase" => {
            let volumes = ["--name", "--second-name"].iter().filter_map(|n| options.text(n)).map(new).collect();
            DrivesRequest::Erase { drive: id, stamp, name: given("--confirm")?.into(), volumes }
        }
        "rename" => DrivesRequest::Rename { drive: id, volume: volume()?.id.clone(), name: given("--name")?.into() },
        _ => {
            let volume = volume()?;
            DrivesRequest::Limit { drive: id, volume: volume.id.clone(), seen: volume.limit, limit: limit.unwrap_or(0) }
        }
    };
    let id = drive.id.clone();
    let mut answer = ask(&request).map_err(broken)?;
    if answer.success && !["rename", "limit", "snapshots"].contains(&action) {
        answer = wait(&id, action == "check").map_err(broken)?;
    }
    answer.drives.retain(|d| d.id == id);
    Ok(answer)
}

fn ask(request: &DrivesRequest) -> Result<DrivesAnswer> {
    ask_over(&reconnect(Deadline::after(QUESTION))?, request)
}

fn ask_over(service: &Service, request: &DrivesRequest) -> Result<DrivesAnswer> {
    let id = new_operation_id();
    service.send(message_types::DRIVES_REQUESTED, request, &id, schema::SCHEMA1)?;
    while let Some(reply) = service.read()? {
        if reply.message_type == message_types::DRIVES && reply.request_id.as_deref() == Some(&id) {
            return codec::try_get_payload(&reply).ok_or_else(|| Error::invalid_data("Malformed answer."));
        }
    }
    Err(Error::io("The app closed the connection."))
}

/// Waits for the work that was just started. Ctrl+C stops a check; a change goes on in the app.
fn wait(drive: &str, can_stop: bool) -> Result<DrivesAnswer> {
    let mut is_asked = false;
    loop {
        if interrupted() && !is_asked {
            if !can_stop {
                return Err(Error::OperationCanceled);
            }
            is_asked = true;
        }
        let service = reconnect(Deadline::cleanup(QUESTION))?;
        if is_asked {
            ask_over(&service, &DrivesRequest::Cancel { drive: drive.into() })?;
        }
        let mut answer = ask_over(&service, &DrivesRequest::List)?;
        match answer.drives.iter().find(|d| d.id == drive).map(|d| &d.job) {
            Some(Some(job)) if job.is_running => std::thread::sleep(Duration::from_millis(150)),
            Some(Some(job)) => {
                (answer.success, answer.message) = (job.success, job.message.clone());
                ask_over(&service, &DrivesRequest::Dismiss { drive: drive.into() })?;
                return Ok(answer);
            }
            _ => {
                (answer.success, answer.message) = (false, "The drive is no longer connected.".into());
                return Ok(answer);
            }
        }
    }
}

/// How the work went, with what a check found.
fn report(answer: &DrivesAnswer) -> String {
    let job = answer.drives.first().and_then(|d| d.job.as_ref()).filter(|j| j.kind == JobKind::Check);
    let (findings, more) = job.map_or((&[][..], 0), |j| (&j.findings, j.more));
    findings_text(&answer.message, findings, more)
}

pub fn findings_text(message: &str, findings: &[Finding], more: u64) -> String {
    let mut text = format!("{message}\n");
    for finding in findings {
        let place = [&finding.volume, &finding.path].map(|s| s.as_str()).into_iter().filter(|s| !s.is_empty()).map(|s| format!("{s}: ")).collect::<String>();
        text += &format!("  {} {place}{}\n", if finding.is_error { "Damage:" } else { "Note:" }, finding.text);
    }
    if more > 0 {
        text += &format!("  and {more} more\n");
    }
    text
}

fn describe(drive: &Drive) -> String {
    let mut text = format!("{}  {}  {}\n  id: {}\n", drive.name, size(drive.size), drive.connection, drive.id);
    if let Some(reason) = &drive.protection {
        text += &format!("  {reason}\n");
    }
    if let Some(job) = &drive.job {
        text += &format!("  {}\n", job.message);
    }
    for container in &drive.containers {
        text += &format!("  Container {}  {}, {} free\n", container.uuid, size(container.size), size(container.free));
        for volume in &container.volumes {
            let mounted = volume.mount_point.as_deref().map(|m| format!(", mounted at {m}")).unwrap_or_default();
            let limit = if volume.limit > 0 { format!(", limit {}", size(volume.limit)) } else { String::new() };
            text += &format!("    {}  {} used{limit}{mounted}\n      id: {}\n", volume.name, size(volume.used), volume.id);
        }
    }
    text
}

/// The commands that came before these.
pub fn replaced(args: &[String]) -> Outcome {
    let by = match args[0].as_str() {
        "container-verify" | "volume-verify" => "drives check",
        "container-fix" => "fix, which also checks the whole drive of the volume",
        "snapshot-list" => "drives snapshots",
        _ => "drives rename, drives limit, drives resize and drives erase",
    };
    let message = format!("This command was replaced by: {by}. See: drives --help");
    crate::output::invalid(&args[0], None, args, &message, None)
}
