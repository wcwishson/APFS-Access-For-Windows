//! status, list, mount, fix, eject, quit, query, cancel, version, capabilities and help.

use crate::object;
use crate::output::{envelope, exit, new_operation_id, node, Outcome};
use crate::service::{self, Deadline, Service};
use apfs_ipc::codec::{self, PipeEnvelope};
use apfs_ipc::constants::{codes, commands, message_types, modes, schema, states, PIPE_NAME};
use apfs_ipc::fingerprint;
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload, MountedVolumeDisplay, OperationResultPayload, StatusChangedPayload};
use apfs_ipc::node::{JsonNode, JsonObject};
use apfs_ipc::selected_target;
use apfs_json::NetDateTime as DateTime;
use apfs_model::net::to_lower_invariant;
use apfs_model::error::Error;
use apfs_model::models::{DeviceInventory, MountAccessMode};
use apfs_model::net::{parse_i32_integer, Guid};
use apfs_win::ordinal::equals_ignore_case;
use apfs_model::{topology, verify_scope};
use std::time::Duration;

const COMMANDS: [&str; 11] =
    ["status", "list", "mount", "fix", "eject", "quit", "query", "cancel", "version", "capabilities", "help"];
const INTERNAL_MARKER: &str = "--apfs-cli-elevation-";

#[derive(Clone, Debug)]
struct Options {
    command: String,
    device_id: Option<String>,
    volume_id: Option<String>,
    recovery_identity: Option<String>,
    mode: Option<&'static str>,
    operation_id: String,
    operation_id_given: bool,
    timeout: Duration,
    pipe: String,
    no_start: bool,
    human: bool,
    dry_run: bool,
    require_admin: bool,
    elevate: bool,
    force: bool,
}

/// Why a command failed: what to print and the exit code.
struct Failure {
    exit: i32,
    code: &'static str,
    message: String,
    /// The app's own result, when it had to be rejected.
    result: Option<Box<OperationResultPayload>>,
}

type Reply<T> = Result<T, Failure>;

impl Failure {
    fn new(exit: i32, code: &'static str, message: impl Into<String>) -> Self {
        Failure { exit, code, message: message.into(), result: None }
    }

    fn arguments(message: impl Into<String>) -> Self {
        Failure::new(exit::INVALID_ARGUMENTS, codes::INVALID_ARGUMENTS, message)
    }

    fn operation(message: impl Into<String>) -> Self {
        Failure::new(exit::FAILED, codes::OPERATION_FAILED, message)
    }

    fn unavailable(options: &Options) -> Self {
        let (pipe, wait) = (&options.pipe, options.timeout.as_millis());
        Failure::new(
            exit::SERVICE_UNAVAILABLE,
            codes::SERVICE_UNAVAILABLE,
            format!("APFS service pipe '{pipe}' is unavailable within {wait} ms."),
        )
    }

    fn missing(message: &str) -> Self {
        Failure::new(exit::MISSING_VOLUME, codes::MISSING_VOLUME, message)
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        let (exit, code) = match error {
            Error::OperationCanceled | Error::Timeout(_) => (exit::TIMEOUT, codes::TIMEOUT),
            Error::UnauthorizedAccess(_) => (exit::ELEVATION, codes::ELEVATION_FAILED),
            Error::Io(_) | Error::FileNotFound(_) => (exit::SERVICE_UNAVAILABLE, codes::SERVICE_UNAVAILABLE),
            _ => (exit::FAILED, codes::OPERATION_FAILED),
        };
        Failure::new(exit, code, error.to_string())
    }
}

pub fn run(args: &[String]) -> Outcome {
    let options = match parse(args) {
        Ok(options) => options,
        Err(failure) => return fail(&failed_options(args), failure),
    };
    if options.elevate && !apfs_win::admin::is_administrator() {
        return crate::elevate::run(args).unwrap_or_else(|_| {
            fail(&options, Failure::new(exit::ELEVATION, codes::ELEVATION_FAILED, "Explicit CLI elevation failed."))
        });
    }
    execute(&options).unwrap_or_else(|failure| fail(&options, failure))
}

fn execute(options: &Options) -> Reply<Outcome> {
    if options.require_admin && !apfs_win::admin::is_administrator() {
        return Err(Failure::new(
            exit::ELEVATION,
            codes::ELEVATION_FAILED,
            "Administrator permission is required by --require-admin.",
        ));
    }
    if options.command == "help" {
        let done = include_str!("../data/help.txt");
        return Ok(if options.human {
            Outcome { stdout: done.replace("\r\n", "\n").replace('\n', "\r\n"), ..Outcome::default() }
        } else {
            describe(options, include_str!("../data/help.json"))
        });
    }
    let deadline = Deadline::after(options.timeout);
    match options.command.as_str() {
        "version" => Ok(describe(options, include_str!("../data/version.json"))),
        "capabilities" => Ok(describe(options, include_str!("../data/capabilities.json"))),
        "status" => status(options, deadline),
        "list" => list(options, deadline),
        "query" | "cancel" => ask_about(options, deadline),
        _ if options.dry_run => dry_run(options, deadline),
        _ => change(options, deadline),
    }
}

// Arguments

fn parse(args: &[String]) -> Reply<Options> {
    let mut options = Options {
        command: String::new(),
        device_id: None,
        volume_id: None,
        recovery_identity: None,
        mode: None,
        operation_id: new_operation_id(),
        operation_id_given: false,
        timeout: Duration::from_secs(30),
        pipe: PIPE_NAME.into(),
        no_start: false,
        human: false,
        dry_run: false,
        require_admin: false,
        elevate: false,
        force: false,
    };
    if args.iter().any(|a| a.to_ascii_lowercase().starts_with(INTERNAL_MARKER)) {
        return Err(Failure::arguments("Internal elevation markers cannot be supplied as public arguments."));
    }
    if args.is_empty() {
        options.command = "status".into();
        return Ok(options);
    }
    let (mut help, mut version) = (false, false);
    let mut seen: Vec<String> = Vec::new();
    let mut rest = args.iter();
    while let Some(token) = rest.next() {
        if !token.starts_with("--") {
            if !options.command.is_empty() {
                return Err(Failure::arguments("Only one command may be supplied."));
            }
            options.command = to_lower_invariant(token);
            continue;
        }
        let mut name = to_lower_invariant(token);
        if name == "--requested-mode" {
            name = "--mode".into();
        }
        if seen.contains(&name) {
            let shown = if name == "--elevate" { &name } else { token };
            return Err(Failure::arguments(format!("Option '{shown}' may only be supplied once.")));
        }
        seen.push(name.clone());
        let mut value = || {
            let given = rest.next().filter(|v| !v.starts_with("--"));
            given.cloned().ok_or_else(|| Failure::arguments(format!("{token} requires a value.")))
        };
        match name.as_str() {
            "--help" => help = true,
            "--version" => version = true,
            "--human" => options.human = true,
            "--dry-run" => options.dry_run = true,
            "--no-start-service" => options.no_start = true,
            "--require-admin" => options.require_admin = true,
            "--elevate" => options.elevate = true,
            "--force" => options.force = true,
            "--device-id" => options.device_id = Some(value()?),
            "--volume-id" => options.volume_id = Some(value()?),
            "--recovery-identity" => options.recovery_identity = Some(value()?),
            "--operation-id" => {
                let id = Guid::try_parse(&value()?).ok_or_else(|| Failure::arguments("--operation-id must be a valid GUID."));
                options.operation_id = id?.to_d();
                options.operation_id_given = true;
            }
            "--mode" => {
                options.mode = Some(match value()?.to_lowercase().as_str() {
                    "read-write" | "rw" => modes::READ_WRITE,
                    "read-only" | "ro" => modes::READ_ONLY,
                    _ => return Err(Failure::arguments("--mode must be read-write or read-only.")),
                })
            }
            "--timeout-ms" => {
                let wait = parse_i32_integer(&value()?).filter(|ms| *ms >= 250);
                let wait = wait.ok_or_else(|| Failure::arguments("--timeout-ms must be an integer of at least 250."))?;
                options.timeout = Duration::from_millis(wait.min(300_000) as u64);
            }
            "--pipe-name" => {
                options.pipe = value()?;
                if options.pipe.trim().is_empty() {
                    return Err(Failure::arguments("--pipe-name requires a nonblank value."));
                }
            }
            _ => return Err(Failure::arguments(format!("Unknown option '{token}'."))),
        }
    }
    if help && version {
        return Err(Failure::arguments("--help and --version cannot be combined."));
    }
    if help {
        // Unlike the `help` command, the flag needs no rights.
        (options.command, options.require_admin) = ("help".into(), false);
    } else {
        if version {
            if !options.command.trim().is_empty() && options.command != "version" {
                return Err(Failure::arguments("--version cannot be combined with another command."));
            }
            options.command = "version".into();
        }
        validate(&mut options)?;
    }
    if options.pipe != PIPE_NAME {
        let refusal = if !options.no_start {
            "A custom --pipe-name requires --no-start-service."
        } else if options.elevate || options.require_admin {
            "A custom --pipe-name cannot be combined with --elevate or --require-admin."
        } else if !options.dry_run && ["mount", "fix", "eject", "quit", "cancel"].contains(&options.command.as_str()) {
            "A custom --pipe-name cannot be used for a real mutation."
        } else {
            return Ok(options);
        };
        return Err(Failure::arguments(refusal));
    }
    Ok(options)
}

fn validate(options: &mut Options) -> Reply<()> {
    let refuse = |message: String| Err(Failure::arguments(message));
    if options.command.trim().is_empty() {
        return refuse("A command is required.".into());
    }
    let command = options.command.as_str();
    if !COMMANDS.contains(&command) {
        return refuse(format!("Unknown command '{command}'."));
    }
    if command == commands::MOUNT && options.mode.is_none() {
        options.mode = Some(modes::READ_WRITE);
    }
    let given = |value: &Option<String>| value.as_ref().is_some_and(|v| !v.trim().is_empty());
    let (device, volume) = (given(&options.device_id), given(&options.volume_id));
    let (recovery, mode) = (options.recovery_identity.is_some(), options.mode.is_some());
    if options.force && !["mount", "fix", "eject", "quit"].contains(&command) {
        return refuse("--force is only valid for mount, fix, eject, and quit.".into());
    }
    let is_letter = |value: &Option<String>| value.as_deref().is_some_and(verify_scope::is_drive_letter_identity);
    match command {
        "mount" | "fix" | "eject" => {
            if !device || !volume {
                return refuse("mount, fix, and eject require both --device-id and --volume-id.".into());
            }
            if is_letter(&options.device_id) || is_letter(&options.volume_id) {
                return refuse("Drive-letter paths are not valid exact device or volume IDs.".into());
            }
            if !volume_belongs_to_device(options) {
                return refuse("The volume ID must be a canonical APFS ID or begin with the exact device ID followed by '|'.".into());
            }
            if command != "mount" && mode {
                return refuse("--mode is only valid for mount.".into());
            }
            if recovery && !given(&options.recovery_identity) {
                return refuse("--recovery-identity requires a nonblank value.".into());
            }
        }
        "quit" if device || volume || recovery || mode => {
            return refuse("quit does not accept a target, recovery identity, or requested mode.".into());
        }
        "status" | "list" => {
            if options.dry_run || recovery || mode {
                return refuse("status and list accept only exact device or volume selectors.".into());
            }
            if device && is_letter(&options.device_id) {
                return refuse("--device-id must be an exact device ID, not a drive-letter path.".into());
            }
            if volume && is_letter(&options.volume_id) {
                return refuse("--volume-id must be an exact volume ID, not a drive-letter path.".into());
            }
            if device && volume && !volume_belongs_to_device(options) {
                return refuse("--volume-id does not belong to the exact --device-id.".into());
            }
        }
        "query" | "cancel" => {
            if !options.operation_id_given {
                return refuse(format!("{command} requires --operation-id."));
            }
            if device || volume || recovery || mode || options.dry_run {
                return refuse(format!("{command} accepts only --operation-id and connection options."));
            }
        }
        "version" | "capabilities" | "help" if device || volume || recovery || mode || options.dry_run => {
            return refuse(format!("{command} does not accept a target or mutation option."));
        }
        _ => {}
    }
    Ok(())
}

/// Canonical ids name a volume wherever it is; older ids start with their device.
fn volume_belongs_to_device(options: &Options) -> bool {
    let (device, volume) = (options.device_id.as_deref().unwrap_or(""), options.volume_id.as_deref().unwrap_or(""));
    topology::try_parse_volume_id(Some(volume)).is_some()
        || volume.split_once('|').is_some_and(|(owner, name)| !name.is_empty() && equals_ignore_case(owner, device))
}

/// What a refused command line was about, for its error reply.
fn failed_options(args: &[String]) -> Options {
    let mut options = parse(&[]).unwrap_or_else(|_| unreachable!("no arguments always parse"));
    let has = |name: &str| args.iter().any(|a| a.eq_ignore_ascii_case(name));
    let named = args.iter().find(|a| COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(a)));
    let first = args.first().filter(|a| !a.starts_with("--") && !a.eq_ignore_ascii_case("-h"));
    options.command = match named.or(first) {
        Some(command) => to_lower_invariant(command),
        None if has("--version") => "version".into(),
        None if has("--help") || has("-h") => "help".into(),
        None => options.command,
    };
    let given = args.iter().position(|a| a.eq_ignore_ascii_case("--operation-id")).and_then(|at| args.get(at + 1));
    if let Some(id) = given.and_then(|id| Guid::try_parse(id)) {
        options.operation_id = id.to_d();
    }
    options
}

// Replies

fn reply(options: &Options, exit: i32, code: &str, message: Option<&str>) -> JsonObject {
    envelope(&options.command, &options.operation_id, exit, code, message)
}

fn success(options: &Options) -> JsonObject {
    reply(options, exit::OK, codes::OPERATION_SUCCEEDED, None)
}

fn emit(options: &Options, reply: &JsonObject, exit: i32) -> Outcome {
    if options.human { Outcome::human(reply, exit) } else { Outcome::json(reply, exit) }
}

fn fail(options: &Options, failure: Failure) -> Outcome {
    let mut out = reply(options, failure.exit, failure.code, Some(&failure.message));
    out.insert("error", node(&failure.message));
    if let Some(result) = &failure.result {
        out.insert("rejectedResult", node(result));
        add_result(&mut out, result);
    }
    emit(options, &out, failure.exit)
}

/// A reply whose members are fixed text, plus the version and pipe name.
fn describe(options: &Options, data: &str) -> Outcome {
    let mut out = success(options);
    let facts = JsonNode::parse(data).expect("packaged data is valid JSON");
    for (name, value) in facts.as_object().expect("packaged data is an object").iter() {
        out.insert(name, value.clone());
    }
    for (name, value) in [("version", concat!(env!("CARGO_PKG_VERSION"), ".0")), ("pipeName", &options.pipe)] {
        if out.get(name).is_some() {
            out.insert(name, node(value));
        }
    }
    emit(options, &out, exit::OK)
}

fn add_result(out: &mut JsonObject, r: &OperationResultPayload) {
    let details = object! {
        "result" => r, "operationId" => r.operation_id, "command" => r.command, "target" => r.target,
        "fingerprint" => r.fingerprint, "operationState" => r.state, "resultCode" => r.code,
        "requestedAtUtc" => r.requested_at_utc, "startedAtUtc" => r.started_at_utc, "completedAtUtc" => r.completed_at_utc,
        "finalStatus" => r.final_status, "evidencePath" => r.evidence_path, "requestedMode" => r.requested_mode,
        "effectiveMode" => r.effective_mode, "recoveryState" => r.recovery_state, "recoveryActive" => r.recovery_active,
        "dirtyTransactionCount" => r.dirty_transaction_count, "pendingDurability" => r.pending_durability,
        "mountProof" => r.mount_proof, "ownershipProof" => r.ownership_proof, "durabilityProof" => r.durability_proof,
        "expiresAtUtc" => r.expires_at_utc, "diagnostic" => r.diagnostic,
    };
    for (name, value) in details.iter() {
        out.insert(name, value.clone());
    }
}

fn emit_result(options: &Options, result: &OperationResultPayload, reconciled: bool) -> Outcome {
    let exit = service::exit_code(result);
    let mut out = reply(options, exit, &result.code, result.diagnostic.as_deref());
    add_result(&mut out, result);
    out.insert("reconciledByQuery", node(&reconciled));
    emit(options, &out, exit)
}

// Commands

/// Connects to the app; starts it when it is not running.
fn connect(options: &Options, deadline: Deadline) -> Reply<Service> {
    open(options, deadline, !options.no_start)
}

fn open(options: &Options, deadline: Deadline, mut may_start: bool) -> Reply<Service> {
    let pipe = if options.pipe == PIPE_NAME { crate::devices::app_pipe() } else { options.pipe.clone() };
    while !deadline.remaining().is_zero() {
        match Service::connect(&pipe, Duration::from_secs(1), deadline) {
            Ok(service) => return Ok(service),
            Err(error @ Error::UnauthorizedAccess(_)) => {
                let mut message = format!("Access to APFS service pipe '{}' was denied. {error}", options.pipe);
                if message.contains("The service executable path is not part of this package.") {
                    message += " Use the CLI bundled with the running APFS Access app.";
                }
                return Err(Failure::new(exit::ELEVATION, codes::ELEVATION_FAILED, message));
            }
            Err(_) if may_start => {
                may_start = false;
                crate::start::start().map_err(|(exit, code, message)| Failure::new(exit, code, message))?;
            }
            Err(_) if deadline.pause(Duration::from_millis(50)).is_err() => break,
            Err(_) => {}
        }
    }
    Err(Failure::unavailable(options))
}

fn status(options: &Options, deadline: Deadline) -> Reply<Outcome> {
    let service = connect(options, deadline)?;
    let mut out = success(options);
    out.insert("status", node(&select_status(service.status(), options)?));
    Ok(emit(options, &out, exit::OK))
}

fn list(options: &Options, deadline: Deadline) -> Reply<Outcome> {
    let inventory = connect(options, deadline)?.inventory(&options.operation_id)?;
    let mut out = success(options);
    out.insert("devices", node(&select_devices(inventory.devices, options)?));
    out.insert("timestampUtc", node(&inventory.timestamp_utc));
    Ok(emit(options, &out, exit::OK))
}

fn ask_about(options: &Options, deadline: Deadline) -> Reply<Outcome> {
    let service = connect(options, deadline)?;
    match options.command.as_str() {
        "cancel" => service.cancel(&options.operation_id)?,
        _ => service.query(&options.operation_id)?,
    }
    match next_result(&service, options, None) {
        Ok(result) => Ok(emit_result(options, &result, false)),
        Err(Interrupted::Failed(failure)) => Err(failure),
        // A lost connection leaves the question unanswered; nothing was changed by asking.
        Err(Interrupted::Waiting(message)) => Err(Failure::operation(message)),
    }
}

/// Why no final result arrived.
enum Interrupted {
    /// The operation may still be running.
    Waiting(&'static str),
    Failed(Failure),
}

fn next_result(
    service: &Service,
    options: &Options,
    issued: Option<&ControlOperationRequestPayload>,
) -> Result<OperationResultPayload, Interrupted> {
    loop {
        let message = match service.read() {
            Ok(Some(message)) => message,
            Ok(None) => return Err(Interrupted::Waiting("The APFS service disconnected before returning a terminal operation result.")),
            Err(Error::OperationCanceled | Error::Timeout(_)) => {
                return Err(Interrupted::Waiting("The operation did not reach a terminal result before the bounded wait expired."));
            }
            Err(Error::Io(_)) => {
                return Err(Interrupted::Waiting("The APFS service disconnected while returning the operation result."));
            }
            Err(error) => return Err(Interrupted::Failed(error.into())),
        };
        if message.message_type == message_types::OPERATION_RESULT {
            let result = accept_result(&message, options, issued).map_err(Interrupted::Failed)?;
            if issued.is_none() || service::is_final(&result) {
                return Ok(result);
            }
        }
    }
}

/// Reads one result and refuses it unless it answers exactly what was asked.
fn accept_result(message: &PipeEnvelope, options: &Options, issued: Option<&ControlOperationRequestPayload>) -> Reply<OperationResultPayload> {
    let result: OperationResultPayload = Some(message)
        .filter(|m| m.schema_version == schema::SCHEMA2)
        .and_then(codec::try_get_payload)
        .ok_or_else(|| Failure::operation("The APFS service returned an invalid schema-2 operation result."))?;
    let reject = |message: String| Err(Failure { result: Some(Box::new(result.clone())), ..Failure::operation(message) });
    let valid = codec::validate(message);
    if !valid.is_valid {
        return reject(valid.diagnostic.unwrap_or_else(|| "The APFS service returned a contradictory schema-2 operation result.".into()));
    }
    if result.command != commands::UNKNOWN && fingerprint::compute_for_result(&result).ok() != result.fingerprint {
        return reject("The APFS service result fingerprint does not match its command, target, requestedMode, and expiry.".into());
    }
    if message.request_id.as_deref() != Some(&options.operation_id) || result.operation_id != options.operation_id {
        return Err(Failure::operation("The APFS service returned an operation result for a different request identity."));
    }
    if let Some(issued) = issued {
        if result.command != issued.command || fingerprint::compute(issued)? != result.fingerprint.as_deref().unwrap_or("") {
            return Err(Failure::operation("The APFS service result fingerprint does not match the issued request."));
        }
    }
    Ok(result)
}

fn request_for(options: &Options, target: Option<ApfsControlTarget>) -> Reply<ControlOperationRequestPayload> {
    let expires = DateTime::utc_now().add_ticks((options.timeout.as_nanos() / 100) as i64);
    let mode = options.mode.filter(|_| options.command == commands::MOUNT).map(str::to_string);
    Ok(ControlOperationRequestPayload::new(&options.operation_id, &options.command, target, mode, Some(expires)))
}

fn target_of(options: &Options) -> Option<ApfsControlTarget> {
    (options.command != commands::QUIT).then(|| {
        let id = |value: &Option<String>| value.clone().unwrap_or_default();
        ApfsControlTarget::new(id(&options.device_id), id(&options.volume_id)).with_recovery(options.recovery_identity.clone())
    })
}

/// Issues the operation once. If the connection is lost, one more connection asks how it ended.
fn change(options: &Options, deadline: Deadline) -> Reply<Outcome> {
    let service = connect(options, deadline)?;
    // Mounting again disconnects the volume for a moment, so the files open there count too.
    let used = if options.force { None } else { crate::app::in_use(&service, options.device_id.as_deref(), None, options.volume_id.as_deref()) };
    if let Some(used) = used {
        return Err(Failure::new(exit::CONFLICT, codes::OPERATION_CONFLICT, used));
    }
    let connected = service.status().connected_inventory.as_deref().unwrap_or(&[]);
    let is_target = |v: &&apfs_model::models::VolumeInfo| {
        equals_ignore_case(&v.device_id, options.device_id.as_deref().unwrap_or(""))
            && equals_ignore_case(&v.volume_id, options.volume_id.as_deref().unwrap_or(""))
    };
    let registered: Vec<_> = connected.iter().flat_map(|d| &d.volumes).filter(is_target).filter_map(|v| v.registered_image.as_ref()).collect();
    let mut target = target_of(options);
    if let [image] = registered[..] {
        let exact = selected_target::for_image(image);
        if !selected_target::matches(connected, &exact)? {
            return Err(Error::io("Registered image identity is ambiguous.").into());
        }
        target = Some(exact);
    }
    let request = request_for(options, target)?;
    let sent = codec::create(message_types::CONTROL_OPERATION_REQUEST, Some(&request), Some(&request.operation_id), schema::SCHEMA2)
        .and_then(|_| service.send(message_types::CONTROL_OPERATION_REQUEST, &request, &request.operation_id, schema::SCHEMA2));
    let reason = match sent {
        Err(Error::OperationCanceled) => "The operation transport timed out before a terminal result was received.",
        Err(Error::Io(_)) => "The operation transport disconnected before a terminal result was received.",
        Err(error) => return Err(error.into()),
        Ok(()) => match next_result(&service, options, Some(&request)) {
            Ok(result) => return Ok(emit_result(options, &result, false)),
            Err(Interrupted::Failed(failure)) => return Err(failure),
            Err(Interrupted::Waiting(reason)) => reason,
        },
    };
    drop(service);
    // An app that has just ended is not started again only to be asked.
    if let Ok(again) = open(options, deadline, false) {
        if again.query(&options.operation_id).is_ok() {
            match next_result(&again, options, Some(&request)) {
                Ok(result) => return Ok(emit_result(options, &result, true)),
                Err(Interrupted::Failed(failure)) => return Err(failure),
                Err(Interrupted::Waiting(_)) => {}
            }
        }
    }
    let mut out = reply(options, exit::TIMEOUT, codes::TIMEOUT, Some(reason));
    let unproven = object! {
        "operationState" => states::IN_PROGRESS, "reconciledByQuery" => false, "result" => (), "target" => request.target,
        "fingerprint" => fingerprint::compute(&request)?, "requestedAtUtc" => (), "startedAtUtc" => (), "completedAtUtc" => (),
        "expiresAtUtc" => request.expires_at_utc, "finalStatus" => "not-proven", "evidencePath" => (),
        "requestedMode" => request.requested_mode, "effectiveMode" => (), "recoveryState" => "not-proven", "recoveryActive" => (),
        "dirtyTransactionCount" => (), "pendingDurability" => true, "mountProof" => "not-proven", "ownershipProof" => "not-proven",
        "durabilityProof" => "not-proven", "diagnostic" => reason,
    };
    for (name, value) in unproven.iter() {
        out.insert(name, value.clone());
    }
    Ok(emit(options, &out, exit::TIMEOUT))
}

fn dry_run(options: &Options, deadline: Deadline) -> Reply<Outcome> {
    let service = connect(options, deadline)?;
    let (mut volume, mut inspected) = (None, None);
    if options.command != commands::QUIT {
        let inventory = service.inventory(&options.operation_id)?;
        let devices = select_devices(inventory.devices, options)?;
        let [device] = &devices[..] else {
            return Err(Failure::operation("The exact selector must resolve to one inventory device."));
        };
        let [only] = &device.volumes[..] else {
            return Err(Failure::operation("The exact selector must resolve to one inventory volume."));
        };
        (volume, inspected) = (Some(only.clone()), Some(inventory.timestamp_utc));
    }
    let mounted: Vec<&MountedVolumeDisplay> = match options.command.as_str() {
        commands::QUIT => Vec::new(),
        _ => service.status().mounted_volumes.iter().flatten().filter(|m| is_selected(&m.device_id, &m.volume_id, options)).collect(),
    };
    if mounted.len() > 1 {
        return Err(Failure::operation("The exact selector resolved to more than one mounted volume."));
    }
    let (m, v) = (mounted.first(), volume.as_ref());
    let mut facts = object! {
        "targetExists" => options.command == commands::QUIT || v.is_some(), "mounted" => m.is_some(),
        "requestedMode" => options.mode, "effectiveMode" => m.and_then(|m| control_mode(&m.access_mode)),
        "supportsReadWrite" => v.map(|v| v.supports_read_write), "supportsNativeWrite" => v.map(|v| v.supports_native_write),
        "recoveryIdentity" => v.and_then(|v| v.recovery_identity.as_deref()),
    };
    // The remaining facts are the mounted volume's own members; all null when it is not mounted.
    let live = m.map(|m| node(*m));
    for name in [
        "state", "writeEnabled", "writeBackend", "commitModel", "nativeWriteReadiness", "nativeWriteEngineState",
        "nativeWriteValidationState", "nativeWriteSafetyState", "recoveryActive", "recoveryReason", "lastRecoveryAction",
        "lastCommitXid", "writeIncompatibilities", "writeUnsupportedFeatures", "dirtyTransactionCount", "shutdownDrainActive",
        "inFlightMutationCallbacks", "nativeWriteValidationEvidence", "nativeWriteDiagnostics", "mountReady", "hostProcessId",
        "hostOwnershipState", "walAcceptedSequence", "walApfsDurableSequence", "walCleanupSequence", "pendingDurability",
    ] {
        let value = live.as_ref().and_then(|l| l.as_object()).and_then(|l| l.get(name)).cloned();
        facts.insert(name, value.unwrap_or(JsonNode::Null));
    }
    let request = request_for(options, target_of(options))?;
    let message = "Service inspection completed; no operation was issued.";
    let mut out = reply(options, exit::OK, codes::OPERATION_SUCCEEDED, Some(message));
    let inspection = object! {
        "dryRun" => true, "inspectionOnly" => true, "operationIssued" => false, "operationSucceeded" => false,
        "feasibility" => "not-evaluated", "requestSchemaVersion" => schema::SCHEMA2,
        "requestType" => message_types::CONTROL_OPERATION_REQUEST, "wouldIssue" => request,
    };
    for (name, value) in inspection.iter() {
        out.insert(name, value.clone());
    }
    out.insert("knownFacts", JsonNode::Object(facts));
    out.insert("inventoryTimestampUtc", node(&inspected));
    Ok(emit(options, &out, exit::OK))
}

fn control_mode(mode: &apfs_model::open_enum::NetEnum<MountAccessMode>) -> Option<&'static str> {
    if *mode == MountAccessMode::ReadWrite {
        Some(modes::READ_WRITE)
    } else if *mode == MountAccessMode::ReadOnly {
        Some(modes::READ_ONLY)
    } else {
        None
    }
}

// Selection

fn is_selected(device: &str, volume: &str, options: &Options) -> bool {
    options.device_id.as_deref().is_none_or(|id| equals_ignore_case(device, id))
        && options.volume_id.as_deref().is_none_or(|id| equals_ignore_case(volume, id))
}

fn select_devices(devices: Vec<DeviceInventory>, options: &Options) -> Reply<Vec<DeviceInventory>> {
    if options.device_id.is_none() && options.volume_id.is_none() {
        return Ok(devices);
    }
    let mut selected = Vec::new();
    for mut device in devices {
        let is_wanted = options.device_id.as_deref().is_none_or(|id| equals_ignore_case(&device.device.device_id, id));
        if let Some(volume) = &options.volume_id {
            device.volumes.retain(|v| equals_ignore_case(&v.volume_id, volume));
        }
        if is_wanted && !(options.volume_id.is_some() && device.volumes.is_empty()) {
            selected.push(device);
        }
    }
    if selected.is_empty() { Err(Failure::missing("The exact device or volume was not found.")) } else { Ok(selected) }
}

/// The whole status, or that of the one selected volume.
fn select_status(status: &StatusChangedPayload, options: &Options) -> Reply<StatusChangedPayload> {
    let mut status = status.clone();
    if options.device_id.is_none() && options.volume_id.is_none() {
        return Ok(status);
    }
    let mut mounted = status.mounted_volumes.take().unwrap_or_default();
    mounted.retain(|m| is_selected(&m.device_id, &m.volume_id, options));
    let [only] = &mounted[..] else {
        return Err(if mounted.is_empty() {
            Failure::missing("The exact device or volume is not currently mounted.")
        } else {
            Failure::operation("The selector must resolve to exactly one mounted volume.")
        });
    };
    let v = only.clone();
    Ok(StatusChangedPayload {
        mount_points: vec![v.mount_point],
        state: v.state,
        write_enabled: v.write_enabled,
        write_backend: v.write_backend,
        commit_model: v.commit_model,
        native_write_readiness: v.native_write_readiness,
        native_write_engine_state: v.native_write_engine_state,
        native_write_validation_state: v.native_write_validation_state,
        native_write_safety_state: v.native_write_safety_state,
        recovery_active: v.recovery_active,
        recovery_reason: v.recovery_reason,
        last_recovery_action: v.last_recovery_action,
        last_commit_xid: v.last_commit_xid,
        write_incompatibilities: v.write_incompatibilities,
        write_unsupported_features: v.write_unsupported_features,
        dirty_transaction_count: v.dirty_transaction_count,
        shutdown_drain_active: v.shutdown_drain_active,
        in_flight_mutation_callbacks: v.in_flight_mutation_callbacks,
        native_write_validation_evidence: v.native_write_validation_evidence,
        native_write_diagnostics: v.native_write_diagnostics,
        mounted_volumes: Some(mounted),
        ..status
    })
}
