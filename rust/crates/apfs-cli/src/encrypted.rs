//! register-image, unlock, lock and change-password. Passwords arrive on standard input only.

use crate::app;
use crate::devices::{conflict, connect, finished_by_name, request};
use crate::options::{Options, Refused};
use crate::output::{exit, interrupted, invalid, new_operation_id, refuse, Outcome, Stop};
use crate::service::{Deadline, Service};
use apfs_ipc::app::{AppAnswer, AppRequest, PART};
use apfs_ipc::constants::commands;
use apfs_ipc::credential_transport;
use apfs_ipc::messages::{ApfsControlTarget, ControlOperationRequestPayload, OperationResultPayload};
use apfs_ipc::selected_target;
use apfs_json::ReadOptions;
use apfs_model::credential::{CancellationToken, SupervisedCredential, SupervisedCredentialSet};
use apfs_model::encrypted::EncryptedImageProfile;
use apfs_model::error::{Error, Result};
use apfs_win::ordinal::equals_ignore_case;
use std::time::Duration;

const RECEIVE_MILLISECONDS: i32 = 5_000;

fn stop_on_interrupt() -> Result<()> {
    if crate::service::interrupted() { Err(Error::OperationCanceled) } else { Ok(()) }
}

/// Reads the selectors of an image; repeated and unknown members are refused.
fn read_profile(path: &str) -> Result<Option<EncryptedImageProfile>> {
    let bytes = std::fs::read(path).map_err(|e| Error::io(e.to_string()))?;
    let options = ReadOptions::STRICT_IPC;
    let value = apfs_json::read::parse_bytes(&bytes, &options).ok().filter(|_| bytes.len() <= 8192);
    Ok(value.and_then(|value| apfs_json::from_value::<EncryptedImageProfile>(&value, &options).ok()).filter(|p| p.is_valid()))
}

pub fn run(args: &[String]) -> Outcome {
    let mut id = None;
    match encrypted(args, &mut id) {
        Ok(done) => done,
        Err(Stop::Refused(message)) => invalid(&args[0], id.as_deref(), args, &message, None),
        Err(Stop::Broken) => interrupted(id.as_deref(), "Encrypted image operation"),
    }
}

fn encrypted(args: &[String], id: &mut Option<String>) -> std::result::Result<Outcome, Stop> {
    let command = args[0].as_str();
    let names = ["--profile", "--device-id", "--volume-id", "--operation-id"];
    let options = Options::scan(&args[1..], &names, &["--credential-stdin", "--force"]).map_err(|refused| {
        Stop::Refused(match refused {
            Refused::DuplicateSwitch => "Duplicate credential input.".into(),
            Refused::Invalid => "Invalid or duplicate encrypted image option. Password arguments are forbidden.".into(),
        })
    })?;
    let Some(operation_id) = options.operation_id() else { return refuse("Invalid operation identity.") };
    let has_password = options.has("--credential-stdin");
    let volume = options.get("--device-id").zip(options.get("--volume-id"));
    let is_complete = match command {
        "register-image" => options.count() == 1 && options.get("--profile").is_some() && !has_password,
        _ => options.count() == 2 && volume.is_some() && has_password == (command != "lock"),
    };
    if !is_complete || (options.has("--force") && command != "lock") {
        return refuse("Use register-image --profile <selectors.json>, unlock --device-id <image> --volume-id <id> --credential-stdin, change-password --device-id <image> --volume-id <id> --credential-stdin (the old and the new password), or lock --device-id <image> --volume-id <id> [--force].");
    }
    *id = Some(operation_id.clone());
    let count = if command == "change-password" { 2 } else { 1 };
    let passwords = if has_password { Some(read_passwords(count)?) } else { None };
    let service = connect(Duration::from_secs(90 * count as u64))?;
    if let (Some((device, volume)), "lock", false) = (volume, command, options.has("--force")) {
        if let Some(used) = app::in_use(&service, Some(device), None, Some(volume)) {
            return Ok(conflict(command, &operation_id, &used));
        }
    }
    let target: ApfsControlTarget = match (options.get("--profile"), volume) {
        (Some(path), _) => match read_profile(path)? {
            Some(profile) => selected_target::for_image(&profile),
            None => return refuse("Invalid image selectors."),
        },
        (None, volume) => {
            let (device_id, volume_id) = volume.unwrap_or_default();
            let inventory = service.inventory("encrypted-inventory")?;
            let volumes = inventory.devices.iter().flat_map(|d| d.volumes.iter().map(move |v| (d, v)));
            let mut found = volumes.filter(|(_, v)| {
                equals_ignore_case(&v.device_id, device_id) && v.volume_id == volume_id && v.registered_image.is_some()
            });
            let (Some((device, volume)), None) = (found.next(), found.next()) else {
                return refuse("Select one registered encrypted image volume.");
            };
            let target = selected_target::create(device, volume)?;
            if !selected_target::matches(&inventory.devices, &target)? {
                return refuse("Ambiguous image identity.");
            }
            target
        }
    };
    let request = request(&operation_id, command, target, 80 * count as i64);
    Ok(finished_by_name(&operate(&service, &request, passwords)?))
}

fn read_passwords(count: usize) -> std::result::Result<SupervisedCredentialSet, Stop> {
    let input = SupervisedCredential::take_standard_input()?;
    let received = SupervisedCredentialSet::receive(input, count, &CancellationToken::new(), &mut stop_on_interrupt, RECEIVE_MILLISECONDS);
    if matches!(received, Err(Error::Io(_))) {
        return refuse("Nothing was done, because the password did not arrive in the expected form. For each password, send the bytes APC1, its length in bytes as a 32-bit number and its UTF-8 text through a pipe, then close the pipe.");
    }
    Ok(received?)
}

fn operate(service: &Service, request: &ControlOperationRequestPayload, passwords: Option<SupervisedCredentialSet>) -> Result<OperationResultPayload> {
    // The app opens a private pipe for the passwords once it has accepted the operation.
    std::thread::scope(|scope| {
        let sending = Deadline::after(service.deadline.remaining());
        if let Some(passwords) = passwords {
            let id = request.operation_id.as_str();
            scope.spawn(move || credential_transport::send(id, passwords, &sending));
        }
        service.operate(request)
    })
}

/// images find, open and remove: encrypted images and volumes without a selectors file.
pub fn images(args: &[String]) -> Outcome {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "help") {
        return app::run(&["images".into(), "help".into()]);
    }
    let is_human = args.iter().any(|a| a == "--human");
    let args: Vec<String> = args.iter().filter(|a| *a != "--human").cloned().collect();
    app::finish(&format!("images {}", args[0]), image(&args), is_human)
}

fn image(args: &[String]) -> std::result::Result<AppAnswer, app::Refusal> {
    let action = args[0].as_str();
    let (names, switches): (&[&'static str], &[&'static str]) = match action {
        "find" => (&["--image", "--device-id"], &[]),
        "open" => (&["--image", "--device-id", "--volume-id", "--number"], &["--changes", "--credential-stdin"]),
        "remove" => (&["--device-id", "--volume-id"], &[]),
        _ => return app::wrong(format!("There is no action '{action}'. See: images --help")),
    };
    let unclear = || app::wrong("The command line is not complete, or an option is unknown or given twice. See: images --help");
    let Ok(options) = Options::scan(&args[1..], names, switches) else { return unclear() };
    if action == "remove" {
        let (Some(device), Some(volume)) = (options.text("--device-id"), options.text("--volume-id")) else { return unclear() };
        return app::ask(&AppRequest::Press { id: ["remove", device, volume].join(&PART.to_string()), force: false });
    }
    let path = match (options.text("--image"), options.text("--device-id")) {
        // The app has another current folder.
        (Some(file), None) => std::path::absolute(file).map_or(file.to_string(), |path| path.to_string_lossy().into_owned()),
        (None, Some(device)) if !options.has("--changes") => device.to_string(),
        (None, Some(_)) => return app::wrong("--changes is only possible for an image file."),
        _ => return unclear(),
    };
    let number = match options.text("--number").map(str::parse::<usize>) {
        Some(Ok(number)) if number > 0 => Some(number),
        None => None,
        _ => return app::wrong("--number is a number from images find."),
    };
    if action == "open" && !options.has("--credential-stdin") {
        return app::wrong("The password is only accepted over standard input, with --credential-stdin. See: images --help");
    }
    let stopped = |stop: Stop| match stop {
        Stop::Refused(message) => (exit::INVALID_ARGUMENTS, message),
        Stop::Broken => (exit::SERVICE_UNAVAILABLE, "APFS Access did not finish this. Look at the result with: list".to_string()),
    };
    let passwords = if action == "open" { Some(read_passwords(1).map_err(stopped)?) } else { None };
    let mut found = app::ask(&AppRequest::FindEncrypted { path, changes: options.has("--changes") })?;
    if let Some(wanted) = options.text("--volume-id") {
        found.encrypted.retain(|one| one.profile.volume_id().is_ok_and(|id| id == wanted));
    }
    if found.success && found.encrypted.is_empty() {
        return Ok(AppAnswer::of(Err("No encrypted APFS volume was found there. Compressed and encrypted Mac images must first be converted on a Mac.".into())));
    }
    if passwords.is_none() || !found.success {
        return Ok(found);
    }
    let count = found.encrypted.len();
    let chosen = match number {
        None if count > 1 => return app::wrong("There are several passwords or volumes. Choose one with --number, see: images find"),
        number => found.encrypted.into_iter().nth(number.unwrap_or(1) - 1),
    };
    let Some(chosen) = chosen else { return app::wrong(format!("--number can be 1 to {count}.")) };
    let target = selected_target::for_image(&chosen.profile);
    let service = connect(Duration::from_secs(180)).map_err(stopped)?;
    let added = service.operate(&request(&new_operation_id(), commands::REGISTER_IMAGE, target.clone(), 80)).map_err(app::broken)?;
    let result = match added.success {
        true => operate(&service, &request(&new_operation_id(), commands::UNLOCK, target, 80), passwords).map_err(app::broken)?,
        false => added,
    };
    let text = result.diagnostic.unwrap_or_default();
    Ok(AppAnswer::of(if result.success { Ok("The volume is unlocked.".into()) } else { Err(text) }))
}
