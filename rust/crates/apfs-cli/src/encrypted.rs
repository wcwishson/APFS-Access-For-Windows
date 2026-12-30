//! register-image, unlock, lock and change-password. Passwords arrive on standard input only.

use crate::devices::{connect, finished_by_name, request};
use crate::options::{Options, Refused};
use crate::output::{interrupted, invalid, refuse, Outcome, Stop};
use crate::service::Deadline;
use apfs_ipc::credential_transport;
use apfs_ipc::messages::ApfsControlTarget;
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
    let options = Options::scan(&args[1..], &names, &["--credential-stdin"]).map_err(|refused| {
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
    if !is_complete {
        return refuse("Use register-image --profile <selectors.json>, unlock --device-id <image> --volume-id <id> --credential-stdin, change-password --device-id <image> --volume-id <id> --credential-stdin (the old and the new password), or lock --device-id <image> --volume-id <id>.");
    }
    *id = Some(operation_id.clone());
    let count = if command == "change-password" { 2 } else { 1 };
    let passwords = if has_password {
        let input = SupervisedCredential::take_standard_input()?;
        let received = SupervisedCredentialSet::receive(input, count, &CancellationToken::new(), &mut stop_on_interrupt, RECEIVE_MILLISECONDS);
        if matches!(received, Err(Error::Io(_))) {
            return refuse("Nothing was done, because the password did not arrive in the expected form. For each password, send the bytes APC1, its length in bytes as a 32-bit number and its UTF-8 text through a pipe, then close the pipe.");
        }
        Some(received?)
    } else {
        None
    };
    let service = connect(Duration::from_secs(90 * count as u64))?;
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
    // The app opens a private pipe for the passwords once it has accepted the operation.
    let result = std::thread::scope(|scope| {
        let sending = Deadline::after(service.deadline.remaining());
        if let Some(passwords) = passwords {
            let id = operation_id.as_str();
            scope.spawn(move || credential_transport::send(id, passwords, &sending));
        }
        service.operate(&request)
    })?;
    Ok(finished_by_name(&result))
}
