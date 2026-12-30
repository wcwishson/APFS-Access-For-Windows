//! xattr: lists, reads, writes and removes the extended attributes of a file on a mounted volume.
//! The mounted volume shows each attribute as an NTFS-style stream named by its UTF-8 bytes.

use crate::object;
use crate::options::Options;
use crate::output::{node, Outcome};
use apfs_backend::error::{Error, Result};
use apfs_model::net::Guid;
use apfs_win::dotnet::{get_full_path, is_path_fully_qualified};
use apfs_win::files;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;

const PREFIX: &str = ":APFS.Xattr.";
const SUFFIX: &str = ":$DATA";
const PROTOCOL: &str = ":APFS.XattrProtocol:$DATA";
const MAX_WRITE: u64 = 1024 * 1024;
const SHARE_READ: u32 = 1;
const SHARE_READ_WRITE: u32 = 3;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Attribute {
    name: String,
    bytes: i64,
}

pub fn run(args: &[String]) -> Outcome {
    let action = args.first().map_or("help", String::as_str);
    let id = Guid::new_v4().to_n();
    if action == "help" || action == "--help" {
        let usage = [
            "xattr list --path PATH",
            "xattr read --path PATH --name NAME --output FILE",
            "xattr write --path PATH --name NAME --input FILE",
            "xattr remove --path PATH --name NAME",
        ];
        let reply = object! {
            "success" => true, "command" => "xattr", "operationId" => id, "exitCode" => 0, "usage" => usage, "maxWriteBytes" => MAX_WRITE,
        };
        return Outcome::json(&reply, 0);
    }
    let mut reply = object! { "success" => true, "command" => "xattr", "action" => action, "operationId" => id, "exitCode" => 0 };
    match perform(action, args) {
        Ok(facts) => {
            for (name, value) in facts.iter() {
                reply.insert(name, value.clone());
            }
            Outcome::json(&reply, 0)
        }
        Err(error) => {
            let (exit, code) = if error.is_argument_exception() { (2, "InvalidArguments") } else { (5, "OperationFailed") };
            reply.insert("success", node(&false));
            reply.insert("exitCode", node(&exit));
            reply.insert("errorCode", node(code));
            reply.insert("error", node(error.message()));
            Outcome::json(&reply, exit)
        }
    }
}

fn perform(action: &str, args: &[String]) -> Result<apfs_ipc::node::JsonObject> {
    let allowed: &[&str] = match action {
        "list" => &["--path"],
        "read" => &["--path", "--name", "--output"],
        "write" => &["--path", "--name", "--input"],
        "remove" => &["--path", "--name"],
        _ => return Err(Error::argument("Unknown xattr action. Use xattr help.")),
    };
    let names = ["--path", "--name", "--input", "--output"];
    let args: Vec<String> = args[1..].iter().filter(|a| *a != "--json").cloned().collect();
    let options =
        Options::scan(&args, &names, &[]).map_err(|_| Error::argument("Unknown, duplicate, or incomplete xattr option."))?;
    let required = |name: &str| {
        options.get(name).filter(|v| !v.is_empty()).ok_or_else(|| Error::argument(format!("Missing {name}.")))
    };
    let path = file_path(required("--path")?)?;
    let name = if action == "list" { None } else { Some(required("--name")?) };
    if names.iter().any(|n| options.get(n).is_some() && !allowed.contains(n)) {
        return Err(Error::argument("An option is not applicable to this xattr action."));
    }
    let other = match allowed.get(2) {
        Some(option) => file_path(required(option)?)?,
        None => String::new(),
    };
    let payload = if action == "write" { read_input(&other)? } else { Vec::new() };
    // The open handle keeps the file from being replaced during the operation.
    let (owner, stream_owner) = open_owner(&path)?;
    let (mut bytes, mut attributes) = (None, None);
    if let Some(name) = name {
        let stream = stream_owner + &stream_name(name)?;
        match action {
            "read" => bytes = Some(export(&stream, &other)?),
            "write" => bytes = Some(store(&stream, &payload)?),
            _ => remove(&stream)?,
        }
    } else {
        attributes = Some(list(&owner)?);
    }
    Ok(object! { "path" => path, "name" => name, "bytes" => bytes, "attributes" => attributes })
}

fn on_path(path: &str) -> impl Fn(std::io::Error) -> Error + '_ {
    move |error| match error.raw_os_error() {
        Some(code) => Error::from_win32_path(code as u32, path),
        None => Error::io(error.to_string()),
    }
}

fn file_path(path: &str) -> Result<String> {
    const MESSAGE: &str = "Use a fully qualified file path without a device prefix or stream suffix.";
    let full = Some(path).filter(|p| is_path_fully_qualified(p) && !p.contains('\0')).and_then(|p| get_full_path(p).ok());
    full.filter(|p| !p.starts_with(r"\\.\") && !p.starts_with(r"\\?\") && !p.chars().skip(2).any(|c| c == ':'))
        .ok_or_else(|| Error::argument(MESSAGE))
}

fn stream_name(name: &str) -> Result<String> {
    if !(1..=821).contains(&name.len()) || name.contains('\0') {
        return Err(Error::argument("The attribute name must contain 1 to 821 UTF-8 bytes and no NUL."));
    }
    let hex: String = name.bytes().map(|b| format!("{b:02X}")).collect();
    Ok(format!("{PREFIX}{hex}{SUFFIX}"))
}

/// The attribute a stream stands for; `None` for any other stream.
fn attribute_name(stream: &str) -> Result<Option<String>> {
    let invalid = || Error::invalid_data("Invalid APFS attribute stream name.");
    let Some(hex) = stream.get(..PREFIX.len()).filter(|p| p.eq_ignore_ascii_case(PREFIX)).map(|_| &stream[PREFIX.len()..]) else {
        return Ok(None);
    };
    let end = hex.len().checked_sub(SUFFIX.len()).ok_or_else(invalid)?;
    if !hex.get(end..).is_some_and(|s| s.eq_ignore_ascii_case(SUFFIX)) {
        return Err(Error::invalid_data("The APFS attribute stream has an invalid type."));
    }
    let digits: Option<Vec<u32>> = hex[..end].chars().map(|c| c.to_digit(16)).collect();
    let digits = digits.filter(|d| !d.is_empty() && d.len() % 2 == 0).ok_or_else(invalid)?;
    let bytes = digits.chunks(2).map(|pair| (pair[0] * 16 + pair[1]) as u8).collect();
    let name = String::from_utf8(bytes).map_err(|_| invalid())?;
    stream_name(&name).map_err(|_| invalid())?;
    Ok(Some(name))
}

fn open_owner(path: &str) -> Result<(File, String)> {
    let open = |owner: &str| OpenOptions::new().read(true).share_mode(SHARE_READ_WRITE).open(format!("{owner}{PROTOCOL}"));
    let mut owner = path.to_string();
    let mut opened = open(&owner);
    if opened.is_err() && std::path::Path::new(path).is_dir() {
        // The root of a mounted volume needs an explicit dot before a stream name.
        owner = format!(r"{}\.", path.trim_end_matches(['\\', '/']));
        opened = open(&owner);
    }
    let missing = "The path must belong to a mounted APFS volume providing durable attributes. Remount with the updated app.";
    let mut file = opened.map_err(|error| match error.raw_os_error() {
        Some(2 | 123) => Error::not_supported(missing),
        _ => on_path(path)(error),
    })?;
    let volume = files::volume_information(file.as_handle()).map_err(Error::win32)?;
    if volume.file_system_name != "APFS" {
        return Err(Error::not_supported("The path must belong to a mounted APFS volume."));
    }
    let mut protocol = Vec::new();
    (&mut file).take(64).read_to_end(&mut protocol).map_err(on_path(path))?;
    if protocol != b"APFS-XATTR/1\n" {
        return Err(Error::invalid_data("The mounted provider has an incompatible attribute protocol."));
    }
    Ok((file, owner))
}

fn list(owner: &File) -> Result<Vec<Attribute>> {
    let streams = files::stream_information(owner.as_handle()).map_err(Error::win32)?;
    let mut found: Vec<Attribute> = Vec::new();
    for (stream, bytes) in streams {
        if let Some(name) = attribute_name(&stream)? {
            if bytes < 0 || found.iter().any(|a| a.name == name) {
                return Err(Error::invalid_data("Duplicate APFS attribute stream."));
            }
            found.push(Attribute { name, bytes });
        }
    }
    found.sort_by_cached_key(|a| a.name.encode_utf16().collect::<Vec<_>>());
    Ok(found)
}

fn read_input(path: &str) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    let input = OpenOptions::new().read(true).share_mode(SHARE_READ).open(path).map_err(on_path(path))?;
    input.take(MAX_WRITE + 1).read_to_end(&mut payload).map_err(on_path(path))?;
    if payload.len() as u64 > MAX_WRITE {
        return Err(Error::argument("Attribute writes currently support at most 1 MiB."));
    }
    Ok(payload)
}

/// Copies an attribute to a new file; the file appears only when it is complete.
fn export(stream: &str, destination: &str) -> Result<i64> {
    if std::path::Path::new(destination).is_file() {
        return Err(Error::io("The output file already exists."));
    }
    let mut input = OpenOptions::new().read(true).share_mode(SHARE_READ).open(stream).map_err(on_path(stream))?;
    let temporary = format!("{destination}.{}.tmp", Guid::new_v4().to_n());
    let mut output =
        OpenOptions::new().write(true).create_new(true).share_mode(0).open(&temporary).map_err(on_path(&temporary))?;
    let copied = std::io::copy(&mut input, &mut output).and_then(|length| output.sync_all().map(|()| length));
    drop(output);
    // A hard link, unlike a rename, never replaces an existing file.
    let done = copied.and_then(|length| std::fs::hard_link(&temporary, destination).map(|()| length));
    let removed = std::fs::remove_file(&temporary);
    let length = done.map_err(on_path(destination))?;
    removed.map_err(on_path(&temporary))?;
    Ok(length as i64)
}

fn store(stream: &str, payload: &[u8]) -> Result<i64> {
    let mut readback = Vec::new();
    let write = || -> std::io::Result<()> {
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(0).open(stream)?;
        file.write_all(payload)?;
        file.set_len(payload.len() as u64)?;
        file.sync_all()?;
        file.rewind()?;
        file.read_to_end(&mut readback)?;
        Ok(())
    };
    let mut write = write;
    write().map_err(on_path(stream))?;
    if readback != payload {
        return Err(Error::io("The attribute readback did not match the input."));
    }
    Ok(payload.len() as i64)
}

fn remove(stream: &str) -> Result<()> {
    let system = |error: std::io::Error| Error::win32(error.raw_os_error().unwrap_or(0) as u32);
    std::fs::remove_file(stream).map_err(system)?;
    match OpenOptions::new().access_mode(0x80).share_mode(SHARE_READ_WRITE).custom_flags(BACKUP_SEMANTICS).open(stream) {
        Ok(_) => Err(Error::io("The attribute remains visible after removal.")),
        Err(error) if matches!(error.raw_os_error(), Some(2 | 3)) => Ok(()),
        Err(error) => Err(system(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_backend::error::ErrorKind;

    #[test]
    fn attribute_names_survive_the_stream_name() {
        for name in ["com.apple.FinderInfo", "ü", "名前"] {
            assert_eq!(attribute_name(&stream_name(name).unwrap()).unwrap().as_deref(), Some(name));
        }
        assert!(attribute_name("::$DATA").unwrap().is_none());
        assert_eq!(attribute_name(":APFS.Xattr.4G:$DATA").unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(stream_name("").is_err() && stream_name(&"x".repeat(822)).is_err());
    }
}
