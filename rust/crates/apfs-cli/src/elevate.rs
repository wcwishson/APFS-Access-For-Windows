//! `--elevate`: runs the same command in a second copy of this program that Windows starts
//! with administrator rights, and hands its output back through a private pipe.

use crate::output::Outcome;
use apfs_model::net::Guid;
use apfs_win::command_line::build_process_command_line;
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS};
use windows_sys::Win32::System::Threading::{GetProcessId, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NO_CONSOLE, SHELLEXECUTEINFOW};

const CHILD: &str = "--apfs-cli-elevation-child";
const PIPE_PREFIX: &str = "apfs-cli-";
const OUTPUT_LIMIT: u64 = 64 << 20;

/// Asks Windows for administrator rights and runs `args` with them.
pub fn run(args: &[String]) -> Result<Outcome> {
    relay(args, start_as_administrator)
}

/// The arguments and pipe of a copy started by [`run`]; `None` for an ordinary start.
pub fn child(args: &[String]) -> Option<(&str, &[String])> {
    let [marker, pipe, rest @ ..] = args else { return None };
    let token = pipe.strip_prefix(PIPE_PREFIX)?;
    (marker == CHILD && token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit())).then_some((pipe, rest))
}

/// Sends a finished command's output to the copy that asked for it.
pub fn answer(pipe: &str, done: &Outcome) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    // The waiting side may learn who we are but not act with our rights.
    let path = format!(r"\\.\pipe\{pipe}");
    let mut pipe = File::options().write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(path)?;
    let mut message = done.exit.to_le_bytes().to_vec();
    message.extend((done.stdout.len() as u64).to_le_bytes());
    message.extend(done.stdout.as_bytes());
    message.extend(done.stderr.as_bytes());
    pipe.write_all(&message)
}

fn relay(args: &[String], start: impl FnOnce(&[String]) -> Result<OwnedHandle>) -> Result<Outcome> {
    let name = format!("{PIPE_PREFIX}{}", Guid::new_v4().to_n());
    let path = format!(r"\\.\pipe\{name}");
    let wide = to_wide(&path);
    // SAFETY: the name is NUL-terminated and the new handle is owned right away.
    let mut pipe = unsafe {
        let open = PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE;
        let handle = CreateNamedPipeW(wide.as_ptr(), open, PIPE_REJECT_REMOTE_CLIENTS, 1, 0, 1 << 16, 0, std::ptr::null());
        if handle == INVALID_HANDLE_VALUE {
            return Err(Error::last_os_error());
        }
        File::from_raw_handle(handle)
    };
    let process = start(&[&[CHILD.to_owned(), name], args].concat())?;
    // SAFETY: the process handle stays open while the id is read.
    let id = unsafe { GetProcessId(process.as_raw_handle()) };
    // A copy that ends without answering must not leave this one waiting: connect in its place.
    std::thread::spawn(move || {
        // SAFETY: the thread owns the handle it waits on.
        unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) };
        let _ = File::options().write(true).open(path);
    });
    let mut client = 0;
    // SAFETY: both calls use this open pipe. A client that was faster than us makes the first
    // one report an error, so only the client's id decides.
    unsafe {
        ConnectNamedPipe(pipe.as_raw_handle(), std::ptr::null_mut());
        GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut client);
    }
    if id == 0 || client != id {
        return Err(Error::new(ErrorKind::ConnectionAborted, "the elevated command ended without an answer"));
    }
    let mut message = Vec::new();
    // The other side closing the pipe is the normal end.
    match (&mut pipe).take(OUTPUT_LIMIT).read_to_end(&mut message) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => return Err(error),
        _ => {}
    }
    decode(&message).ok_or_else(|| Error::new(ErrorKind::InvalidData, "the elevated command's answer is incomplete"))
}

fn decode(message: &[u8]) -> Option<Outcome> {
    let (exit, rest) = message.split_first_chunk::<4>()?;
    let (length, rest) = rest.split_first_chunk::<8>()?;
    let (stdout, stderr) = rest.split_at_checked(usize::try_from(u64::from_le_bytes(*length)).ok()?)?;
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).ok();
    Some(Outcome { stdout: text(stdout)?, stderr: text(stderr)?, exit: i32::from_le_bytes(*exit) })
}

fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn start_as_administrator(args: &[String]) -> Result<OwnedHandle> {
    let program = std::env::current_exe()?.to_string_lossy().into_owned();
    let line = build_process_command_line(&program, args, "");
    let (verb, file) = (to_wide("runas"), to_wide(&program));
    // Only the arguments: the program is named separately.
    let arguments = to_wide(line[build_process_command_line(&program, &[], "").len()..].trim_start());
    // SAFETY: every string outlives the call, and the returned handle is owned right away.
    unsafe {
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: arguments.as_ptr(),
            ..std::mem::zeroed()
        };
        if ShellExecuteExW(&mut info) == 0 {
            return Err(Error::last_os_error());
        }
        if info.hProcess.is_null() {
            return Err(Error::other("Windows did not return the elevated process"));
        }
        Ok(OwnedHandle::from_raw_handle(info.hProcess))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_owned()).collect()
    }

    #[test]
    fn only_a_private_pipe_name_makes_a_child() {
        let pipe = format!("apfs-cli-{}", "0f".repeat(16));
        assert_eq!(child(&strings(&[CHILD, &pipe, "status"])), Some((pipe.as_str(), &strings(&["status"])[..])));
        for args in [&[CHILD][..], &[CHILD, "apfs-cli-1"], &[CHILD, r"apfs-cli-..\x"], &["status", &pipe]] {
            assert_eq!(child(&strings(args)), None, "{args:?}");
        }
    }

    /// The whole hand-over with a stand-in process; the real one needs a person to click "Yes".
    #[test]
    fn output_and_exit_code_come_back() {
        let done = relay(&strings(&["ignored"]), |args| {
            let (pipe, rest) = child(args).expect("starts as a child");
            assert_eq!(rest, strings(&["ignored"]));
            let script = format!(
                "$p=[IO.Pipes.NamedPipeClientStream]::new('.','{pipe}','Out');$p.Connect(5000);\
                 [byte[]]$b=7,0,0,0,3,0,0,0,0,0,0,0,97,195,164,98;$p.Write($b,0,$b.Length);$p.Dispose()"
            );
            Ok(std::process::Command::new("powershell").args(["-NoProfile", "-Command", &script]).spawn()?.into())
        })
        .unwrap();
        assert_eq!((done.exit, done.stdout.as_str(), done.stderr.as_str()), (7, "aä", "b"));
    }

    #[test]
    fn a_process_that_ends_silently_is_an_error() {
        let silent = |_: &[String]| Ok(std::process::Command::new("cmd").args(["/c", "exit 0"]).spawn()?.into());
        assert_eq!(relay(&[], silent).unwrap_err().kind(), ErrorKind::ConnectionAborted);
    }
}
