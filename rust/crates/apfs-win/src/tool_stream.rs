//! Runs a packaged program that reports line by line while it works, such as the drive check.

use std::io::{BufRead, BufReader, Read};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::launch::{CREATE_NO_WINDOW, CREATE_PROCESS_LOCK};

/// No line of ours is longer; a program that writes more is broken.
const LONGEST_LINE: u64 = 16 << 20;
const LOOK: Duration = Duration::from_millis(100);

/// How a program ended.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ended {
    /// `None` when it had to be stopped: it said nothing for too long.
    pub code: Option<i32>,
    /// What it wrote to standard error, at most a few lines.
    pub complaint: String,
}

/// Hands every line of standard output to `line`. When `cancelled` turns true, standard input is
/// closed, which asks the program to stop by itself; it is only ended by force after `silence`
/// without a line.
pub fn run(
    program: &Path,
    arguments: &[String],
    silence: Duration,
    cancelled: &dyn Fn() -> bool,
    line: &mut dyn FnMut(&str),
) -> std::io::Result<Ended> {
    let mut command = Command::new(program);
    command.args(arguments).creation_flags(CREATE_NO_WINDOW);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = {
        // The pipe ends must not be inherited by a mount program that starts at the same moment.
        let _one = CREATE_PROCESS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        command.spawn()?
    };
    let mut input = child.stdin.take();
    let mut output = BufReader::new(child.stdout.take().expect("redirected"));
    let errors = child.stderr.take().expect("redirected");
    let (sender, lines) = channel();
    std::thread::spawn(move || loop {
        let mut bytes = Vec::new();
        match output.by_ref().take(LONGEST_LINE).read_until(b'\n', &mut bytes) {
            Ok(read) if read > 0 && sender.send(String::from_utf8_lossy(&bytes).trim_end().to_string()).is_ok() => {}
            _ => return,
        }
    });
    let complaint = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut errors = errors;
        let _ = errors.by_ref().take(4096).read_to_end(&mut bytes);
        let _ = std::io::copy(&mut errors, &mut std::io::sink());
        String::from_utf8_lossy(&bytes).trim().to_string()
    });
    let mut heard = Instant::now();
    let mut killed = false;
    loop {
        match lines.recv_timeout(LOOK) {
            Ok(text) => {
                heard = Instant::now();
                line(&text);
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if input.is_some() && cancelled() {
            input = None;
        }
        if heard.elapsed() >= silence {
            killed = true;
            break;
        }
    }
    // It closed its output, so it is about to end; one that hangs there is stopped too.
    while !killed && child.try_wait()?.is_none() {
        killed = heard.elapsed() >= silence;
        std::thread::sleep(Duration::from_millis(5));
    }
    if killed {
        let _ = child.kill();
    }
    let code = child.wait()?.code();
    Ok(Ended { code: code.filter(|_| !killed), complaint: complaint.join().unwrap_or_default() })
}
