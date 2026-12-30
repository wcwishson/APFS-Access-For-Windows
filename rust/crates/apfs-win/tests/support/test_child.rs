//! Child process for the apfs-win launch tests (the Rust stand-in for the 1.0.7 GuardianChild
//! helper). Commands run left to right:
//!
//! - `--ready <path>`: write the PID (or, with `GUARDIAN_CHILD_DESCENDANT=1`, the PID of a
//!   spawned `--descendant` copy) to `<path>.pending`, then rename it to `<path>`.
//! - `--descendant <path>`: sleep 30 s.
//! - `--spawn-sleeper <path>`: spawn a `--descendant` copy (inheriting the std handles) and
//!   write its PID to `<path>`.
//! - `--sleep <ms>`: sleep.
//! - `--stdout <text>` / `--stderr <text>`: write text (no newline) and flush.
//! - `--stdout-bytes <hex>` / `--stderr-bytes <hex>`: write raw bytes.
//! - `--flood <bytes>`: write that many `x` bytes to stdout.
//! - `--echo-stdin`: copy stdin to stdout until EOF.
//! - `--stdin-to-file <path>`: copy stdin to a file until EOF.
//! - `--env-dump <path>`: write the raw `GetEnvironmentStringsW` block (UTF-16LE bytes).
//! - `--cwd-dump <path>`: write the current directory (UTF-8).
//! - `--cmdline-dump <path>`: write `GetCommandLineW()` (UTF-8).
//! - `--probe-handle <value> <path>`: write `invalid`, the final path of the file the handle
//!   value names in this process, or `valid` (proves whether a file handle was inherited).
//! - `--std-types <path>`: write `GetFileType` of the three std handles, comma separated.
//! - `--exit <code>`: exit with that code.

mod imp {
    use std::io::{Read, Write};

    extern "system" {
        fn GetEnvironmentStringsW() -> *mut u16;
        fn FreeEnvironmentStringsW(block: *mut u16) -> i32;
        fn GetCommandLineW() -> *const u16;
        fn GetHandleInformation(handle: isize, flags: *mut u32) -> i32;
        fn GetStdHandle(kind: u32) -> isize;
        fn GetFileType(handle: isize) -> u32;
        fn GetFinalPathNameByHandleW(handle: isize, path: *mut u16, length: u32, flags: u32) -> u32;
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
    }

    fn write_ready(path: &str) {
        let mut ready_pid = std::process::id();
        if std::env::var("GUARDIAN_CHILD_DESCENDANT").as_deref() == Ok("1") {
            let child = std::process::Command::new(std::env::current_exe().expect("exe"))
                .env_remove("GUARDIAN_CHILD_DESCENDANT")
                .args(["--descendant", path])
                .spawn()
                .expect("spawn descendant");
            ready_pid = child.id();
            std::mem::forget(child);
        }
        let pending = format!("{path}.pending");
        std::fs::write(&pending, ready_pid.to_string()).expect("write pending");
        std::fs::rename(&pending, path).expect("rename ready");
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut index = 0;
        let next = |index: &mut usize| {
            *index += 1;
            args.get(*index - 1).cloned().expect("missing argument")
        };
        while index < args.len() {
            let command = next(&mut index);
            match command.as_str() {
                "--ready" => write_ready(&next(&mut index)),
                "--spawn-sleeper" => {
                    // A descendant that inherits this process's std handles and sleeps 30 s;
                    // its PID goes to <path> (pending + rename).
                    let path = next(&mut index);
                    let child = std::process::Command::new(std::env::current_exe().expect("exe"))
                        .args(["--descendant", &path])
                        .spawn()
                        .expect("spawn sleeper");
                    let pending = format!("{path}.pending");
                    std::fs::write(&pending, child.id().to_string()).expect("write pending");
                    std::fs::rename(&pending, &path).expect("rename");
                    std::mem::forget(child);
                }
                "--descendant" => {
                    let _ = next(&mut index);
                    std::thread::sleep(std::time::Duration::from_secs(30));
                }
                "--sleep" => std::thread::sleep(std::time::Duration::from_millis(next(&mut index).parse().expect("ms"))),
                "--stdout" => {
                    let mut out = std::io::stdout();
                    out.write_all(next(&mut index).as_bytes()).expect("stdout");
                    out.flush().expect("flush");
                }
                "--stderr" => {
                    let mut err = std::io::stderr();
                    err.write_all(next(&mut index).as_bytes()).expect("stderr");
                    err.flush().expect("flush");
                }
                "--stdout-bytes" => {
                    let mut out = std::io::stdout();
                    out.write_all(&hex(&next(&mut index))).expect("stdout");
                    out.flush().expect("flush");
                }
                "--stderr-bytes" => {
                    let mut err = std::io::stderr();
                    err.write_all(&hex(&next(&mut index))).expect("stderr");
                    err.flush().expect("flush");
                }
                "--flood" => {
                    let count: usize = next(&mut index).parse().expect("count");
                    let chunk = vec![b'x'; 65536];
                    let mut out = std::io::stdout();
                    let mut left = count;
                    while left > 0 {
                        let take = left.min(chunk.len());
                        if out.write_all(&chunk[..take]).is_err() {
                            break;
                        }
                        left -= take;
                    }
                    let _ = out.flush();
                }
                "--echo-stdin" => {
                    let mut data = Vec::new();
                    std::io::stdin().read_to_end(&mut data).expect("stdin");
                    let mut out = std::io::stdout();
                    out.write_all(&data).expect("stdout");
                    out.flush().expect("flush");
                }
                "--stdin-to-file" => {
                    let path = next(&mut index);
                    let mut data = Vec::new();
                    std::io::stdin().read_to_end(&mut data).expect("stdin");
                    std::fs::write(path, data).expect("stdin file");
                }
                "--env-dump" => {
                    let path = next(&mut index);
                    // SAFETY: the block ends with two NULs and is freed after copying.
                    let bytes = unsafe {
                        let block = GetEnvironmentStringsW();
                        let mut length = 0usize;
                        while !(*block.add(length) == 0 && *block.add(length + 1) == 0) {
                            length += 1;
                        }
                        let units = std::slice::from_raw_parts(block, length + 2).to_vec();
                        FreeEnvironmentStringsW(block);
                        units.iter().flat_map(|unit| unit.to_le_bytes()).collect::<Vec<u8>>()
                    };
                    std::fs::write(path, bytes).expect("env dump");
                }
                "--cwd-dump" => {
                    let path = next(&mut index);
                    std::fs::write(path, std::env::current_dir().expect("cwd").display().to_string()).expect("cwd dump");
                }
                "--cmdline-dump" => {
                    let path = next(&mut index);
                    // SAFETY: GetCommandLineW returns a NUL-terminated string owned by the process.
                    let text = unsafe {
                        let line = GetCommandLineW();
                        let mut length = 0usize;
                        while *line.add(length) != 0 {
                            length += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(line, length))
                    };
                    std::fs::write(path, text).expect("cmdline dump");
                }
                "--probe-handle" => {
                    let value: isize = next(&mut index).parse().expect("handle");
                    let path = next(&mut index);
                    let mut flags = 0u32;
                    // SAFETY: GetHandleInformation only validates the value in this process.
                    let valid = unsafe { GetHandleInformation(value, &mut flags) } != 0;
                    let report = if !valid {
                        "invalid".to_string()
                    } else {
                        let mut buffer = vec![0u16; 1024];
                        // SAFETY: `buffer` is writable for its length; an unrelated or non-file
                        // handle just makes the call fail.
                        let length = unsafe { GetFinalPathNameByHandleW(value, buffer.as_mut_ptr(), buffer.len() as u32, 0) } as usize;
                        if length == 0 || length >= buffer.len() {
                            "valid".to_string()
                        } else {
                            String::from_utf16_lossy(&buffer[..length])
                        }
                    };
                    std::fs::write(path, report).expect("probe");
                }
                "--std-types" => {
                    let path = next(&mut index);
                    // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE.
                    let kinds: Vec<String> = [-10i32 as u32, -11i32 as u32, -12i32 as u32]
                        .iter()
                        // SAFETY: plain queries on this process's std handles.
                        .map(|kind| unsafe { GetFileType(GetStdHandle(*kind)) }.to_string())
                        .collect();
                    std::fs::write(path, kinds.join(",")).expect("types");
                }
                "--exit" => std::process::exit(next(&mut index).parse().expect("code")),
                other => {
                    eprintln!("unknown command {other}");
                    std::process::exit(64);
                }
            }
        }
    }
}

fn main() {
    imp::main();
}
