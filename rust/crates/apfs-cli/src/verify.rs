//! `verify`: the same check as "Check drive", for an image file and without the running app.

use crate::options::Options;
use crate::output::{exit, invalid, node, Outcome};
use crate::service::stop_token;
use apfs_backend::drive_check::{self, Checked};
use apfs_ipc::constants::schema;

const HELP: &str = include_str!("../data/verify.txt");
/// The same exit codes as the check itself.
const DAMAGED: i32 = 1;
const UNFINISHED: i32 = 3;

pub fn run(args: &[String]) -> Outcome {
    if matches!(args, [one, ..] if one == "help" || one == "--help") {
        return Outcome::text(HELP.trim_end().replace("\r\n", "\n").replace('\n', "\r\n"), exit::OK);
    }
    // The commands print JSON anyway; `--json` was always allowed here.
    let options = Options::scan(args, &["--image"], &["--files", "--human", "--json"]).ok();
    let Some((options, image)) = options.as_ref().and_then(|o| Some((o, o.text("--image")?))) else {
        let message = "verify checks a whole image and takes only --image FILE, --files and --human; the options for checking single parts are gone. See: verify --help";
        return invalid("verify", None, args, message, None);
    };
    let stop = stop_token();
    let checked = drive_check::check_image(image, None, options.has("--files"), &stop);
    answer(checked, stop.is_cancelled(), options.has("--human"))
}

fn answer(checked: Result<Checked, String>, stopped: bool, human: bool) -> Outcome {
    let (code, message) = match &checked {
        _ if stopped => (exit::CANCELLED, "The check was stopped.".to_string()),
        Ok(done) => (if done.errors() == 0 { exit::OK } else { DAMAGED }, done.summary()),
        Err(error) => (UNFINISHED, format!("The check could not be finished. {}", error.split_once(": ").map_or(error.as_str(), |(_, text)| text))),
    };
    let done = checked.unwrap_or_default();
    let more = done.total - done.findings.len() as u64;
    if human {
        return Outcome::text(crate::drives::findings_text(&message, &done.findings, more).trim_end().replace('\n', "\r\n"), code);
    }
    let mut reply = crate::object! {
        "schemaVersion" => schema::SCHEMA2, "command" => "verify", "success" => code == exit::OK, "exitCode" => code,
        "message" => message, "checked" => done.items,
    };
    reply.insert("findings", node(&done.findings));
    reply.insert("more", node(&more));
    Outcome::json(&reply, code)
}

/// The commands that checked or measured single parts of an image.
pub fn replaced(args: &[String]) -> Outcome {
    let message = "This command is gone; the whole image is checked by: verify --image FILE. See: verify --help";
    invalid(&args[0], None, args, message, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_ipc::drives::Finding;

    fn found(is_error: bool, total: u64) -> Result<Checked, String> {
        let one = Finding { is_error, volume: "Data".into(), path: "/a.txt".into(), text: "The size is wrong.".into() };
        Ok(Checked { items: 7, findings: vec![one], total })
    }

    #[test]
    fn the_exit_code_tells_the_result() {
        let code = |checked, stopped| answer(checked, stopped, false).exit;
        assert_eq!(code(Ok(Checked::default()), false), 0);
        assert_eq!(code(found(false, 1), false), 0, "something to know about is no damage");
        assert_eq!(code(found(true, 1), false), 1);
        assert_eq!(code(Err("NotApfs: This is not an APFS drive.".into()), false), 3);
        assert_eq!(code(Err("Cancelled: The check was stopped.".into()), true), 12);
    }

    #[test]
    fn the_text_names_the_damage() {
        let text = answer(found(true, 3), false, true).stdout;
        assert!(text.contains("3 problems found") && text.contains("/a.txt") && text.contains("The size is wrong."), "{text}");
        let text = answer(Err("NotApfs: This is not an APFS drive.".into()), false, false).stdout;
        assert!(text.contains("could not be finished. This is not an APFS drive."), "{text}");
    }
}
