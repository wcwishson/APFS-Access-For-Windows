//! Reads `--name value` pairs and switches; every command uses this one scanner.

use crate::output::{is_canonical_id, new_operation_id};

pub struct Options {
    values: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

/// Why a command line was refused.
#[derive(Debug, PartialEq)]
pub enum Refused {
    /// A switch was given twice.
    DuplicateSwitch,
    /// An unknown option, an option given twice, or one without its value.
    Invalid,
}

impl Options {
    pub fn scan(args: &[String], names: &[&'static str], switches: &[&'static str]) -> Result<Options, Refused> {
        Self::scan_with(args, names, switches, true)
    }

    /// `values_may_be_options` false refuses a value that itself starts with `--`.
    pub fn scan_with(
        args: &[String],
        names: &[&'static str],
        switches: &[&'static str],
        values_may_be_options: bool,
    ) -> Result<Options, Refused> {
        let mut found = Options { values: Vec::new(), switches: Vec::new() };
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            if let Some(switch) = switches.iter().find(|s| s.eq_ignore_ascii_case(arg)) {
                if found.has(switch) {
                    return Err(Refused::DuplicateSwitch);
                }
                found.switches.push(switch);
                continue;
            }
            let name = names.iter().find(|n| *n == arg).ok_or(Refused::Invalid)?;
            let value = rest.next().filter(|v| values_may_be_options || !v.starts_with("--")).ok_or(Refused::Invalid)?;
            if found.get(name).is_some() {
                return Err(Refused::Invalid);
            }
            found.values.push((name, value.clone()));
        }
        Ok(found)
    }

    pub fn has(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    /// The value unless it is missing or blank.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name).filter(|v| !v.trim().is_empty())
    }

    pub fn owned(&self, name: &str) -> Option<String> {
        self.get(name).map(str::to_string)
    }

    /// The options given, `--operation-id` left out.
    pub fn count(&self) -> usize {
        self.values.iter().filter(|(n, _)| *n != "--operation-id").count()
    }

    /// The caller's canonical operation id, or a new one; `None` when the caller's is malformed.
    pub fn operation_id(&self) -> Option<String> {
        match self.get("--operation-id") {
            Some(id) => is_canonical_id(id).then(|| id.to_string()),
            None => Some(new_operation_id()),
        }
    }
}
