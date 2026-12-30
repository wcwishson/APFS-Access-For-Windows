//! The environment given to a started program.

use crate::ordinal::{cmp_ignore_case, equals_ignore_case};

/// Variable names ignore case; the first spelling of a name stays. A variable without a value
/// is not passed on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvironmentVariables(Vec<(String, Option<String>)>);

impl EnvironmentVariables {
    pub fn new() -> Self {
        Self::default()
    }

    /// The environment of this program, without the hidden per-drive folders (`=C:`).
    pub fn inherited() -> Self {
        let mut environment = Self::new();
        for (key, value) in std::env::vars_os() {
            let (key, value) = (key.to_string_lossy(), value.to_string_lossy());
            if !key.starts_with('=') && environment.get(&key).is_none() {
                environment.0.push((key.into_owned(), Some(value.into_owned())));
            }
        }
        environment
    }

    pub fn get(&self, key: &str) -> Option<Option<&str>> {
        self.iter().find(|(name, _)| equals_ignore_case(name, key)).map(|(_, value)| value)
    }

    pub fn set(&mut self, key: &str, value: Option<&str>) {
        let value = value.map(str::to_string);
        match self.0.iter_mut().find(|(name, _)| equals_ignore_case(name, key)) {
            Some((_, existing)) => *existing = value,
            None => self.0.push((key.to_string(), value)),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, Option<&str>)> {
        self.0.iter().map(|(key, value)| (key.as_str(), value.as_deref()))
    }
}

/// The block `CreateProcessW` takes: sorted `name=value` entries, each ended by NUL, and one
/// more NUL. Entries that contain NUL are left out.
pub fn build_environment_block(environment: &EnvironmentVariables) -> String {
    let mut entries: Vec<String> = environment
        .iter()
        .filter_map(|(key, value)| Some(format!("{key}={}", value?)))
        .filter(|entry| !entry.contains('\0'))
        .collect();
    entries.sort_by(|a, b| cmp_ignore_case(a, b));
    entries.join("\0") + "\0\0"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_ignore_case_and_entries_are_sorted() {
        let mut environment = EnvironmentVariables::new();
        environment.set("A_B", Some("1"));
        environment.set("A", Some("2"));
        environment.set("a", Some("3"));
        environment.set("skip", None);
        environment.set("nul", Some("x\0y"));
        assert_eq!(environment.get("A"), Some(Some("3")));
        assert_eq!(build_environment_block(&environment), "A=3\0A_B=1\0\0");
        assert_eq!(build_environment_block(&EnvironmentVariables::new()), "\0\0");
        assert!(EnvironmentVariables::inherited().get("path").is_some());
    }
}
