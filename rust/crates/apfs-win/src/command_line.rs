//! Command lines for `CreateProcessW`.
//!
//! - [`quote_argument`] / [`build_host_command_line`]: `HostProcessGuardian.SuspendedProcess.QuoteArgument`
//!   and `BuildCommandLine` (guarded host launches).
//! - [`build_process_command_line`]: what `System.Diagnostics.Process.Start` builds for a
//!   `ProcessStartInfo` with `UseShellExecute = false` (`Process.BuildCommandLine` +
//!   `PasteArguments.AppendArgument`), used by the tool runner so observer command lines
//!   stay byte-identical to the 1.0.7 `ProcessObserverRunner`.

use crate::ordinal::{is_white_space, trim};

fn needs_quotes(argument: &str) -> bool {
    argument.chars().any(|c| is_white_space(c) || c == '"')
}

pub fn quote_argument(argument: &str) -> String {
    if argument.is_empty() {
        return "\"\"".to_string();
    }
    if !needs_quotes(argument) {
        return argument.to_string();
    }
    let mut builder = String::with_capacity(argument.len() + 2);
    builder.push('"');
    let mut backslashes = 0usize;
    for character in argument.chars() {
        if character == '\\' {
            backslashes += 1;
            continue;
        }
        if character == '"' {
            builder.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
            builder.push('"');
            backslashes = 0;
            continue;
        }
        builder.extend(std::iter::repeat_n('\\', backslashes));
        builder.push(character);
        backslashes = 0;
    }
    builder.extend(std::iter::repeat_n('\\', backslashes * 2));
    builder.push('"');
    builder
}

/// `HostProcessGuardian.SuspendedProcess.BuildCommandLine(startInfo)`: the quoted file name,
/// then either the quoted `ArgumentList` (when non-empty) or the raw `Arguments` string.
pub fn build_host_command_line(file_name: &str, argument_list: &[String], arguments: &str) -> String {
    let joined;
    let arguments = if argument_list.is_empty() {
        arguments
    } else {
        joined = argument_list.iter().map(|argument| quote_argument(argument)).collect::<Vec<_>>().join(" ");
        joined.as_str()
    };
    let mut command_line = quote_argument(file_name);
    if !arguments.is_empty() {
        command_line.push(' ');
        command_line.push_str(arguments);
    }
    command_line
}

/// `PasteArguments.AppendArgument(ref builder, argument)`.
pub fn paste_argument(builder: &mut String, argument: &str) {
    if !builder.is_empty() {
        builder.push(' ');
    }
    if !argument.is_empty() && !needs_quotes(argument) {
        builder.push_str(argument);
        return;
    }
    builder.push('"');
    let chars: Vec<char> = argument.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        let c = chars[index];
        index += 1;
        if c == '\\' {
            let mut backslashes = 1;
            while index < chars.len() && chars[index] == '\\' {
                index += 1;
                backslashes += 1;
            }
            if index == chars.len() {
                builder.extend(std::iter::repeat_n('\\', backslashes * 2));
            } else if chars[index] == '"' {
                builder.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                builder.push('"');
                index += 1;
            } else {
                builder.extend(std::iter::repeat_n('\\', backslashes));
            }
            continue;
        }
        if c == '"' {
            builder.push('\\');
            builder.push('"');
            continue;
        }
        builder.push(c);
    }
    builder.push('"');
}

/// `Process.BuildCommandLine(startInfo)` (Windows, `UseShellExecute = false`): the trimmed
/// file name wrapped in quotes unless it already starts and ends with one, then the pasted
/// `ArgumentList` or the raw `Arguments`.
pub fn build_process_command_line(file_name: &str, argument_list: &[String], arguments: &str) -> String {
    let file_name = trim(file_name);
    let quoted = file_name.starts_with('"') && file_name.ends_with('"');
    let mut command_line = String::with_capacity(file_name.len() + 2);
    if !quoted {
        command_line.push('"');
    }
    command_line.push_str(file_name);
    if !quoted {
        command_line.push('"');
    }
    if !argument_list.is_empty() {
        for argument in argument_list {
            paste_argument(&mut command_line, argument);
        }
    } else if !arguments.is_empty() {
        if !command_line.is_empty() {
            command_line.push(' ');
        }
        command_line.push_str(arguments);
    }
    command_line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_follows_the_backslash_rules() {
        assert_eq!(quote_argument(""), "\"\"");
        assert_eq!(quote_argument("plain"), "plain");
        assert_eq!(quote_argument("a\\b"), "a\\b");
        assert_eq!(quote_argument("a b"), "\"a b\"");
        assert_eq!(quote_argument("a b\\"), "\"a b\\\\\"");
        assert_eq!(quote_argument("a\\\"b"), "\"a\\\\\\\"b\"");
        assert_eq!(quote_argument("\u{3000}"), "\"\u{3000}\"");
    }

    #[test]
    fn process_command_line_quotes_file_name() {
        assert_eq!(
            build_process_command_line(" C:\\x y\\o.exe ", &["a b".into(), "".into(), "c".into()], ""),
            "\"C:\\x y\\o.exe\" \"a b\" \"\" c"
        );
        assert_eq!(build_process_command_line("\"o.exe\"", &[], "raw  args"), "\"o.exe\" raw  args");
    }
}
