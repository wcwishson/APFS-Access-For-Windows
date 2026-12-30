//! The language of the app. Everything inside, and every command, is English. The window translates
//! what it draws itself (`assets/words.js`); this does the same for the few texts Windows shows: the
//! menu beside the clock and the message boxes. Both read the lists in `assets/words`.

use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

const ENGLISH: &str = include_str!("../assets/words/en.txt");

/// The code, the name and the texts of each language, and how Windows numbers it.
const LANGUAGES: [(&str, &str, &str, u16); 6] = [
    ("en", "English", ENGLISH, 0x09),
    ("ar", "العربية", include_str!("../assets/words/ar.txt"), 0x01),
    ("zh", "中文", include_str!("../assets/words/zh.txt"), 0x04),
    ("fr", "Français", include_str!("../assets/words/fr.txt"), 0x0c),
    ("ru", "Русский", include_str!("../assets/words/ru.txt"), 0x19),
    ("es", "Español", include_str!("../assets/words/es.txt"), 0x0a),
];

/// The choices in the settings: a code and its name. Names of languages are never translated.
pub fn choices() -> impl Iterator<Item = (&'static str, &'static str)> {
    std::iter::once((SYSTEM, "Follow Windows")).chain(LANGUAGES.iter().map(|l| (l.0, l.1)))
}

pub const SYSTEM: &str = "system";

/// The code for what was chosen by a person or found in a file.
pub fn choice(text: &str) -> Option<&'static str> {
    choices().map(|(code, _)| code).find(|code| code.eq_ignore_ascii_case(text))
}

static CURRENT: AtomicUsize = AtomicUsize::new(0);

/// Uses the chosen language from now on, and returns its code.
pub fn set(choice: &str) -> &'static str {
    // SAFETY: the call takes nothing and only returns a number.
    let windows = || unsafe { GetUserDefaultUILanguage() } & 0x3ff;
    let found = match choice {
        SYSTEM => LANGUAGES.iter().position(|l| l.3 == windows()),
        code => LANGUAGES.iter().position(|l| l.0 == code),
    };
    CURRENT.store(found.unwrap_or(0), Ordering::Relaxed);
    LANGUAGES[found.unwrap_or(0)].0
}

/// The texts of a language, for the window.
pub fn list(name: &str) -> Option<&'static str> {
    LANGUAGES.iter().find(|l| l.0 == name).map(|l| l.2)
}

/// The text in the language of the app; one that is not listed stays as it is.
pub fn say(text: &str) -> String {
    say_in(LANGUAGES[CURRENT.load(Ordering::Relaxed)].2, text)
}

fn lines(list: &str) -> impl Iterator<Item = &str> {
    list.lines().filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn say_in(list: &'static str, text: &str) -> String {
    if std::ptr::eq(list, ENGLISH) {
        return text.into();
    }
    let pairs = || lines(ENGLISH).zip(lines(list));
    if let Some((_, said)) = pairs().find(|(from, _)| *from == text) {
        return said.into();
    }
    // The text that leaves the least to the gaps is the right one.
    let known = pairs().filter_map(|(from, to)| Some((gaps(from, text)?, to)));
    let Some((found, to)) = known.min_by_key(|(found, _)| found.iter().map(|gap| gap.1.len()).sum::<usize>()) else {
        return text.into();
    };
    found.iter().fold(to.to_string(), |said, (slot, what, is_text)| {
        let what = if *is_text { say_in(list, what) } else { what.to_string() };
        said.replace(&format!("{{{slot}}}"), &what)
    })
}

/// What `text` has in the gaps of a line: the number of the gap, its text, and whether that is translated too.
fn gaps<'a>(line: &str, text: &'a str) -> Option<Vec<(char, &'a str, bool)>> {
    let mut parts = line.split('{');
    let mut rest = text.strip_prefix(parts.next()?)?;
    let mut found = Vec::new();
    for part in parts {
        let (gap, after) = part.split_once('}')?;
        let end = if after.is_empty() { rest.len() } else { rest.find(after)? };
        if end == 0 {
            return None;
        }
        found.push((gap.chars().next()?, &rest[..end], gap.ends_with('!')));
        rest = &rest[end + after.len()..];
    }
    (rest.is_empty() && !found.is_empty()).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_says_the_same_on_the_same_line() {
        let gaps = |line: &str| {
            let mut found: Vec<char> = line.split('{').skip(1).filter_map(|part| part.chars().next()).collect();
            found.sort();
            found
        };
        let sections = |list: &'static str| list.lines().enumerate().filter(|(_, line)| line.starts_with('#')).collect::<Vec<_>>();
        for (code, _, list, _) in LANGUAGES {
            assert_eq!(sections(list), sections(ENGLISH), "{code}");
            assert_eq!(lines(list).count(), lines(ENGLISH).count(), "{code}");
            for (from, to) in lines(ENGLISH).zip(lines(list)) {
                assert_eq!(gaps(from), gaps(to), "{code}: {from}");
            }
        }
        let mut all: Vec<&str> = lines(ENGLISH).collect();
        all.sort();
        assert!(all.windows(2).all(|two| two[0] != two[1]), "a text is listed twice");
    }

    #[test]
    fn texts_are_translated_and_names_are_not() {
        let fr = list("fr").unwrap();
        for (text, said) in [
            ("Quit", "Quitter"),
            ("APFS Access: 3 volumes mounted, one needs attention", "APFS Access : 3 volumes montés, un à vérifier"),
            ("Eject Open (E:, Lock)", "Éjecter Open (E:, Lock)"),
            ("Check for updates", "Rechercher des mises à jour"),
            ("Nobody listed this.", "Nobody listed this."),
        ] {
            assert_eq!(say_in(fr, text), said);
        }
        assert_eq!(say_in(ENGLISH, "Quit"), "Quit");
        assert_eq!((choice("FR"), choice("de")), (Some("fr"), None));
        assert_eq!((set("ru"), say("Quit").as_str(), set("en"), say("Quit").as_str()), ("ru", "Выйти", "en", "Quit"));
    }
}
