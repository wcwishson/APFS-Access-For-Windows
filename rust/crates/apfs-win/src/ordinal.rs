//! Text compared without regard to upper and lower case, the way Windows treats file names: each
//! character by itself, independent of any language. Earlier releases stored names and hashes
//! made this way, so the results must stay the same.

use std::cmp::Ordering;

fn single(mut mapped: impl Iterator<Item = char>, c: char) -> char {
    match (mapped.next(), mapped.next()) {
        (Some(one), None) => one,
        _ => c,
    }
}

pub fn lower(c: char) -> char {
    single(c.to_lowercase(), c)
}

pub fn upper(c: char) -> char {
    let next = |distance| char::from_u32(c as u32 + distance).unwrap_or(c);
    match c {
        'ı' => c,
        // Greek letters with a small iota below; their full upper case has two characters.
        '\u{1F80}'..='\u{1FAF}' if c as u32 & 8 == 0 => next(8),
        '\u{1F80}'..='\u{1FAF}' => c,
        '\u{1FB3}' | '\u{1FC3}' | '\u{1FF3}' => next(9),
        _ => single(c.to_uppercase(), c),
    }
}

/// What two names that differ only in case have in common.
pub fn fold(c: char) -> char {
    if c == 'ſ' { c } else { upper(c) }
}

pub fn cmp_ignore_case(a: &str, b: &str) -> Ordering {
    a.chars().map(fold).cmp(b.chars().map(fold))
}

pub fn equals_ignore_case(a: &str, b: &str) -> bool {
    cmp_ignore_case(a, b).is_eq()
}

pub fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    let mut text = text.chars().map(fold);
    prefix.chars().map(fold).all(|c| text.next() == Some(c))
}

pub fn contains_ignore_case(text: &str, part: &str) -> bool {
    text.char_indices().map(|(at, _)| at).chain([text.len()]).any(|at| starts_with_ignore_case(&text[at..], part))
}

/// `char.IsWhiteSpace(c)`: U+0009..U+000D, U+0020, U+0085, U+00A0 and the Zs/Zl/Zp
/// categories (U+1680, U+2000..U+200A, U+2028, U+2029, U+202F, U+205F, U+3000).
pub fn is_white_space(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{0085}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

/// `string.IsNullOrWhiteSpace(s)` for a present string.
pub fn is_white_space_only(s: &str) -> bool {
    s.chars().all(is_white_space)
}

pub fn trim(s: &str) -> &str {
    s.trim_matches(is_white_space)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_letters_fold_but_punctuation_does_not() {
        assert!(equals_ignore_case("Path", "PATH"));
        assert!(!equals_ignore_case("@", "`"));
        // Ordinal: '_' (0x5F) < 'a' (0x61); OrdinalIgnoreCase compares against 'A' (0x41).
        assert!(cmp_ignore_case("_", "a").is_gt());
        assert!("_" < "a");
    }

    #[test]
    fn turkish_and_long_s_are_not_folded() {
        assert!(!equals_ignore_case("\u{131}", "I"));
        assert!(!equals_ignore_case("\u{17F}", "S"));
        assert!(equals_ignore_case("\u{E9}", "\u{C9}"));
        assert!(equals_ignore_case("\u{1F80}", "\u{1F88}"));
        assert!(!equals_ignore_case("\u{DF}", "SS"));
    }

    #[test]
    fn supplementary_letters_fold_as_code_points() {
        assert!(equals_ignore_case("\u{10428}", "\u{10400}"));
    }

    #[test]
    fn contains_ignores_case_over_utf16_windows() {
        assert!(contains_ignore_case("REFUSED Exact XID MisMatch", "mismatch"));
        assert!(contains_ignore_case("anything", ""));
        assert!(!contains_ignore_case("mis", "mismatch"));
        assert!(contains_ignore_case("x\u{10428}y", "\u{10400}Y"));
        assert!(!contains_ignore_case("moveD", "moved!"));
    }
}
