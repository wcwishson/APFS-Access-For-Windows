//! Output that matches System.Text.Json byte for byte (JavaScriptEncoder.Default escaping,
//! WriteIndented with CRLF on Windows, shortest round-trip doubles in .NET notation).

use serde::Serialize;
use serde_json::ser::{CharEscape, Formatter};
use std::io::{self, Write};

/// Layout of the written JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// No whitespace at all.
    Compact,
    /// Two-space indent, `": "` after names, CRLF between tokens (WriteIndented on Windows).
    Indented,
}

/// serde_json formatter reproducing System.Text.Json's Utf8JsonWriter output.
#[derive(Clone, Debug)]
pub struct StjFormatter {
    layout: Layout,
    depth: usize,
    has_value: bool,
}

impl StjFormatter {
    pub fn new(layout: Layout) -> Self {
        Self { layout, depth: 0, has_value: false }
    }

    fn newline_indent<W: ?Sized + Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(b"\r\n")?;
        for _ in 0..self.depth {
            w.write_all(b"  ")?;
        }
        Ok(())
    }

    fn open<W: ?Sized + Write>(&mut self, w: &mut W, token: &[u8]) -> io::Result<()> {
        self.depth += 1;
        self.has_value = false;
        w.write_all(token)
    }

    fn close<W: ?Sized + Write>(&mut self, w: &mut W, token: &[u8]) -> io::Result<()> {
        self.depth -= 1;
        if self.layout == Layout::Indented && self.has_value {
            self.newline_indent(w)?;
        }
        w.write_all(token)
    }

    fn element<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        if !first {
            w.write_all(b",")?;
        }
        if self.layout == Layout::Indented {
            self.newline_indent(w)?;
        }
        Ok(())
    }
}

/// Writes `\uXXXX` with uppercase hex, as JavaScriptEncoder.Default does.
fn write_u_escape<W: ?Sized + Write>(w: &mut W, unit: u16) -> io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = [
        b'\\',
        b'u',
        HEX[(unit >> 12) as usize & 0xF],
        HEX[(unit >> 8) as usize & 0xF],
        HEX[(unit >> 4) as usize & 0xF],
        HEX[unit as usize & 0xF],
    ];
    w.write_all(&bytes)
}

/// True for ASCII characters JavaScriptEncoder.Default refuses to emit literally
/// (HTML-sensitive characters; quote and backslash are handled by serde_json's escape path).
fn is_html_sensitive(b: u8) -> bool {
    matches!(b, b'&' | b'\'' | b'+' | b'<' | b'>' | b'`')
}

impl Formatter for StjFormatter {
    fn write_f64<W: ?Sized + Write>(&mut self, w: &mut W, value: f64) -> io::Result<()> {
        w.write_all(format_double(value).as_bytes())
    }

    fn write_f32<W: ?Sized + Write>(&mut self, w: &mut W, value: f32) -> io::Result<()> {
        w.write_all(format_single(value).as_bytes())
    }

    fn write_string_fragment<W: ?Sized + Write>(&mut self, w: &mut W, fragment: &str) -> io::Result<()> {
        let bytes = fragment.as_bytes();
        let mut start = 0;
        for (index, ch) in fragment.char_indices() {
            let needs_escape = if ch.is_ascii() {
                let b = ch as u8;
                b == 0x7F || is_html_sensitive(b)
            } else {
                true
            };
            if !needs_escape {
                continue;
            }
            if start < index {
                w.write_all(&bytes[start..index])?;
            }
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                write_u_escape(w, *unit)?;
            }
            start = index + ch.len_utf8();
        }
        if start < bytes.len() {
            w.write_all(&bytes[start..])?;
        }
        Ok(())
    }

    fn write_char_escape<W: ?Sized + Write>(&mut self, w: &mut W, escape: CharEscape) -> io::Result<()> {
        match escape {
            CharEscape::Quote => write_u_escape(w, 0x22),
            CharEscape::ReverseSolidus => w.write_all(b"\\\\"),
            CharEscape::Solidus => w.write_all(b"/"),
            CharEscape::Backspace => w.write_all(b"\\b"),
            CharEscape::FormFeed => w.write_all(b"\\f"),
            CharEscape::LineFeed => w.write_all(b"\\n"),
            CharEscape::CarriageReturn => w.write_all(b"\\r"),
            CharEscape::Tab => w.write_all(b"\\t"),
            CharEscape::AsciiControl(byte) => write_u_escape(w, byte as u16),
        }
    }

    fn begin_array<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.open(w, b"[")
    }

    fn end_array<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.close(w, b"]")
    }

    fn begin_array_value<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.element(w, first)
    }

    fn end_array_value<W: ?Sized + Write>(&mut self, _w: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }

    fn begin_object<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.open(w, b"{")
    }

    fn end_object<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.close(w, b"}")
    }

    fn begin_object_key<W: ?Sized + Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        self.element(w, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, w: &mut W) -> io::Result<()> {
        w.write_all(if self.layout == Layout::Indented { b": " } else { b":" })
    }

    fn end_object_value<W: ?Sized + Write>(&mut self, _w: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }
}

/// Serialises `value` with System.Text.Json's byte layout.
pub fn to_vec<T: ?Sized + Serialize>(value: &T, layout: Layout) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    let mut ser = serde_json::Serializer::with_formatter(&mut out, StjFormatter::new(layout));
    value.serialize(&mut ser)?;
    Ok(out)
}

/// Serialises `value` with System.Text.Json's byte layout. The output is always ASCII.
pub fn to_string<T: ?Sized + Serialize>(value: &T, layout: Layout) -> serde_json::Result<String> {
    let bytes = to_vec(value, layout)?;
    // Every non-ASCII character is written as \uXXXX, so the bytes are ASCII.
    Ok(String::from_utf8(bytes).expect("System.Text.Json-compatible output is ASCII"))
}

/// Compact output (no whitespace).
pub fn to_compact<T: ?Sized + Serialize>(value: &T) -> serde_json::Result<String> {
    to_string(value, Layout::Compact)
}

/// Indented output (two spaces, CRLF).
pub fn to_indented<T: ?Sized + Serialize>(value: &T) -> serde_json::Result<String> {
    to_string(value, Layout::Indented)
}

/// Shortest round-trip text of a double as Utf8JsonWriter writes it (format "G17" rules on the
/// shortest digits): plain for decimal exponents in [-4, 17), otherwise `d.dddE+XX` / `d.dddE-XX`.
/// Rust's `{:e}` selects the same shortest digits as .NET Core 3.0+.
pub fn format_double(value: f64) -> String {
    format_shortest(value.is_finite(), value == 0.0, value.is_sign_negative(), 17, || {
        normalise_digits(&format!("{:e}", value))
    })
}

/// Same for a float (System.Single, "G9" rules): plain for decimal exponents in [-4, 9).
pub fn format_single(value: f32) -> String {
    format_shortest(value.is_finite(), value == 0.0, value.is_sign_negative(), 9, || {
        normalise_digits(&format!("{:e}", value))
    })
}

/// Splits Rust's `d.ddde±x` into (digits without dot, decimal exponent of the first digit).
fn normalise_digits(text: &str) -> (String, i32) {
    let trimmed = text.trim_start_matches('-');
    let (mantissa, exponent) = trimmed.split_once('e').expect("exponent form");
    let exponent: i32 = exponent.parse().expect("exponent digits");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    (digits, exponent)
}

fn format_shortest(finite: bool, zero: bool, negative: bool, max_scale: i32, parts: impl FnOnce() -> (String, i32)) -> String {
    if !finite {
        // System.Text.Json refuses non-finite numbers unless AllowNamedFloatingPointLiterals; callers never emit them.
        panic!("non-finite numbers are not representable in System.Text.Json output");
    }
    if zero {
        return if negative { "-0".to_string() } else { "0".to_string() };
    }
    let (digits, exponent) = parts();
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if (-4..max_scale).contains(&exponent) {
        if exponent < 0 {
            out.push_str("0.");
            for _ in 0..(-exponent - 1) {
                out.push('0');
            }
            out.push_str(&digits);
        } else {
            let integer_len = exponent as usize + 1;
            if digits.len() <= integer_len {
                out.push_str(&digits);
                for _ in digits.len()..integer_len {
                    out.push('0');
                }
            } else {
                out.push_str(&digits[..integer_len]);
                out.push('.');
                out.push_str(&digits[integer_len..]);
            }
        }
    } else {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('E');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exponent.abs()));
    }
    out
}
