//! .NET DateTime / DateTimeOffset with 100 ns ticks, written the way System.Text.Json writes them
//! ("O" layout, trailing fractional zeros trimmed, `Z` for UTC, no suffix for Unspecified).

use serde::de::{self, Deserializer, Visitor};
use serde::{Serialize, Serializer};
use std::fmt;

/// Ticks between 0001-01-01 and 1601-01-01 (FILETIME epoch).
pub const FILETIME_EPOCH_TICKS: i64 = 504_911_232_000_000_000;
/// Ticks between 0001-01-01 and 1970-01-01.
pub const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
pub const TICKS_PER_SECOND: i64 = 10_000_000;
/// DateTime.MaxValue.Ticks.
pub const MAX_TICKS: i64 = 3_155_378_975_999_999_999;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DateTimeKind {
    #[default]
    Unspecified,
    Utc,
}

/// A System.DateTime (Local kind is not used by the app's contracts).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetDateTime {
    pub ticks: i64,
    pub kind: DateTimeKind,
}

/// A System.DateTimeOffset: local clock ticks plus an offset in minutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NetDateTimeOffset {
    pub clock_ticks: i64,
    pub offset_minutes: i16,
}

impl NetDateTime {
    pub fn utc(ticks: i64) -> Self {
        Self { ticks, kind: DateTimeKind::Utc }
    }

    /// DateTime.UtcNow.
    pub fn utc_now() -> Self {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after 1970");
        let ticks = UNIX_EPOCH_TICKS + (since.as_secs() as i64) * TICKS_PER_SECOND + (since.subsec_nanos() / 100) as i64;
        Self::utc(ticks)
    }

    pub fn is_utc(self) -> bool {
        self.kind == DateTimeKind::Utc
    }

    /// Stops at the ends of the calendar.
    pub fn add_ticks(self, ticks: i64) -> Self {
        Self { ticks: self.ticks.saturating_add(ticks).clamp(0, MAX_TICKS), kind: self.kind }
    }

    pub fn add_seconds(self, seconds: i64) -> Self {
        self.add_ticks(seconds.saturating_mul(TICKS_PER_SECOND))
    }

    pub fn add_minutes(self, minutes: i64) -> Self {
        self.add_seconds(minutes.saturating_mul(60))
    }

    pub fn from_filetime_utc(filetime: i64) -> Self {
        Self::utc(filetime + FILETIME_EPOCH_TICKS)
    }

    /// The text System.Text.Json writes.
    pub fn to_stj_string(self) -> String {
        let mut out = format_clock(self.ticks);
        if self.kind == DateTimeKind::Utc {
            out.push('Z');
        }
        out
    }

    /// Parses the ISO 8601 forms System.Text.Json accepts for DateTime. An offset converts to UTC
    /// (as JsonSerializer does for DateTime with an offset: result kind Local in .NET; the app only
    /// ever compares instants, so it is normalised to UTC here).
    pub fn parse(text: &str) -> Option<Self> {
        let (clock_ticks, suffix) = parse_clock(text)?;
        match suffix {
            Suffix::None => Some(Self { ticks: clock_ticks, kind: DateTimeKind::Unspecified }),
            Suffix::Z => Some(Self::utc(clock_ticks)),
            Suffix::Offset(minutes) => {
                let ticks = clock_ticks - minutes as i64 * 60 * TICKS_PER_SECOND;
                (0..=MAX_TICKS).contains(&ticks).then_some(Self::utc(ticks))
            }
        }
    }
}

impl NetDateTimeOffset {
    pub fn to_stj_string(self) -> String {
        let mut out = format_clock(self.clock_ticks);
        let sign = if self.offset_minutes < 0 { '-' } else { '+' };
        let abs = self.offset_minutes.unsigned_abs();
        out.push_str(&format!("{sign}{:02}:{:02}", abs / 60, abs % 60));
        out
    }

    pub fn parse(text: &str) -> Option<Self> {
        let (clock_ticks, suffix) = parse_clock(text)?;
        let offset_minutes = match suffix {
            Suffix::None | Suffix::Z => 0,
            Suffix::Offset(m) => m,
        };
        Some(Self { clock_ticks, offset_minutes })
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Days since 0001-01-01 in the proleptic Gregorian calendar.
    let y = year - 1;
    let mut days = y * 365 + y / 4 - y / 100 + y / 400;
    const CUM: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    days += CUM[(month - 1) as usize];
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if leap && month > 2 {
        days += 1;
    }
    days + day - 1
}

fn civil_from_days(mut days: i64) -> (i64, i64, i64) {
    let n400 = days / 146_097;
    days %= 146_097;
    let mut n100 = days / 36_524;
    if n100 == 4 {
        n100 = 3;
    }
    days -= n100 * 36_524;
    let n4 = days / 1_461;
    days %= 1_461;
    let mut n1 = days / 365;
    if n1 == 4 {
        n1 = 3;
    }
    days -= n1 * 365;
    let year = n400 * 400 + n100 * 100 + n4 * 4 + n1 + 1;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let lengths = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut month = 1;
    for len in lengths {
        if days < len {
            break;
        }
        days -= len;
        month += 1;
    }
    (year, month, days + 1)
}

fn format_clock(ticks: i64) -> String {
    let day_ticks = 86_400 * TICKS_PER_SECOND;
    let (year, month, day) = civil_from_days(ticks / day_ticks);
    let in_day = ticks % day_ticks;
    let seconds = in_day / TICKS_PER_SECOND;
    let fraction = in_day % TICKS_PER_SECOND;
    let mut out = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        year,
        month,
        day,
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60
    );
    if fraction != 0 {
        let digits = format!("{fraction:07}");
        out.push('.');
        out.push_str(digits.trim_end_matches('0'));
    }
    out
}

enum Suffix {
    None,
    Z,
    Offset(i16),
}

fn digits(text: &[u8], at: usize, count: usize) -> Option<i64> {
    let slice = text.get(at..at + count)?;
    slice.iter().try_fold(0i64, |acc, b| b.is_ascii_digit().then(|| acc * 10 + (b - b'0') as i64))
}

fn parse_clock(text: &str) -> Option<(i64, Suffix)> {
    let b = text.as_bytes();
    let year = digits(b, 0, 4)?;
    if b.get(4) != Some(&b'-') {
        return None;
    }
    let month = digits(b, 5, 2)?;
    if b.get(7) != Some(&b'-') {
        return None;
    }
    let day = digits(b, 8, 2)?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_len = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][(month - 1) as usize];
    if !(1..=month_len).contains(&day) {
        return None;
    }
    let mut pos = 10;
    let (mut hour, mut minute, mut second, mut fraction) = (0, 0, 0, 0i64);
    if pos < b.len() && b[pos] == b'T' {
        hour = digits(b, pos + 1, 2)?;
        if b.get(pos + 3) != Some(&b':') {
            return None;
        }
        minute = digits(b, pos + 4, 2)?;
        pos += 6;
        if b.get(pos) == Some(&b':') {
            second = digits(b, pos + 1, 2)?;
            pos += 3;
            if b.get(pos) == Some(&b'.') {
                pos += 1;
                let start = pos;
                while pos < b.len() && b[pos].is_ascii_digit() {
                    pos += 1;
                }
                let count = pos - start;
                if count == 0 || count > 16 {
                    return None;
                }
                // .NET keeps 7 digits (100 ns); extra digits are truncated.
                let kept = count.min(7);
                fraction = digits(b, start, kept)? * 10i64.pow((7 - kept) as u32);
            }
        }
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
    }
    let suffix = match b.get(pos) {
        None => Suffix::None,
        Some(b'Z') if pos + 1 == b.len() => Suffix::Z,
        Some(sign @ (b'+' | b'-')) if pos + 6 == b.len() && b[pos + 3] == b':' => {
            let h = digits(b, pos + 1, 2)?;
            let m = digits(b, pos + 4, 2)?;
            if h > 14 || m > 59 {
                return None;
            }
            let minutes = (h * 60 + m) as i16;
            Suffix::Offset(if *sign == b'-' { -minutes } else { minutes })
        }
        _ => return None,
    };
    let ticks = days_from_civil(year, month, day) * 86_400 * TICKS_PER_SECOND
        + (hour * 3600 + minute * 60 + second) * TICKS_PER_SECOND
        + fraction;
    Some((ticks, suffix))
}

impl Serialize for NetDateTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_unescaped(&self.to_stj_string(), serializer)
    }
}

impl Serialize for NetDateTimeOffset {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_unescaped(&self.to_stj_string(), serializer)
    }
}

/// Utf8JsonWriter writes date values without the string encoder (so `+` in an offset stays literal).
/// The text only ever holds digits and `-:.TZ+`, so it is emitted as a raw JSON string.
fn serialize_unescaped<S: Serializer>(text: &str, serializer: S) -> Result<S::Ok, S::Error> {
    let raw = serde_json::value::RawValue::from_string(format!("\"{text}\""))
        .map_err(serde::ser::Error::custom)?;
    raw.serialize(serializer)
}

impl<'de> de::Deserialize<'de> for NetDateTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = NetDateTime;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an ISO 8601 date and time")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<NetDateTime, E> {
                NetDateTime::parse(v).ok_or_else(|| E::custom("invalid DateTime"))
            }
        }
        deserializer.deserialize_str(V)
    }
}

impl<'de> de::Deserialize<'de> for NetDateTimeOffset {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = NetDateTimeOffset;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an ISO 8601 date and time with offset")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<NetDateTimeOffset, E> {
                NetDateTimeOffset::parse(v).ok_or_else(|| E::custom("invalid DateTimeOffset"))
            }
        }
        deserializer.deserialize_str(V)
    }
}
