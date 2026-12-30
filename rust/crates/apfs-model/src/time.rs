//! The DateTime conversions and formats Core uses beyond what apfs-json provides.

use apfs_json::{DateTimeKind, NetDateTime};

/// `DateTime.ToString("O", InvariantCulture)` for UTC or Unspecified values:
/// `yyyy-MM-ddTHH:mm:ss.fffffff` plus `Z` for UTC.
pub fn format_round_trip(value: NetDateTime) -> String {
    // The STJ form trims trailing fraction zeros; "O" always writes seven digits.
    let base = NetDateTime { ticks: value.ticks - value.ticks % apfs_json::datetime::TICKS_PER_SECOND, kind: DateTimeKind::Unspecified }
        .to_stj_string();
    let fraction = value.ticks % apfs_json::datetime::TICKS_PER_SECOND;
    let mut out = format!("{base}.{fraction:07}");
    if value.kind == DateTimeKind::Utc {
        out.push('Z');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_format_has_seven_fraction_digits() {
        let value = NetDateTime::parse("2026-12-08T10:11:12.5Z").unwrap();
        assert_eq!(format_round_trip(value), "2026-12-08T10:11:12.5000000Z");
    }
}
