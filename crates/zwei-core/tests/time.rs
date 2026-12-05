//! Acceptance tests for `format_utc` (M1.5).

use zwei_core::format_utc;

#[test]
fn epoch_is_utc() {
    assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
}

#[test]
fn leap_day_is_utc() {
    assert_eq!(format_utc(1_709_210_096), "2024-02-29T12:34:56Z");
}
