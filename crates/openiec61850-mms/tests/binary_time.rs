//! Millisecond-exact UTC profile, date absence and bounded calendar acceptance.
use openiec61850_mms::{
    data::BorrowedData,
    iec_values::{BinaryTimeError as E, MmsBinaryTime as T},
};
fn render(text: &str) -> String {
    String::from_utf8(
        T::from_rfc3339_utc(text)
            .unwrap()
            .to_rfc3339_utc()
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}
#[test]
fn utc_profile_normalizes_offsets_and_preserves_milliseconds() {
    for (input, expected) in [
        ("1984-01-01T00:00:00Z", "1984-01-01T00:00:00.000Z"),
        ("1983-12-31T23:00:00-01:00", "1984-01-01T00:00:00.000Z"),
        ("2000-03-01T00:30:00.123+01:00", "2000-02-29T23:30:00.123Z"),
        ("2100-03-01T00:30:00.1+01:00", "2100-02-28T23:30:00.100Z"),
        ("2026-10-25t01:02:03.123000000z", "2026-10-25T01:02:03.123Z"),
        ("2026-01-01T00:15:00.12+00:30", "2025-12-31T23:45:00.120Z"),
    ] {
        assert_eq!(render(input), expected);
    }
    assert_eq!(
        T::from_rfc3339_utc("2000-01-01T00:00:00Z")
            .unwrap()
            .unix_milliseconds_utc(),
        Ok(946_684_800_000)
    );
    assert_eq!(
        T::from_rfc3339_utc("1984-01-02T00:00:00.001Z")
            .unwrap()
            .octets(),
        &[0, 0, 0, 1, 0, 1]
    );
}
#[test]
fn every_day_boundary_roundtrips_without_day_wrap_or_rounding() {
    for day in 0..=u16::MAX {
        for millis in [0, 1, 86_399_999] {
            let unix = T::UNIX_EPOCH_MS + u64::from(day) * 86_400_000 + millis;
            let value = T::from_unix_milliseconds_utc(unix).unwrap();
            assert_eq!(value.days_since_epoch(), Some(day));
            assert_eq!(value.unix_milliseconds_utc(), Ok(unix));
            let text = value.to_rfc3339_utc().unwrap();
            assert_eq!(
                T::from_rfc3339_utc(core::str::from_utf8(&text).unwrap()),
                Ok(value)
            );
        }
    }
    for invalid in [0, T::UNIX_EPOCH_MS - 1, T::MAX_UNIX_MS + 1, u64::MAX] {
        assert_eq!(T::from_unix_milliseconds_utc(invalid), Err(E::Range));
    }
}
#[test]
fn incomplete_or_unrepresentable_calendars_are_refused() {
    for invalid in [
        "2026-10-25T01:02:03.1234Z",
        "2026-10-25T01:02:03.000000001Z",
        "2026-10-25T01:02:03.1230000001Z",
        "2026-10-25T01:02:03.Z",
        "2026-10-25T01:02:03-00:00",
        "2016-12-31T23:59:60Z",
        "2100-02-29T00:00:00Z",
        "2001-02-29T00:00:00Z",
        "2026-10-25T01:02:03",
        "2026-10-25T01:02:03+24:00",
        "1984-01-01T00:00:00+00:01",
        "2026-10-25T01:02:03Zx",
        "",
    ] {
        assert!(T::from_rfc3339_utc(invalid).is_err(), "{invalid}");
    }
}
#[test]
fn wire_kind_width_and_date_absence_are_explicit() {
    let value = T::from_octets(&[5, 38, 91, 255]).unwrap(); // 86399999
    assert_eq!(value.milliseconds_since_midnight(), 86_399_999);
    assert_eq!(value.days_since_epoch(), None);
    assert_eq!(value.unix_milliseconds_utc(), Err(E::DateUnavailable));
    assert_eq!(value.to_rfc3339_utc(), Err(E::DateUnavailable));
    assert_eq!(
        T::from_data(BorrowedData::OctetString(&[0; 6])),
        Err(E::Kind)
    );
    for length in [0, 1, 3, 5, 7, 8] {
        assert_eq!(T::from_octets(&[0; 8][..length]), Err(E::Width));
    }
    for bytes in [&[5, 38, 92, 0][..], &[255, 255, 255, 255, 0, 0][..]] {
        assert_eq!(T::from_octets(bytes), Err(E::MillisecondsOfDay));
    }
}
