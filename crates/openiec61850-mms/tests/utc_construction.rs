//! Application-clock construction, integer quantization and quality preservation.
use openiec61850_mms::iec_values::{IecUtcTime as U, UtcConstructionError as E, UtcRounding as R};
#[test]
fn exact_boundaries_carry_and_refusal() {
    assert_eq!(
        U::from_unix_parts(1, 500_000_000, 0x3f, R::Floor)
            .unwrap()
            .raw(),
        [0, 0, 0, 1, 0x80, 0, 0, 0x3f]
    );
    assert_eq!(
        U::from_unix_parts(1, 999_999_999, 0x20, R::Ceiling)
            .unwrap()
            .raw(),
        [0, 0, 0, 2, 0, 0, 0, 0x20]
    );
    assert_eq!(
        U::from_unix_parts(u64::from(u32::MAX), 999_999_999, 0, R::Ceiling),
        Err(E::Range)
    );
    assert!(U::from_unix_parts(u64::from(u32::MAX), 999_999_999, 0, R::Floor).is_ok());
    assert_eq!(U::from_unix_parts(u64::MAX, 0, 0, R::Floor), Err(E::Range));
    assert_eq!(
        U::from_unix_parts(0, 1_000_000_000, 0, R::Floor),
        Err(E::Nanoseconds)
    );
}
#[test]
fn quantization_brackets_input_exactly_without_floats_and_preserves_every_quality() {
    for quality in 0..=255 {
        for nanos in [0, 1, 59, 60, 61, 999_999, 500_000_000, 999_999_999] {
            let floor = U::from_unix_parts(1, nanos, quality, R::Floor).unwrap();
            let ceil = U::from_unix_parts(1, nanos, quality, R::Ceiling).unwrap();
            let numerator =
                (1_000_000_000_u64 + u64::from(nanos)) * u64::from(U::FRACTION_DENOMINATOR);
            for value in [floor, ceil] {
                assert_eq!(value.quality(), quality);
            }
            let rational = |v: U| {
                u64::from(v.seconds()) * 1_000_000_000 * u64::from(U::FRACTION_DENOMINATOR)
                    + u64::from(v.fraction()) * 1_000_000_000
            };
            assert!(rational(floor) <= numerator);
            assert!(rational(ceil) >= numerator);
            assert!(rational(ceil) - rational(floor) <= 1_000_000_000);
        }
    }
}
#[test]
fn ceiling_milliseconds_survive_floor_inspection_exactly() {
    for ms in 0..2000 {
        let value = U::from_unix_milliseconds(ms, 0x3f, R::Ceiling).unwrap();
        assert_eq!(value.unix_milliseconds_floor(), ms);
    }
}
