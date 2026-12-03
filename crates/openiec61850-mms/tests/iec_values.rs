//! Base wire vectors, explicit extensions, source-quality classification and exact arithmetic.
use openiec61850_mms::{
    BitString,
    data::{BorrowedData, DataError},
    iec_values::*,
};
fn quality(raw: &[u8], unused_bits: u8, width: u8) -> Result<IecQuality, IecValueError> {
    IecQuality::from_data(
        BorrowedData::BitString(BitString {
            unused_bits,
            bytes: raw,
        }),
        width,
    )
}
#[test]
fn validity_and_every_base_flag_follow_wire_positions_without_admission_inference() {
    for (first, validity, flags) in [
        (0, QualityValidity::Good, 0),
        (0x40, QualityValidity::Invalid, 2),
        (0x80, QualityValidity::Reserved, 1),
        (0xc0, QualityValidity::Questionable, 3),
    ] {
        let value = quality(&[first, 0], 3, 13).unwrap();
        assert_eq!(value.validity(), validity);
        assert_eq!(value.position_flags(), flags);
        assert!(value.base_profile());
        assert_eq!(value.unknown_flags(), 0);
    }
    for (flag, raw) in [
        (QualityFlag::Overflow, [0x20, 0]),
        (QualityFlag::OutOfRange, [0x10, 0]),
        (QualityFlag::BadReference, [8, 0]),
        (QualityFlag::Oscillatory, [4, 0]),
        (QualityFlag::Failure, [2, 0]),
        (QualityFlag::OldData, [1, 0]),
        (QualityFlag::Inconsistent, [0, 0x80]),
        (QualityFlag::Inaccurate, [0, 0x40]),
        (QualityFlag::Substituted, [0, 0x20]),
        (QualityFlag::Test, [0, 0x10]),
        (QualityFlag::OperatorBlocked, [0, 8]),
    ] {
        let value = quality(&raw, 3, 13).unwrap();
        assert!(value.has_flag(flag));
        assert_eq!(value.position_flags(), flag as u32);
        assert_eq!(value.raw_octets(), raw);
    }
    let all = quality(&[0xff, 0xf8], 3, 13).unwrap();
    assert_eq!(all.position_flags(), 0x1fff);
    assert_eq!(all.validity(), QualityValidity::Questionable);
}
#[test]
fn quality_refuses_wrong_width_type_padding_and_never_silently_discards_extensions() {
    let extended = quality(&[0, 4], 2, 14).unwrap();
    assert!(!extended.base_profile());
    assert_eq!(extended.unknown_flags(), 1 << 13);
    assert_eq!(extended.raw_octets(), [0, 4]);
    let high = quality(&[0, 0, 0, 1], 0, 32).unwrap();
    assert_eq!(high.unknown_flags(), 1 << 31);
    assert!(!high.base_profile());
    assert!(matches!(
        quality(&[0, 4], 2, 13),
        Err(IecValueError::QualityWidth {
            expected: 13,
            actual: 14
        })
    ));
    for width in [0, 12, 33, 255] {
        assert_eq!(quality(&[0, 0], 3, width), Err(IecValueError::Profile));
    }
    for value in [
        BorrowedData::Unsigned(0),
        BorrowedData::OctetString(&[0; 4]),
        BorrowedData::BooleanArray(BitString {
            unused_bits: 3,
            bytes: &[0, 0],
        }),
    ] {
        assert_eq!(IecQuality::from_data(value, 13), Err(IecValueError::Kind));
    }
    assert_eq!(
        quality(&[0, 1], 3, 13),
        Err(IecValueError::Data(DataError::InvalidBitString))
    );
    assert_eq!(
        quality(&[0, 0], 8, 13),
        Err(IecValueError::Data(DataError::InvalidBitString))
    );
    assert!(quality(&[], 0, 13).is_err());
}
fn utc(seconds: u32, fraction: u32, quality: u8) -> IecUtcTime {
    let seconds = seconds.to_be_bytes();
    let fraction = fraction.to_be_bytes();
    IecUtcTime::from_octets(&[
        seconds[0],
        seconds[1],
        seconds[2],
        seconds[3],
        fraction[1],
        fraction[2],
        fraction[3],
        quality,
    ])
    .unwrap()
}
#[test]
fn utc_integer_boundaries_preserve_exact_rational_fraction_without_float_or_signed32_wrap() {
    let one = utc(1, 1, 0x98);
    assert_eq!(one.nanoseconds_floor(), 59);
    assert_eq!(one.subnanosecond_numerator(), 10_144_256);
    assert_eq!(one.unix_nanoseconds_floor(), 1_000_000_059);
    let half = utc(1, 0x80_0000, 0x98);
    assert_eq!(half.nanoseconds_floor(), 500_000_000);
    assert_eq!(half.subnanosecond_numerator(), 0);
    let last = utc(u32::MAX, 0xff_ffff, 0x98);
    assert_eq!(last.unix_nanoseconds_floor(), 4_294_967_295_999_999_940);
    assert_eq!(last.subnanosecond_numerator(), 6_632_960);
    assert!(!last.seconds_fit_signed32());
    assert!(utc(0x7fff_ffff, 0, 0x98).seconds_fit_signed32());
    assert!(!utc(0x8000_0000, 0, 0x98).seconds_fit_signed32());
    assert_eq!(
        IecUtcTime::from_data(BorrowedData::OctetString(&[0; 8])),
        Err(IecValueError::Kind)
    );
    for raw in [&[0; 7][..], &[0; 9][..]] {
        assert!(IecUtcTime::from_octets(raw).is_err());
    }
}
#[test]
fn every_utc_quality_octet_is_retained_with_explicit_issues_not_invented_synchronization() {
    for seconds in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
        for fraction in [0, 1, 0x80_0000, 0xff_ffff] {
            for q in 0..=u8::MAX {
                let value = utc(seconds, fraction, q);
                assert_eq!(value.seconds(), seconds);
                assert_eq!(value.fraction(), fraction);
                assert_eq!(value.quality(), q);
                assert_eq!(value.leap_seconds_known(), q & 0x80 != 0);
                assert_eq!(value.clock_failure(), q & 0x40 != 0);
                assert_eq!(value.clock_not_synchronized(), q & 0x20 != 0);
                assert_eq!(value.accuracy(), q & 31);
                let issues = value.calendar_issues();
                assert_eq!(issues & IecUtcTime::CLOCK_FAILURE != 0, q & 0x40 != 0);
                assert_eq!(issues & IecUtcTime::NOT_SYNCHRONIZED != 0, q & 0x20 != 0);
                assert_eq!(
                    issues & IecUtcTime::LEAP_SECONDS_UNKNOWN != 0,
                    q & 0x80 == 0
                );
                assert_eq!(issues & IecUtcTime::ACCURACY_UNSPECIFIED != 0, q & 31 == 31);
                assert_eq!(
                    issues & IecUtcTime::ACCURACY_RESERVED != 0,
                    (25..=30).contains(&(q & 31))
                );
                assert_eq!(
                    u64::from(value.nanoseconds_floor())
                        * u64::from(IecUtcTime::FRACTION_DENOMINATOR)
                        + u64::from(value.subnanosecond_numerator()),
                    u64::from(fraction) * 1_000_000_000
                );
            }
        }
    }
    assert_eq!(
        utc(0, 0, 0).calendar_issues(),
        IecUtcTime::LEAP_SECONDS_UNKNOWN
    );
    assert_eq!(
        utc(1, 0, 0xfb).calendar_issues(),
        IecUtcTime::CLOCK_FAILURE | IecUtcTime::NOT_SYNCHRONIZED | IecUtcTime::ACCURACY_RESERVED
    );
}
