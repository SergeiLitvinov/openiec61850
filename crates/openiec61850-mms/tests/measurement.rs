//! Original authored explicit mapping/policy corpus; no normative/vendor source claim.
use openiec61850_mms::{
    BitString,
    data::BorrowedData as D,
    iec_values::measurement::{
        Applicability as A, Input, IntegerPolicy, Mapping, Numeric, Policy, State as S, Unit,
        assess,
    },
};
fn mapping() -> Mapping {
    Mapping {
        unit: Unit::Ampere,
        exponent: 0,
        scale: 1.0,
        offset: 0.0,
        base: None,
        negate: false,
        integers: IntegerPolicy::Exact,
    }
}
fn policy() -> Policy {
    Policy {
        require_quality: false,
        allowed_validities: 1,
        rejected_quality_flags: 0x1ffc,
        require_utc: false,
        reject_clock_failure: true,
        reject_unsynchronized_utc: true,
        require_leap_known: true,
        maximum_accuracy: 24,
        require_sample_sync: false,
        allowed_sample_sync: 6,
    }
}
fn input(value: D<'_>) -> Input<'_> {
    Input {
        value,
        quality: None,
        utc: None,
        sample_sync: None,
    }
}
#[test]
fn integer_precision_and_affine_base_direction_are_explicit() {
    for value in [0, 1, 1_u64 << 53, 1_u64 << 63] {
        let a = assess(input(D::Unsigned(value)), mapping(), policy()).unwrap();
        assert_eq!(a.state, S::ExplicitOnly);
        assert_eq!(a.numeric, Some(Numeric::Unsigned(value)));
        assert!(!a.integer_rounded);
    }
    for value in [(1_u64 << 53) + 1, u64::MAX] {
        let a = assess(input(D::Unsigned(value)), mapping(), policy()).unwrap();
        assert_eq!(a.state, S::Invalid);
        assert!(a.physical.is_none());
        assert!(a.integer_rounded);
        assert_eq!(a.numeric, Some(Numeric::Unsigned(value)));
        let mut rounded = mapping();
        rounded.integers = IntegerPolicy::AllowRounding;
        assert_eq!(
            assess(input(D::Unsigned(value)), rounded, policy())
                .unwrap()
                .state,
            S::ExplicitOnly
        );
    }
    for value in [i64::MIN, i64::MAX] {
        let a = assess(input(D::Integer(value)), mapping(), policy()).unwrap();
        assert_eq!(a.numeric, Some(Numeric::Signed(value)));
        assert_eq!(
            a.state,
            if value == i64::MIN {
                S::ExplicitOnly
            } else {
                S::Invalid
            }
        );
    }
    let mut affine = mapping();
    affine.scale = 2.0;
    affine.offset = 5.0;
    affine.exponent = -1;
    affine.negate = true;
    affine.base = Some(10.0);
    assert_eq!(
        assess(input(D::Integer(3)), affine, policy())
            .unwrap()
            .physical
            .unwrap()
            .to_bits(),
        (-5.5_f64).to_bits()
    );
}
#[test]
fn ieee_bits_nan_negative_zero_overflow_and_underflow_are_preserved_or_refused() {
    for bits in [
        0x8000_0000_0000_0000,
        0x7ff8_0000_0000_0042,
        0x7ff0_0000_0000_0000,
    ] {
        let mut raw = [0; 9];
        raw[0] = 11;
        raw[1..].copy_from_slice(&u64::to_be_bytes(bits));
        let a = assess(input(D::FloatingPoint(&raw)), mapping(), policy()).unwrap();
        assert_eq!(a.numeric, Some(Numeric::Float64(bits)));
        assert_eq!(
            a.state,
            if bits == 0x8000_0000_0000_0000 {
                S::ExplicitOnly
            } else {
                S::Invalid
            }
        );
    }
    let raw = [8, 0x80, 0, 0, 0];
    assert_eq!(
        assess(input(D::FloatingPoint(&raw)), mapping(), policy())
            .unwrap()
            .numeric,
        Some(Numeric::Float32(0x8000_0000))
    );
    let raw = [11, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut underflow = mapping();
    underflow.scale = f64::MIN_POSITIVE;
    let a = assess(input(D::FloatingPoint(&raw)), underflow, policy()).unwrap();
    assert_eq!(a.state, S::Invalid);
    assert!(a.physical.is_none());
    let mut overflow = mapping();
    overflow.scale = f64::MAX;
    assert_eq!(
        assess(input(D::Integer(2)), overflow, policy())
            .unwrap()
            .state,
        S::Invalid
    );
    assert_eq!(
        assess(input(D::Boolean(false)), mapping(), policy())
            .unwrap()
            .state,
        S::Unsupported
    );
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one explicit input verifies independent quality, UTC and sample-sync applicability without replacing raw evidence"
)]
fn quality_utc_and_sample_sync_have_independent_policy_outcomes() {
    let q = [0, 0];
    let t = [0, 0, 0, 1, 0, 0, 0, 0x80];
    let mut required = policy();
    required.require_quality = true;
    required.require_utc = true;
    required.require_sample_sync = true;
    let a = assess(input(D::Integer(1)), mapping(), required).unwrap();
    assert_eq!(a.state, S::Missing);
    assert_eq!(
        (a.quality_state, a.utc_state, a.sample_sync_state),
        (A::Missing, A::Missing, A::Missing)
    );
    let original = Input {
        value: D::Integer(1),
        quality: Some(D::BitString(BitString {
            unused_bits: 3,
            bytes: &q,
        })),
        utc: Some(D::UtcTime(&t)),
        sample_sync: Some(2),
    };
    assert_eq!(
        assess(original, mapping(), required).unwrap().state,
        S::ExplicitOnly
    );
    for (code, state) in [
        (0, A::Rejected),
        (1, A::Allowed),
        (2, A::Allowed),
        (3, A::Unsupported),
    ] {
        let a = assess(
            Input {
                sample_sync: Some(code),
                ..original
            },
            mapping(),
            required,
        )
        .unwrap();
        assert_eq!(a.sample_sync_state, state);
        assert_eq!(a.utc_state, A::Allowed);
    }
    for flag in [0x40, 0x20] {
        let mut raw = t;
        raw[7] |= flag;
        let a = assess(
            Input {
                utc: Some(D::UtcTime(&raw)),
                ..original
            },
            mapping(),
            required,
        )
        .unwrap();
        assert_eq!(
            (a.state, a.utc_state, a.sample_sync_state),
            (S::Invalid, A::Rejected, A::Allowed)
        );
        assert_eq!(a.utc.unwrap().raw(), raw);
    }
    for accuracy in [25, 31] {
        let mut raw = t;
        raw[7] = 0x80 | accuracy;
        let a = assess(
            Input {
                utc: Some(D::UtcTime(&raw)),
                ..original
            },
            mapping(),
            required,
        )
        .unwrap();
        assert_eq!((a.state, a.utc_state), (S::Unsupported, A::Unsupported));
        assert_eq!(a.utc.unwrap().raw(), raw);
    }
    for low in [0x20, 0x10, 0x08] {
        // substituted, test, operator-blocked remain separate raw flags
        let raw = [0, low];
        let a = assess(
            Input {
                quality: Some(D::BitString(BitString {
                    unused_bits: 3,
                    bytes: &raw,
                })),
                ..original
            },
            mapping(),
            required,
        )
        .unwrap();
        assert_eq!(
            (a.state, a.quality_state, a.utc_state),
            (S::Invalid, A::Rejected, A::Allowed)
        );
        assert_eq!(a.quality.unwrap().raw_octets(), raw);
    }
    let reserved = [0x80, 0];
    assert_eq!(
        assess(
            Input {
                quality: Some(D::BitString(BitString {
                    unused_bits: 3,
                    bytes: &reserved
                })),
                ..original
            },
            mapping(),
            required
        )
        .unwrap()
        .quality_state,
        A::Unsupported
    );
    let extension = [0, 0];
    let a = assess(
        Input {
            quality: Some(D::BitString(BitString {
                unused_bits: 2,
                bytes: &extension,
            })),
            ..original
        },
        mapping(),
        required,
    )
    .unwrap();
    assert_eq!(a.quality_state, A::Unsupported);
    assert_eq!(a.quality.unwrap().bits(), 14);
}
#[test]
fn invalid_caller_metadata_never_becomes_a_zero_or_default_measurement() {
    for scale in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        assert!(
            assess(
                input(D::Integer(1)),
                Mapping { scale, ..mapping() },
                policy()
            )
            .is_err()
        );
    }
    for base in [0.0, -1.0, f64::NAN] {
        assert!(
            assess(
                input(D::Integer(1)),
                Mapping {
                    base: Some(base),
                    ..mapping()
                },
                policy()
            )
            .is_err()
        );
    }
    assert!(
        assess(
            input(D::Integer(1)),
            Mapping {
                exponent: 25,
                ..mapping()
            },
            policy()
        )
        .is_err()
    );
    assert!(
        assess(
            input(D::Integer(1)),
            mapping(),
            Policy {
                maximum_accuracy: 31,
                ..policy()
            }
        )
        .is_err()
    );
    assert!(
        assess(
            input(D::Integer(1)),
            mapping(),
            Policy {
                rejected_quality_flags: 1,
                ..policy()
            }
        )
        .is_err()
    );
}
