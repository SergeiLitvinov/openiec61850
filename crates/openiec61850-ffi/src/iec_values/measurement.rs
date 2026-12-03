//! Explicit-only pure assessment over the original MMS scalar decoder and IEC semantics.
use super::{
    ARGUMENT, OpenIec61850Bytes, OpenIec61850QualityValue, OpenIec61850UtcValue, data_error, input,
};
use openiec61850_mms::{
    data::{DataLimits, decode_data_borrowed_with_limits},
    iec_values::{
        IEC_SCALAR_LIMITS,
        measurement::{self, IntegerPolicy, Mapping, Numeric, Policy, Unit},
    },
};
/// Caller-only physical mapping/policy. No CDC/units/roles are inferred and no live admission follows.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpenIec61850MeasurementConfig {
    /// Library-local unit:0 dimensionless,1 A,2 V,3 W,4 var,5 VA,6 Hz,7 rad,8 degree,9 ohm,10 Celsius.
    pub unit: u32,
    /// Decimal multiplier -24..24, applied after explicit scale/direction/offset.
    pub exponent: i32,
    /// Positive finite scale.
    pub scale: f64,
    /// Finite offset, applied before decimal multiplier.
    pub offset: f64,
    /// Positive finite per-unit base if flags bit0; otherwise must be zero.
    pub base: f64,
    /// bit0 base present,1 negate,2 allow integer rounding,3 require Quality,4 require UTC,
    /// 5 reject clock failure,6 reject unsynchronized UTC,7 require leap known,8 require sample sync.
    pub flags: u32,
    /// Bit n allows Quality validity n (0..3); reserved validity remains unsupported.
    pub allowed_validities: u32,
    /// Rejected Quality wire-position flags, bits2..12 only.
    pub rejected_quality_flags: u32,
    /// Largest accepted defined UTC accuracy,0..24; unknown/reserved remains unsupported.
    pub maximum_accuracy: u32,
    /// Bit n accepts explicit sample-sync n,0..2; independent of UTC clock quality.
    pub allowed_sample_sync: u32,
}
/// Copied exact scalar evidence plus explicit-only assessment. No source/runtime verification.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OpenIec61850MeasurementAssessment {
    /// 1 explicit-only,2 missing role,3 unsupported representation/meaning,4 invalid/rejected/arithmetic.
    pub state: u32,
    /// bit0 numeric present,1 physical present,2 integer conversion rounded,3 Quality present,4 UTC present.
    pub flags: u32,
    /// 0 absent/unsupported,1 signed integer,2 unsigned integer,3 IEEE32,4 IEEE64.
    pub numeric_kind: u32,
    /// Exact original signed two's-complement/u64/IEEE bits. IEEE32 uses low32 bits.
    pub numeric_bits: u64,
    /// Explicit transformed binary64, meaningful only when flags bit1 is set.
    pub physical: f64,
    /// 0 not supplied,1 allowed,2 missing,3 rejected,4 unsupported,5 invalid.
    pub quality_state: u32,
    /// Same independent applicability codes.
    pub utc_state: u32,
    /// Same independent applicability codes; never substituted by UTC synchronization.
    pub sample_sync_state: u32,
    /// Original interpreted Quality, meaningful only when flags bit3 is set.
    pub quality: OpenIec61850QualityValue,
    /// Original UTC, meaningful only when flags bit4 is set.
    pub utc: OpenIec61850UtcValue,
}
pub(crate) fn config(c: OpenIec61850MeasurementConfig) -> Result<(Mapping, Policy), i32> {
    if c.flags & !0x1ff != 0 || c.flags & 1 == 0 && c.base != 0.0 {
        return Err(ARGUMENT);
    }
    let unit = match c.unit {
        0 => Unit::Dimensionless,
        1 => Unit::Ampere,
        2 => Unit::Volt,
        3 => Unit::Watt,
        4 => Unit::Var,
        5 => Unit::VoltAmpere,
        6 => Unit::Hertz,
        7 => Unit::Radian,
        8 => Unit::Degree,
        9 => Unit::Ohm,
        10 => Unit::Celsius,
        _ => return Err(ARGUMENT),
    };
    let mapping = Mapping {
        unit,
        exponent: i8::try_from(c.exponent).map_err(|_| ARGUMENT)?,
        scale: c.scale,
        offset: c.offset,
        base: (c.flags & 1 != 0).then_some(c.base),
        negate: c.flags & 2 != 0,
        integers: if c.flags & 4 != 0 {
            IntegerPolicy::AllowRounding
        } else {
            IntegerPolicy::Exact
        },
    };
    let policy = Policy {
        require_quality: c.flags & 8 != 0,
        allowed_validities: u8::try_from(c.allowed_validities).map_err(|_| ARGUMENT)?,
        rejected_quality_flags: c.rejected_quality_flags,
        require_utc: c.flags & 16 != 0,
        reject_clock_failure: c.flags & 32 != 0,
        reject_unsynchronized_utc: c.flags & 64 != 0,
        require_leap_known: c.flags & 128 != 0,
        maximum_accuracy: u8::try_from(c.maximum_accuracy).map_err(|_| ARGUMENT)?,
        require_sample_sync: c.flags & 256 != 0,
        allowed_sample_sync: u8::try_from(c.allowed_sample_sync).map_err(|_| ARGUMENT)?,
    };
    mapping.validate().map_err(|_| ARGUMENT)?;
    policy.validate().map_err(|_| ARGUMENT)?;
    Ok((mapping, policy))
}
/// Pure bounded assessment of explicitly selected complete canonical MMS value/Quality/UTC TLVs.
/// Empty Quality/UTC means absent, never a zero/good replacement. sample_sync=-1 means absent;
/// 0..255 retains an explicit code (codes>2 yield unsupported). Unit numbers are local labels,
/// not IEC enumeration codes. Formula:((numeric*base_or_one*scale*direction)+offset)*10^exponent.
/// Exact integer conversion is the default; permissive rounding must be explicitly flagged.
/// Numeric bits and interpreted raw Quality/UTC survive policy refusal; physical is absent then.
/// No allocation/I/O, unbounded traversal, source-owner/schema/association/freshness proof,
/// normative CDC/phase/RMS interpretation or live physical admission. This is a pure building block.
/// Each scalar is at most16 encoded bytes; at most24 decimal steps. Malformed encoding/resource/
/// configuration/pointer refusal changes no output. Scalar/policy refusals return OK with typed state.
/// # Safety
/// Readable scalar TLVs and aligned writable result, disjoint from every input and live through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_measurement_assess(
    configuration: OpenIec61850MeasurementConfig,
    value: OpenIec61850Bytes,
    quality: OpenIec61850Bytes,
    utc: OpenIec61850Bytes,
    sample_sync: i32,
    out: *mut OpenIec61850MeasurementAssessment,
) -> i32 {
    let (mapping, policy) = match config(configuration) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let sync = if sample_sync == -1 {
        None
    } else {
        match u8::try_from(sample_sync) {
            Ok(code) => Some(code),
            Err(_) => return ARGUMENT,
        }
    };
    let value = match unsafe { input(value, out) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let quality = match unsafe { input(quality, out) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let utc = match unsafe { input(utc, out) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let decode = |bytes| {
        decode_data_borrowed_with_limits(
            bytes,
            DataLimits {
                max_value_octets: 9,
                ..IEC_SCALAR_LIMITS
            },
        )
        .map_err(|e| data_error(&e))
    };
    let value = match decode(value) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let quality = if quality.is_empty() {
        None
    } else {
        match decode(quality) {
            Ok(v) => Some(v),
            Err(e) => return e,
        }
    };
    let utc = if utc.is_empty() {
        None
    } else {
        match decode(utc) {
            Ok(v) => Some(v),
            Err(e) => return e,
        }
    };
    let Ok(result) = measurement::assess(
        measurement::Input {
            value,
            quality,
            utc,
            sample_sync: sync,
        },
        mapping,
        policy,
    ) else {
        return ARGUMENT;
    };
    let copied = copied_measurement(result);
    unsafe {
        out.write(copied);
    }
    0
}
pub(crate) fn copied_measurement(
    result: measurement::Assessment,
) -> OpenIec61850MeasurementAssessment {
    let (numeric_kind, numeric_bits) = match result.numeric {
        None => (0, 0),
        Some(Numeric::Signed(v)) => (1, u64::from_ne_bytes(v.to_ne_bytes())),
        Some(Numeric::Unsigned(v)) => (2, v),
        Some(Numeric::Float32(v)) => (3, u64::from(v)),
        Some(Numeric::Float64(v)) => (4, v),
    };
    OpenIec61850MeasurementAssessment {
        state: result.state as u32,
        flags: u32::from(result.numeric.is_some())
            | u32::from(result.physical.is_some()) << 1
            | u32::from(result.integer_rounded) << 2
            | u32::from(result.quality.is_some()) << 3
            | u32::from(result.utc.is_some()) << 4,
        numeric_kind,
        numeric_bits,
        physical: result.physical.unwrap_or(0.0),
        quality_state: result.quality_state as u32,
        utc_state: result.utc_state as u32,
        sample_sync_state: result.sample_sync_state as u32,
        quality: result.quality.map(Into::into).unwrap_or_default(),
        utc: result.utc.map(Into::into).unwrap_or_default(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn bytes(value: &[u8]) -> OpenIec61850Bytes {
        OpenIec61850Bytes {
            data: value.as_ptr(),
            length: value.len(),
        }
    }
    fn configuration() -> OpenIec61850MeasurementConfig {
        OpenIec61850MeasurementConfig {
            unit: 1,
            exponent: 0,
            scale: 1.0,
            offset: 0.0,
            base: 0.0,
            flags: 0,
            allowed_validities: 1,
            rejected_quality_flags: 0x1ffc,
            maximum_accuracy: 24,
            allowed_sample_sync: 6,
        }
    }
    #[test]
    fn copied_assessment_preserves_exact_bits_and_independent_roles() {
        let mut out = OpenIec61850MeasurementAssessment::default();
        let value = [0x87, 9, 11, 0x80, 0, 0, 0, 0, 0, 0, 0];
        let quality = [0x84, 3, 3, 0, 0];
        let utc = [0x91, 8, 0, 0, 0, 1, 0, 0, 0, 0xa0];
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    configuration(),
                    bytes(&value),
                    bytes(&quality),
                    bytes(&utc),
                    2,
                    &raw mut out,
                )
            },
            0
        );
        assert_eq!(
            (out.state, out.numeric_kind, out.numeric_bits),
            (1, 4, 0x8000_0000_0000_0000)
        );
        assert_eq!(
            (out.quality_state, out.utc_state, out.sample_sync_state),
            (1, 1, 1)
        );
        assert_eq!(out.utc.raw, [0, 0, 0, 1, 0, 0, 0, 0xa0]); // permissive only because explicit flag6 is absent
        let strict = OpenIec61850MeasurementConfig {
            flags: 64,
            ..configuration()
        };
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    strict,
                    bytes(&value),
                    bytes(&quality),
                    bytes(&utc),
                    2,
                    &raw mut out,
                )
            },
            0
        );
        assert_eq!((out.state, out.utc_state, out.sample_sync_state), (4, 3, 1));
        assert_eq!(out.flags & 2, 0);
        let max = [0x86, 9, 0, 255, 255, 255, 255, 255, 255, 255, 255];
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    configuration(),
                    bytes(&max),
                    bytes(&[]),
                    bytes(&[]),
                    -1,
                    &raw mut out,
                )
            },
            0
        );
        assert_eq!(
            (out.state, out.numeric_bits, out.flags & 4),
            (4, u64::MAX, 4)
        );
        let rounded = OpenIec61850MeasurementConfig {
            flags: 4,
            ..configuration()
        };
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    rounded,
                    bytes(&max),
                    bytes(&[]),
                    bytes(&[]),
                    -1,
                    &raw mut out,
                )
            },
            0
        );
        assert_eq!((out.state, out.flags & 7), (1, 7));
    }
    #[test]
    fn malformed_oversized_alias_and_configuration_failures_are_atomic() {
        let mut out = OpenIec61850MeasurementAssessment {
            state: 77,
            numeric_bits: 123,
            ..Default::default()
        };
        let before = out;
        let value = [0x85, 1, 42];
        for bad in [
            OpenIec61850MeasurementConfig {
                scale: f64::NAN,
                ..configuration()
            },
            OpenIec61850MeasurementConfig {
                unit: 11,
                ..configuration()
            },
            OpenIec61850MeasurementConfig {
                flags: 512,
                ..configuration()
            },
        ] {
            assert_eq!(
                unsafe {
                    openiec61850_measurement_assess(
                        bad,
                        bytes(&value),
                        bytes(&[]),
                        bytes(&[]),
                        -1,
                        &raw mut out,
                    )
                },
                ARGUMENT
            );
            assert_eq!(out, before);
        }
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    configuration(),
                    bytes(&[0x85, 2, 1]),
                    bytes(&[]),
                    bytes(&[]),
                    -1,
                    &raw mut out,
                )
            },
            crate::OPENIEC61850_STATUS_MALFORMED_INPUT
        );
        assert_eq!(out, before);
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    configuration(),
                    bytes(&[0; 17]),
                    bytes(&[]),
                    bytes(&[]),
                    -1,
                    &raw mut out,
                )
            },
            crate::OPENIEC61850_STATUS_RESOURCE_LIMIT
        );
        assert_eq!(out, before);
        let alias = OpenIec61850Bytes {
            data: (&raw const out).cast(),
            length: 3,
        };
        assert_eq!(
            unsafe {
                openiec61850_measurement_assess(
                    configuration(),
                    alias,
                    bytes(&[]),
                    bytes(&[]),
                    -1,
                    &raw mut out,
                )
            },
            ARGUMENT
        );
        assert_eq!(out, before);
    }
}
