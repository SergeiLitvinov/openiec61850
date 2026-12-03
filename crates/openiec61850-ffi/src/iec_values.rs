//! Pure copied IEC scalar inspection; all wire decoding/validation uses the original MMS engine.
use crate::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT as ARGUMENT,
    OPENIEC61850_STATUS_MALFORMED_INPUT as MALFORMED,
    OPENIEC61850_STATUS_RESOURCE_LIMIT as RESOURCE, OpenIec61850Bytes, ranges_overlap,
    valid_byte_range,
};
use core::{mem, slice};
mod binary_time;
pub use binary_time::*;
mod measurement;
pub use measurement::*;
pub(crate) use measurement::{config as measurement_configuration, copied_measurement};
use openiec61850_mms::{
    data::{DataError, decode_data_borrowed_with_limits},
    iec_values::{IEC_SCALAR_LIMITS, IecQuality, IecUtcTime, QualityFlag},
};
/// Quality wire validity 00. It alone does not establish acceptable process quality.
pub const OPENIEC61850_QUALITY_VALIDITY_GOOD: u32 = 0;
/// Quality wire validity 01; distinct from a wire-position mask's numeric value.
pub const OPENIEC61850_QUALITY_VALIDITY_INVALID: u32 = 1;
/// Quality wire validity 10; never mapped to good.
pub const OPENIEC61850_QUALITY_VALIDITY_RESERVED: u32 = 2;
/// Quality wire validity 11.
pub const OPENIEC61850_QUALITY_VALIDITY_QUESTIONABLE: u32 = 3;
/// Source declares clock failure.
pub const OPENIEC61850_UTC_ISSUE_CLOCK_FAILURE: u32 = 1;
/// Source declares not synchronized.
pub const OPENIEC61850_UTC_ISSUE_NOT_SYNCHRONIZED: u32 = 2;
/// Source does not declare leap seconds known.
pub const OPENIEC61850_UTC_ISSUE_LEAP_SECONDS_UNKNOWN: u32 = 4;
/// Source precision code is unspecified.
pub const OPENIEC61850_UTC_ISSUE_ACCURACY_UNSPECIFIED: u32 = 8;
/// Source precision code is in reserved 25..=30 range.
pub const OPENIEC61850_UTC_ISSUE_ACCURACY_RESERVED: u32 = 16;
/// Copied interpretation of one explicitly selected MMS Quality BitString; never an admission gate.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850QualityValue {
    /// Explicit exact logical width, 13..=32. Only width 13 is the interpreted base profile.
    pub bits: u32,
    /// Original unused low-bit count in the final wire octet.
    pub unused_bits: u32,
    /// Original ceil(bits/8) wire octets, remaining bytes zero; no bit order normalization here.
    pub raw_bits: [u8; 4],
    /// Bit n is wire position n, MSB first within each input octet; includes validity/extensions.
    pub position_flags: u32,
    /// All set positions beyond base positions 0..12. No derived/edition meaning is assigned.
    pub unknown_flags: u32,
    /// 1 only for exact 13-bit base profile; opaque wider profiles are not promoted to good.
    pub base_profile: u32,
    /// Raw two-bit wire enum: 0 good,1 invalid,2 reserved,3 questionable; not overall admission.
    pub validity: u32,
    /// Zero/one overflow flag.
    pub overflow: u32,
    /// Zero/one out-of-range flag.
    pub out_of_range: u32,
    /// Zero/one bad-reference flag.
    pub bad_reference: u32,
    /// Zero/one oscillatory flag.
    pub oscillatory: u32,
    /// Zero/one failure flag.
    pub failure: u32,
    /// Zero/one old-data flag.
    pub old_data: u32,
    /// Zero/one inconsistent flag.
    pub inconsistent: u32,
    /// Zero/one inaccurate flag.
    pub inaccurate: u32,
    /// Zero/one source-substituted flag; zero is the process-source field value.
    pub substituted: u32,
    /// Zero/one test flag.
    pub test: u32,
    /// Zero/one operator-blocked flag.
    pub operator_blocked: u32,
}
impl From<IecQuality> for OpenIec61850QualityValue {
    fn from(q: IecQuality) -> Self {
        let mut result = Self {
            bits: u32::from(q.bits()),
            unused_bits: u32::from(q.unused_bits()),
            position_flags: q.position_flags(),
            unknown_flags: q.unknown_flags(),
            base_profile: u32::from(q.base_profile()),
            validity: q.validity() as u32,
            overflow: u32::from(q.has_flag(QualityFlag::Overflow)),
            out_of_range: u32::from(q.has_flag(QualityFlag::OutOfRange)),
            bad_reference: u32::from(q.has_flag(QualityFlag::BadReference)),
            oscillatory: u32::from(q.has_flag(QualityFlag::Oscillatory)),
            failure: u32::from(q.has_flag(QualityFlag::Failure)),
            old_data: u32::from(q.has_flag(QualityFlag::OldData)),
            inconsistent: u32::from(q.has_flag(QualityFlag::Inconsistent)),
            inaccurate: u32::from(q.has_flag(QualityFlag::Inaccurate)),
            substituted: u32::from(q.has_flag(QualityFlag::Substituted)),
            test: u32::from(q.has_flag(QualityFlag::Test)),
            operator_blocked: u32::from(q.has_flag(QualityFlag::OperatorBlocked)),
            ..Self::default()
        };
        result.raw_bits[..q.raw_octets().len()].copy_from_slice(q.raw_octets());
        result
    }
}
/// Copied exact UTC fields and integer conversion. No date, era, source or sync state is invented.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850UtcValue {
    /// Unix nanoseconds rounded down; all accepted u32-second values fit u64 and i64.
    pub unix_nanoseconds_floor: u64,
    /// All eight original seconds/fraction/quality octets, unchanged.
    pub raw: [u8; 8],
    /// Unsigned seconds since Unix epoch, no inferred era/leap correction.
    pub seconds: u32,
    /// Exact 24-bit fraction numerator.
    pub fraction: u32,
    /// 16777216, denominator of fraction and subnanosecond_numerator.
    pub fraction_denominator: u32,
    /// Entire original time-quality octet, including reserved/unspecified accuracy.
    pub time_quality: u32,
    /// Raw low-five-bit code: 0..24 defined,25..30 reserved,31 unspecified.
    pub accuracy: u32,
    /// Zero/one source declaration; no leap table is applied.
    pub leap_seconds_known: u32,
    /// Zero/one source-declared clock failure.
    pub clock_failure: u32,
    /// Zero/one source-declared not-synchronized flag; clear is not independent sync evidence.
    pub clock_not_synchronized: u32,
    /// OR of UTC_ISSUE constants for strict calendar display. Zero means no listed wire issue; actual clock trust is not established.
    /// Application admission, epoch interpretation and platform/timezone/date limits remain external.
    pub calendar_issues: u32,
    /// Zero/one signed-32-second representability; use integer 64-bit calendar APIs otherwise.
    pub seconds_fit_signed32: u32,
    /// Fractional nanoseconds rounded down, 0..999999940.
    pub nanoseconds_floor: u32,
    /// Exact residual fractional nanoseconds over fraction_denominator; never a double.
    pub subnanosecond_numerator: u32,
}
impl From<IecUtcTime> for OpenIec61850UtcValue {
    fn from(t: IecUtcTime) -> Self {
        Self {
            unix_nanoseconds_floor: t.unix_nanoseconds_floor(),
            raw: t.raw(),
            seconds: t.seconds(),
            fraction: t.fraction(),
            fraction_denominator: IecUtcTime::FRACTION_DENOMINATOR,
            time_quality: u32::from(t.quality()),
            accuracy: u32::from(t.accuracy()),
            leap_seconds_known: u32::from(t.leap_seconds_known()),
            clock_failure: u32::from(t.clock_failure()),
            clock_not_synchronized: u32::from(t.clock_not_synchronized()),
            calendar_issues: t.calendar_issues(),
            seconds_fit_signed32: u32::from(t.seconds_fit_signed32()),
            nanoseconds_floor: t.nanoseconds_floor(),
            subnanosecond_numerator: t.subnanosecond_numerator(),
        }
    }
}
unsafe fn input<'a, T>(input: OpenIec61850Bytes, out: *mut T) -> Result<&'a [u8], i32> {
    if !valid_byte_range(input.data, input.length)
        || out.is_null()
        || !out.is_aligned()
        || !valid_byte_range(out.cast(), mem::size_of::<T>())
        || ranges_overlap(input.data, input.length, out.cast(), mem::size_of::<T>())
    {
        return Err(ARGUMENT);
    }
    if input.length > IEC_SCALAR_LIMITS.max_encoded_size {
        return Err(RESOURCE);
    }
    Ok(if input.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(input.data, input.length) }
    })
}
fn data_error(error: &DataError) -> i32 {
    if matches!(error, DataError::ResourceLimitExceeded { .. }) {
        RESOURCE
    } else {
        MALFORMED
    }
}
/// Interpret exactly one canonical MMS Data BitString with the explicitly selected logical width.
/// Width 13 is the base Quality profile; widths 14..32 only preserve caller-declared opaque
/// extensions. No input-length inference, SV raw32/Unsigned/OctetString conversion, adjacent q/t
/// association or process acceptance is performed. Complete output remains unchanged on refusal.
/// # Safety
/// Readable complete Data TLV and aligned writable result, disjoint and live through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_quality_decode(
    encoded: OpenIec61850Bytes,
    expected_bits: u32,
    out: *mut OpenIec61850QualityValue,
) -> i32 {
    let Some(width) = u8::try_from(expected_bits)
        .ok()
        .filter(|n| (13..=32).contains(n))
    else {
        return ARGUMENT;
    };
    let bytes = match unsafe { input(encoded, out) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let value = match decode_data_borrowed_with_limits(bytes, IEC_SCALAR_LIMITS) {
        Ok(v) => v,
        Err(e) => return data_error(&e),
    };
    let Ok(result) = IecQuality::from_data(value, width) else {
        return MALFORMED;
    };
    unsafe { out.write(result.into()) };
    0
}
/// Interpret exactly one canonical MMS Data UtcTime TLV. All eight original bytes and precision
/// are retained even when clock/accuracy flags disallow strict calendar interpretation. No
/// synchronization/admission claim follows success. Output remains unchanged on every refusal.
/// # Safety
/// Readable complete Data TLV and aligned writable result, mutually disjoint and live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_utc_decode(
    encoded: OpenIec61850Bytes,
    out: *mut OpenIec61850UtcValue,
) -> i32 {
    let bytes = match unsafe { input(encoded, out) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let value = match decode_data_borrowed_with_limits(bytes, IEC_SCALAR_LIMITS) {
        Ok(v) => v,
        Err(e) => return data_error(&e),
    };
    let Ok(result) = IecUtcTime::from_data(value) else {
        return MALFORMED;
    };
    unsafe { out.write(result.into()) };
    0
}
/// Inspect an explicitly selected raw eight-octet UTC field (for example GOOSE t or SV RefrTm),
/// using the same UTC interpretation as MMS. No BER is decoded or fabricated here. Output is
/// unchanged on width/pointer/alias refusal; no source/time association or clock is inferred.
/// # Safety
/// Readable eight-octet input and aligned writable disjoint result, live through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_utc_time_inspect(
    raw: OpenIec61850Bytes,
    out: *mut OpenIec61850UtcValue,
) -> i32 {
    let bytes = match unsafe { input(raw, out) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let Ok(result) = IecUtcTime::from_octets(bytes) else {
        return MALFORMED;
    };
    unsafe { out.write(result.into()) };
    0
}

/// Construct copied UTC fields from application-supplied Unix seconds/nanoseconds.
/// Rounding 0=floor, 1=ceiling. Quality is a raw octet, never inferred from a host clock.
/// Invalid inputs leave output unchanged; no allocation or I/O occurs.
/// # Safety
/// Output must designate an aligned writable result for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_utc_time_from_unix(
    seconds: u64,
    nanoseconds: u32,
    quality: u8,
    rounding: u32,
    out: *mut OpenIec61850UtcValue,
) -> i32 {
    use openiec61850_mms::iec_values::UtcRounding;
    if out.is_null()
        || !out.is_aligned()
        || !valid_byte_range(out.cast(), mem::size_of::<OpenIec61850UtcValue>())
    {
        return ARGUMENT;
    }
    let rounding = match rounding {
        0 => UtcRounding::Floor,
        1 => UtcRounding::Ceiling,
        _ => return ARGUMENT,
    };
    let Ok(value) = IecUtcTime::from_unix_parts(seconds, nanoseconds, quality, rounding) else {
        return ARGUMENT;
    };
    unsafe { out.write(value.into()) };
    0
}

#[cfg(test)]
mod construction_tests {
    use super::*;
    #[test]
    fn utc_constructor_preserves_output_on_every_refusal() {
        let original = OpenIec61850UtcValue {
            raw: [0xa5; 8],
            ..OpenIec61850UtcValue::default()
        };
        for (seconds, nanos, rounding) in [
            (u64::MAX, 0, 0),
            (0, 1_000_000_000, 0),
            (0, 0, 2),
            (u64::from(u32::MAX), 999_999_999, 1),
        ] {
            let mut output = original;
            assert_eq!(
                unsafe {
                    openiec61850_utc_time_from_unix(seconds, nanos, 0x3f, rounding, &raw mut output)
                },
                ARGUMENT
            );
            assert_eq!(output, original);
        }
        let mut output = original;
        assert_eq!(
            unsafe { openiec61850_utc_time_from_unix(1, 999_999_999, 0x3f, 1, &raw mut output) },
            0
        );
        assert_eq!(output.raw, [0, 0, 0, 2, 0, 0, 0, 0x3f]);
        assert_eq!(output.clock_not_synchronized, 1);
        assert_eq!(
            unsafe { openiec61850_utc_time_from_unix(0, 0, 0, 0, core::ptr::null_mut()) },
            ARGUMENT
        );
    }
}
