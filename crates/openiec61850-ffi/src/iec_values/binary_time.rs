//! Copied BinaryTime adapter. UTC interpretation is explicit, independent of clock quality.
use super::{
    ARGUMENT, IEC_SCALAR_LIMITS, MALFORMED, OpenIec61850Bytes, RESOURCE, data_error,
    decode_data_borrowed_with_limits, input, mem, ranges_overlap, slice, valid_byte_range,
};
use crate::{OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_STATE};
use openiec61850_mms::iec_values::{BinaryTimeError, MmsBinaryTime};

/// Exact raw TimeOfDay and explicitly selected UTC interpretation, without inferred quality.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenIec61850BinaryTimeValue {
    /// Exact Unix milliseconds only when has_date=1; zero otherwise is an absent placeholder.
    pub unix_milliseconds_utc: u64,
    /// Original four/six octets; trailing bytes zero for the four-octet variant.
    pub raw: [u8; 6],
    /// Four or six.
    pub raw_length: u32,
    /// One if a date is encoded; zero must never be displayed as a Unix epoch date.
    pub has_date: u32,
    /// Milliseconds since midnight, less than 86400000.
    pub milliseconds_of_day: u32,
    /// Unsigned days since 1984-01-01 only when has_date=1; zero placeholder otherwise.
    pub days_since_epoch: u32,
}
impl From<MmsBinaryTime> for OpenIec61850BinaryTimeValue {
    fn from(value: MmsBinaryTime) -> Self {
        let mut result = Self {
            unix_milliseconds_utc: value.unix_milliseconds_utc().unwrap_or(0),
            raw_length: if value.days_since_epoch().is_some() {
                6
            } else {
                4
            },
            has_date: u32::from(value.days_since_epoch().is_some()),
            milliseconds_of_day: value.milliseconds_since_midnight(),
            days_since_epoch: u32::from(value.days_since_epoch().unwrap_or(0)),
            ..Self::default()
        };
        result.raw[..value.octets().len()].copy_from_slice(value.octets());
        result
    }
}
fn refusal(error: BinaryTimeError) -> i32 {
    if error == BinaryTimeError::DateUnavailable {
        OPENIEC61850_STATUS_INVALID_STATE
    } else {
        MALFORMED
    }
}
/// Inspect four/six raw MMS TimeOfDay octets using the caller-selected UTC profile.
/// Four octets succeed with has_date=0. No host date, timezone or clock quality is inferred.
/// Output stays unchanged on every refusal.
/// # Safety
/// Readable raw input and aligned writable result, disjoint and live through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_binary_time_inspect_utc(
    raw: OpenIec61850Bytes,
    out: *mut OpenIec61850BinaryTimeValue,
) -> i32 {
    let bytes = match unsafe { input(raw, out) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let value = match MmsBinaryTime::from_octets(bytes) {
        Ok(v) => v,
        Err(e) => return refusal(e),
    };
    unsafe { out.write(value.into()) };
    0
}
/// Decode one complete canonical MMS Data BinaryTime TLV, then inspect using the UTC profile.
/// OctetString/UtcTime alternatives are refused. Four octets preserve date absence.
/// Output stays unchanged on every refusal.
/// # Safety
/// Readable complete Data TLV and aligned writable result, disjoint and live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_mms_binary_time_decode_utc(
    encoded: OpenIec61850Bytes,
    out: *mut OpenIec61850BinaryTimeValue,
) -> i32 {
    let bytes = match unsafe { input(encoded, out) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let data = match decode_data_borrowed_with_limits(bytes, IEC_SCALAR_LIMITS) {
        Ok(v) => v,
        Err(e) => return data_error(&e),
    };
    let value = match MmsBinaryTime::from_data(data) {
        Ok(v) => v,
        Err(e) => return refusal(e),
    };
    unsafe { out.write(value.into()) };
    0
}
/// Validate all spans before borrowing any input or changing an output.
unsafe fn spans<'a>(
    source: OpenIec61850Bytes,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> Result<&'a [u8], i32> {
    let size = mem::size_of::<usize>();
    if !valid_byte_range(source.data, source.length)
        || !valid_byte_range(output, capacity)
        || required.is_null()
        || !required.is_aligned()
        || !valid_byte_range(required.cast(), size)
        || ranges_overlap(source.data, source.length, output, capacity)
        || ranges_overlap(source.data, source.length, required.cast(), size)
        || ranges_overlap(output, capacity, required.cast(), size)
    {
        return Err(ARGUMENT);
    }
    if source.length > 35 {
        return Err(RESOURCE);
    }
    Ok(if source.length == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(source.data, source.length) }
    })
}
unsafe fn copy_result(value: &[u8], output: *mut u8, capacity: usize, required: *mut usize) -> i32 {
    // All three caller spans were validated and are disjoint before reaching here.
    unsafe { required.write(value.len()) };
    if capacity < value.len() {
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
    0
}
/// Parse known-offset RFC3339 into six raw MMS TimeOfDay octets, normalized to UTC.
/// Exact millisecond precision is required; unknown -00:00, leap seconds, pre-epoch and
/// out-of-range UTC dates are refused. No silent truncation, clamp or day wrap.
/// NULL output/zero capacity queries size; BUFFER_TOO_SMALL sets required only.
/// Other refusals preserve both output and required. No trailing NUL is written.
/// # Safety
/// Readable text and writable output capacity/aligned required, all mutually disjoint and live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_binary_time_parse_utc(
    text: OpenIec61850Bytes,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    let bytes = match unsafe { spans(text, output, capacity, required) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let Ok(text) = core::str::from_utf8(bytes) else {
        return MALFORMED;
    };
    let value = match MmsBinaryTime::from_rfc3339_utc(text) {
        Ok(v) => v,
        Err(e) => return refusal(e),
    };
    unsafe { copy_result(value.octets(), output, capacity, required) }
}
/// Format six raw TimeOfDay octets as 24 ASCII bytes YYYY-MM-DDTHH:MM:SS.mmmZ, without NUL.
/// Four-octet input returns INVALID_STATE (date unavailable), leaving outputs unchanged.
/// NULL output/zero capacity queries size; BUFFER_TOO_SMALL sets required only.
/// Other refusals preserve both output and required. UTC profile selection implies no clock trust.
/// # Safety
/// Readable raw input and writable output capacity/aligned required, all mutually disjoint and live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_binary_time_format_utc(
    raw: OpenIec61850Bytes,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    let bytes = match unsafe { spans(raw, output, capacity, required) } {
        Ok(b) => b,
        Err(e) => return e,
    };
    let formatted = match MmsBinaryTime::from_octets(bytes).and_then(MmsBinaryTime::to_rfc3339_utc)
    {
        Ok(v) => v,
        Err(e) => return refusal(e),
    };
    unsafe { copy_result(&formatted, output, capacity, required) }
}
/// Encode exact UTC Unix milliseconds as six raw TimeOfDay octets (1984 epoch/day16).
/// No rounding, clamp or wrap. NULL/zero queries size; BUFFER_TOO_SMALL sets required only.
/// Other refusals preserve both output and required.
/// # Safety
/// Writable output capacity and aligned required must be mutually disjoint and live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_binary_time_from_unix_ms_utc(
    unix_ms: u64,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    if let Err(e) = unsafe {
        spans(
            OpenIec61850Bytes {
                data: core::ptr::null(),
                length: 0,
            },
            output,
            capacity,
            required,
        )
    } {
        return e;
    }
    let value = match MmsBinaryTime::from_unix_milliseconds_utc(unix_ms) {
        Ok(v) => v,
        Err(e) => return refusal(e),
    };
    unsafe { copy_result(value.octets(), output, capacity, required) }
}
