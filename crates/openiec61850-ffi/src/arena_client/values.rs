//! Typed reference Read/Write binding over the same arena association and shared Data engine.
mod batch;
mod control;
mod files;
mod journal;
mod lcb;
mod rcb;
mod reports;
mod settings;
mod text;
use super::{
    ArenaState, BitString, BorrowedMmsClient, BorrowedMmsRequest, BorrowedMmsResponseValue, FAILED,
    Infallible, MmsOperation, MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, c_void, checkpoint,
    mem, output, ptr, ranges_overlap, slice, state, valid_byte_range,
};
pub use batch::*;
pub use control::*;
use core::str::FromStr;
pub use files::*;
pub use journal::*;
pub use lcb::*;
use openiec61850_mms::{
    data::{
        BorrowedData, BorrowedDataValues, DataLimits, decode_data_borrowed_with_limits,
        encode_data_into_with_limits, encoded_data_size,
    },
    data_reference::{CallerDataReference, FunctionalConstraint},
    variable_access::{
        BorrowedAccessResult, BorrowedReadRequest, BorrowedVariableAccess,
        BorrowedVariableSpecification, BorrowedVariables, BorrowedWriteRequest,
        VariableAccessLimits, WriteResult, decode_read_response_borrowed_with_limits,
        decode_write_response_borrowed_with_limits,
    },
};
pub use rcb::*;
pub use reports::*;
pub use settings::*;

/// Caller-owned Data descriptor; no handle allocation or retained input pointers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaValue {
    /// MMS Data kind: 1 array, 2 structure, 3 boolean, 4 bit string, 5 integer,
    /// 6 unsigned, 7 floating wire contents, 9 octets, 10 VisibleString,
    /// 11 GeneralizedTime, 12 binary time, 13 BCD, 14 boolean array,
    /// 15 OID, 16 MMSString, 17 UTC time. Other kinds are invalid.
    pub kind: u32,
    /// Unused bits for kinds 4/14; zero for other kinds.
    pub auxiliary: u32,
    /// Integer/BCD value; zero for other kinds.
    pub signed_value: i64,
    /// Unsigned/boolean (0/1) value; zero for other kinds.
    pub unsigned_value: u64,
    /// Input bytes or copied output bytes. Kinds 1/2/15 use a complete Data TLV;
    /// other byte kinds use contents (bit strings omit the unused-bits octet).
    /// Scalar kinds use NULL. No result points into the arena.
    pub bytes: *const u8,
    /// Byte extent; zero for scalars. Incoming descriptor storage is borrowed only during queueing.
    pub length: usize,
}
impl Default for OpenIec61850ArenaValue {
    fn default() -> Self {
        Self {
            kind: 0,
            auxiliary: 0,
            signed_value: 0,
            unsigned_value: 0,
            bytes: ptr::null(),
            length: 0,
        }
    }
}
/// One complete Read/Write outcome; peer negative PDUs use the existing negative getter.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaAccessResult {
    /// Original correlated request ID.
    pub invoke_id: u32,
    /// 0 success, 1 DataAccessError. Write success has an empty value descriptor.
    pub failed: u32,
    /// Exact signed DataAccessError when failed=1; zero on success.
    pub access_error: i64,
    /// Read value and required byte size; zeroed for failure/Write.
    pub value: OpenIec61850ArenaValue,
}
fn limits(s: &ArenaState) -> VariableAccessLimits {
    VariableAccessLimits {
        max_items: 1,
        data: DataLimits {
            max_encoded_size: s.maximum_pdu,
            max_value_octets: s.maximum_pdu,
            ..DataLimits::default()
        },
        ..VariableAccessLimits::default()
    }
}
// SAFETY: caller provides readable input extents; range/arena overlap precede every borrow.
unsafe fn input<'a>(
    arena: *const c_void,
    length: usize,
    p: *const u8,
    n: usize,
) -> Option<&'a [u8]> {
    if !valid_byte_range(p, n) || ranges_overlap(arena.cast(), length, p, n) {
        return None;
    }
    if n == 0 {
        Some(&[])
    } else {
        Some(unsafe { slice::from_raw_parts(p, n) })
    }
}
unsafe fn value<'a>(
    arena: *const c_void,
    length: usize,
    v: OpenIec61850ArenaValue,
    limits: DataLimits,
) -> Option<BorrowedData<'a>> {
    if v.length > limits.max_value_octets || (v.kind != 4 && v.kind != 14 && v.auxiliary != 0) {
        return None;
    }
    let bytes = unsafe { input(arena, length, v.bytes, v.length) }?;
    let result = match v.kind {
        1 | 2 | 15 => {
            let parsed = decode_data_borrowed_with_limits(bytes, limits).ok()?;
            if !matches!(
                (v.kind, parsed),
                (1, BorrowedData::Array(_))
                    | (2, BorrowedData::Structure(_))
                    | (15, BorrowedData::ObjectIdentifier(_))
            ) {
                return None;
            }
            parsed
        }
        3 if v.unsigned_value <= 1 && bytes.is_empty() => {
            BorrowedData::Boolean(v.unsigned_value != 0)
        }
        5 if bytes.is_empty() => BorrowedData::Integer(v.signed_value),
        6 if bytes.is_empty() => BorrowedData::Unsigned(v.unsigned_value),
        13 if bytes.is_empty() => BorrowedData::Bcd(v.signed_value),
        4 | 14 => {
            let bits = BitString {
                unused_bits: u8::try_from(v.auxiliary).ok()?,
                bytes,
            };
            if v.kind == 4 {
                BorrowedData::BitString(bits)
            } else {
                BorrowedData::BooleanArray(bits)
            }
        }
        7 => BorrowedData::FloatingPoint(bytes),
        9 => BorrowedData::OctetString(bytes),
        10 => BorrowedData::VisibleString(bytes),
        11 => BorrowedData::GeneralizedTime(bytes),
        12 => BorrowedData::BinaryTime(bytes),
        16 => BorrowedData::MmsString(bytes),
        17 => BorrowedData::UtcTime(bytes),
        _ => return None,
    };
    encoded_data_size(result, limits).ok()?;
    Some(result)
}
fn describe(v: BorrowedData<'_>, limits: DataLimits) -> Option<OpenIec61850ArenaValue> {
    let mut out = OpenIec61850ArenaValue::default();
    match v {
        BorrowedData::Array(_) => {
            out.kind = 1;
            out.length = encoded_data_size(v, limits).ok()?;
        }
        BorrowedData::Structure(_) => {
            out.kind = 2;
            out.length = encoded_data_size(v, limits).ok()?;
        }
        BorrowedData::ObjectIdentifier(_) => {
            out.kind = 15;
            out.length = encoded_data_size(v, limits).ok()?;
        }
        BorrowedData::Boolean(b) => {
            out.kind = 3;
            out.unsigned_value = u64::from(b);
        }
        BorrowedData::Integer(n) => {
            out.kind = 5;
            out.signed_value = n;
        }
        BorrowedData::Unsigned(n) => {
            out.kind = 6;
            out.unsigned_value = n;
        }
        BorrowedData::Bcd(n) => {
            out.kind = 13;
            out.signed_value = n;
        }
        BorrowedData::BitString(b) | BorrowedData::BooleanArray(b) => {
            out.kind = if matches!(v, BorrowedData::BitString(_)) {
                4
            } else {
                14
            };
            out.auxiliary = u32::from(b.unused_bits);
            out.length = b.bytes.len();
        }
        BorrowedData::FloatingPoint(b) => {
            out.kind = 7;
            out.length = b.len();
        }
        BorrowedData::OctetString(b) => {
            out.kind = 9;
            out.length = b.len();
        }
        BorrowedData::VisibleString(b) => {
            out.kind = 10;
            out.length = b.len();
        }
        BorrowedData::GeneralizedTime(b) => {
            out.kind = 11;
            out.length = b.len();
        }
        BorrowedData::BinaryTime(b) => {
            out.kind = 12;
            out.length = b.len();
        }
        BorrowedData::MmsString(b) => {
            out.kind = 16;
            out.length = b.len();
        }
        BorrowedData::UtcTime(b) => {
            out.kind = 17;
            out.length = b.len();
        }
    }
    Some(out)
}
fn copy_value(v: BorrowedData<'_>, limits: DataLimits, out: &mut [u8]) -> Result<(), ()> {
    let bytes = match v {
        BorrowedData::Array(_) | BorrowedData::Structure(_) | BorrowedData::ObjectIdentifier(_) => {
            encode_data_into_with_limits(v, limits, out).map_err(|_| ())?;
            return Ok(());
        }
        BorrowedData::BitString(b) | BorrowedData::BooleanArray(b) => b.bytes,
        BorrowedData::FloatingPoint(b)
        | BorrowedData::OctetString(b)
        | BorrowedData::VisibleString(b)
        | BorrowedData::GeneralizedTime(b)
        | BorrowedData::BinaryTime(b)
        | BorrowedData::MmsString(b)
        | BorrowedData::UtcTime(b) => b,
        _ => return Ok(()),
    };
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}
/// Queue one reference Read with separate two-octet FC and explicit original invoke ID.
/// # Safety
/// Initialized exclusive arena; reference/FC are readable, disjoint from the region and
/// valid for the call. No borrowed application pointer is retained and no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_read(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    reference: *const u8,
    reference_length: usize,
    fc: *const u8,
) -> i32 {
    unsafe {
        queue(
            arena,
            length,
            invoke_id,
            deadline_ms,
            (reference, reference_length, fc),
            None,
        )
    }
}
/// Queue one typed reference Write; remote outcome may be uncertain after local stop.
/// # Safety
/// Initialized exclusive arena; reference/FC/value byte extents are readable and disjoint
/// from the entire region for this call. No pointer is retained and no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_write(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    reference: *const u8,
    reference_length: usize,
    fc: *const u8,
    data: OpenIec61850ArenaValue,
) -> i32 {
    unsafe {
        queue(
            arena,
            length,
            invoke_id,
            deadline_ms,
            (reference, reference_length, fc),
            Some(data),
        )
    }
}
unsafe fn queue(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline: u64,
    reference: (*const u8, usize, *const u8),
    data: Option<OpenIec61850ArenaValue>,
) -> i32 {
    let (reference, reference_length, fc) = reference;
    let max_identifier = VariableAccessLimits::default().max_identifier_length;
    if reference_length > max_identifier.saturating_mul(2).saturating_add(1) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(reference) = (unsafe { input(arena, length, reference, reference_length) })
        .and_then(|b| core::str::from_utf8(b).ok())
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(fc) = (unsafe { input(arena, length, fc, 2) })
        .and_then(|b| core::str::from_utf8(b).ok())
        .and_then(|s| FunctionalConstraint::from_str(s).ok())
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.terminal != 0 {
        return s.terminal;
    }
    if deadline > s.deadline || (s.have_clock && deadline <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let limits = limits(s);
    let v = if let Some(v) = data {
        let Some(v) = (unsafe { value(arena, length, v, limits.data) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        Some(v)
    } else {
        None
    };
    let Ok(mapped) =
        CallerDataReference::parse_into(reference, fc, limits.max_identifier_length, s.item)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let variables = [BorrowedVariableSpecification {
        name: mapped.object_name(),
        alternate_access: None,
    }];
    let variables =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables));
    let values = [v.unwrap_or(BorrowedData::Boolean(false))];
    let request = if v.is_some() {
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&values),
        })
    } else {
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables,
        })
    };
    if s.runner
        .queue::<Infallible>(id, deadline, request, limits)
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
fn plan_access(
    client: &BorrowedMmsClient<'_, '_, '_>,
    limits: VariableAccessLimits,
) -> Result<OpenIec61850ArenaAccessResult, i32> {
    let Some(payload) = client.runner().received_payload() else {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    };
    let Ok(id) = client.response_invoke_id::<Infallible>() else {
        return Err(FAILED);
    };
    let mut result = OpenIec61850ArenaAccessResult {
        invoke_id: id,
        ..Default::default()
    };
    match client.pending_operation(id) {
        Some(MmsOperation::Read {
            expected_count: Some(1),
        }) => {
            let Ok((_, values)) = decode_read_response_borrowed_with_limits(payload, limits) else {
                return Err(FAILED);
            };
            if values.len() != 1 {
                return Err(FAILED);
            }
            match values.iter().next() {
                Some(BorrowedAccessResult::Failure(e)) => {
                    result.failed = 1;
                    result.access_error = e;
                }
                Some(BorrowedAccessResult::Success(v)) => {
                    let Some(v) = describe(v, limits.data) else {
                        return Err(FAILED);
                    };
                    result.value = v;
                }
                None => return Err(FAILED),
            }
        }
        Some(MmsOperation::Write { expected_count: 1 }) => {
            let Ok((_, values)) = decode_write_response_borrowed_with_limits(payload, limits)
            else {
                return Err(FAILED);
            };
            if values.len() != 1 {
                return Err(FAILED);
            }
            if let Some(WriteResult::Failure(e)) = values.iter().next() {
                result.failed = 1;
                result.access_error = e;
            }
        }
        _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
    }
    Ok(result)
}
/// Accept one complete Read or Write result, retaining it on output capacity refusal.
/// Metadata reports required byte size; byte output and original invocation stay unchanged
/// on refusal. Successful results never borrow arena storage. Peer Error/Reject uses take_negative.
/// # Safety
/// Initialized exclusive arena. Writable metadata/byte extents are aligned as needed,
/// mutually disjoint and disjoint from the entire region. Byte capacity may be zero/NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_access(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaAccessResult,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            bytes,
            capacity,
            out.cast(),
            mem::size_of::<OpenIec61850ArenaAccessResult>(),
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || (s.rcb.is_some() || s.lcb.is_some())
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let limits = limits(s);
    let mut result = match plan_access(&s.runner, limits) {
        Ok(result) => result,
        Err(error) => return error,
    };
    if result.value.length > capacity {
        unsafe {
            out.write(result);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let response_limits = MmsResponseLimits {
        variables: limits,
        ..MmsResponseLimits::default()
    };
    let Ok(response) = s
        .runner
        .accept_response::<Infallible>(now_ms, response_limits)
    else {
        return FAILED;
    };
    if let BorrowedMmsResponseValue::Read(values) = response.value
        && let Some(BorrowedAccessResult::Success(v)) = values.iter().next()
    {
        let output = if result.value.length == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(bytes, result.value.length) }
        };
        if copy_value(v, limits.data, output).is_err() {
            s.terminal = FAILED;
            return FAILED;
        }
        if result.value.length != 0 {
            result.value.bytes = bytes;
        }
    }
    s.awaiting_data = false;
    unsafe {
        out.write(result);
    }
    0
}
