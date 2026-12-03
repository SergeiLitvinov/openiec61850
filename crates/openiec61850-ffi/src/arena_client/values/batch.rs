//! Bounded multi-variable admission and atomic application-owned result publication.
use super::{
    BorrowedAccessResult, BorrowedData, BorrowedDataValues, BorrowedMmsClient, BorrowedMmsRequest,
    BorrowedMmsResponseValue, BorrowedReadRequest, BorrowedVariableAccess,
    BorrowedVariableSpecification, BorrowedVariables, BorrowedWriteRequest, CallerDataReference,
    FAILED, FromStr, FunctionalConstraint, Infallible, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaAccessResult, OpenIec61850ArenaValue,
    VariableAccessLimits, WriteResult, c_void, checkpoint, copy_value,
    decode_read_response_borrowed_with_limits, decode_write_response_borrowed_with_limits,
    describe, input, limits, mem, output, ptr, ranges_overlap, slice, state, valid_byte_range,
    value,
};
use openiec61850_mms::variable_access::{AlternateAccessStep, BorrowedAlternateAccess, ObjectName};

const MEMBERS: usize = 16;
mod named;
pub(super) use named::name as object_name;
pub use named::*;

/// One reference and optional primitive AlternateAccess selection in a batch.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaMember {
    /// Readable reference bytes, borrowed only during admission.
    pub reference: *const u8,
    /// Reference byte count.
    pub reference_length: usize,
    /// Two ASCII functional-constraint octets.
    pub fc: [u8; 2],
    /// 0 none, 1 index, 2 nonempty index range, 3 all elements, 4 component,
    /// 5 validated complete AlternateAccess `[5]` TLV (paths/branches).
    pub selection: u32,
    /// Zero-based index or range start.
    pub index: u32,
    /// Range element count.
    pub count: u32,
    /// Component bytes for selection 4; complete AlternateAccess `[5]` TLV for 5;
    /// otherwise NULL/zero.
    pub component: *const u8,
    /// Component byte count.
    pub component_length: usize,
}

/// Required extents for complete batch publication, also returned on capacity refusal.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBatchResult {
    /// Correlated original invocation.
    pub invoke_id: u32,
    /// Number of member descriptors required.
    pub count: usize,
    /// Contiguous application byte storage required.
    pub bytes: usize,
}

pub(super) unsafe fn array<'a, T>(
    arena: *const c_void,
    length: usize,
    p: *const T,
    count: usize,
) -> Option<&'a [T]> {
    let size = mem::size_of::<T>().checked_mul(count)?;
    if p.is_null() || !(p as usize).is_multiple_of(mem::align_of::<T>()) {
        return None;
    }
    unsafe { input(arena, length, p.cast(), size) }?;
    Some(unsafe { slice::from_raw_parts(p, count) })
}

pub(super) unsafe fn selection<'a>(
    arena: *const c_void,
    length: usize,
    m: OpenIec61850ArenaMember,
    bounds: VariableAccessLimits,
) -> Result<Option<BorrowedAlternateAccess<'a>>, ()> {
    if m.selection != 4 && m.selection != 5 && (m.component_length != 0 || !m.component.is_null()) {
        return Err(());
    }
    let step = match m.selection {
        0 => return Ok(None),
        1 => AlternateAccessStep::Index(m.index),
        2 if m.count != 0 && m.index.checked_add(m.count - 1).is_some() => {
            AlternateAccessStep::IndexRange {
                low_index: m.index,
                number_of_elements: m.count,
            }
        }
        3 => AlternateAccessStep::AllElements,
        4 => AlternateAccessStep::Component(
            unsafe { input(arena, length, m.component, m.component_length) }.ok_or(())?,
        ),
        5 if m.component_length <= bounds.data.max_encoded_size => {
            let bytes =
                unsafe { input(arena, length, m.component, m.component_length) }.ok_or(())?;
            return BorrowedAlternateAccess::decode_field(bytes, bounds)
                .map(Some)
                .map_err(|_| ());
        }
        _ => return Err(()),
    };
    let access = BorrowedAlternateAccess::Selection(step);
    access.validate(bounds).map_err(|_| ())?;
    Ok(Some(access))
}

fn functional_constraint(fc: [u8; 2]) -> Option<FunctionalConstraint> {
    core::str::from_utf8(&fc)
        .ok()
        .and_then(|v| FunctionalConstraint::from_str(v).ok())
}

unsafe fn reference<'a>(
    arena: *const c_void,
    length: usize,
    member: OpenIec61850ArenaMember,
    maximum: usize,
) -> Option<&'a str> {
    if member.reference_length > maximum.saturating_mul(2).saturating_add(1) {
        return None;
    }
    unsafe { input(arena, length, member.reference, member.reference_length) }
        .and_then(|b| core::str::from_utf8(b).ok())
}

/// Queue 1..16 reference Reads, optionally selecting an index, range, all elements or component.
/// # Safety
/// Initialized exclusive arena; aligned members and all referenced bytes are readable and
/// disjoint from the entire arena for this call. No input pointers are retained; no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_read_batch(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
) -> i32 {
    unsafe {
        queue_batch(
            arena,
            length,
            invoke_id,
            deadline_ms,
            members,
            count,
            ptr::null(),
        )
    }
}

/// Queue one Write value per member; the peer may apply only some members.
/// # Safety
/// Read-batch requirements apply; aligned values and their bytes are also readable and
/// disjoint from the arena. Remote Write atomicity is not promised.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_write_batch(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
    values: *const OpenIec61850ArenaValue,
) -> i32 {
    if values.is_null() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe {
        queue_batch(
            arena,
            length,
            invoke_id,
            deadline_ms,
            members,
            count,
            values,
        )
    }
}

unsafe fn prepare_variables<'a>(
    arena: *const c_void,
    length: usize,
    members: &[OpenIec61850ArenaMember],
    bounds: VariableAccessLimits,
    scratch: &'a mut [u8],
) -> Result<[BorrowedVariableSpecification<'a>; MEMBERS], i32> {
    let mut vars = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b""),
        alternate_access: None,
    }; MEMBERS];
    let mut scratch = scratch;
    for (i, m) in members.iter().copied().enumerate() {
        let Some(reference) =
            (unsafe { reference(arena, length, m, bounds.max_identifier_length) })
        else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        let Some(fc) = functional_constraint(m.fc) else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        let Some(size) = reference
            .split_once('/')
            .and_then(|(_, p)| p.len().checked_add(3))
        else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        if size > bounds.max_identifier_length {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        if size > scratch.len() {
            return Err(OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        }
        let (item, rest) = scratch.split_at_mut(size);
        scratch = rest;
        let Ok(mapped) =
            CallerDataReference::parse_into(reference, fc, bounds.max_identifier_length, item)
        else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        let Ok(selected) = (unsafe { selection(arena, length, m, bounds) }) else {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        };
        vars[i] = BorrowedVariableSpecification {
            name: mapped.object_name(),
            alternate_access: selected,
        };
    }
    Ok(vars)
}

unsafe fn queue_batch(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline: u64,
    members: *const OpenIec61850ArenaMember,
    count: usize,
    values: *const OpenIec61850ArenaValue,
) -> i32 {
    if count == 0 || count > MEMBERS {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(members) = (unsafe { array(arena, length, members, count) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let values = if values.is_null() {
        None
    } else {
        let Some(v) = (unsafe { array(arena, length, values, count) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        Some(v)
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
    let mut bounds = limits(s);
    bounds.max_items = MEMBERS;
    let vars = match unsafe { prepare_variables(arena, length, members, bounds, s.item) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut data = [BorrowedData::Boolean(false); MEMBERS];
    if let Some(values) = values {
        for (dest, source) in data.iter_mut().zip(values) {
            let Some(v) = (unsafe { value(arena, length, *source, bounds.data) }) else {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            };
            *dest = v;
        }
    }
    let variables =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&vars[..count]));
    let request = if values.is_some() {
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&data[..count]),
        })
    } else {
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables,
        })
    };
    if let BorrowedMmsRequest::Write(write) = request
        && write.validate_selection_shapes(bounds).is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner
        .queue::<Infallible>(id, deadline, request, bounds)
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

fn plan_batch(
    client: &BorrowedMmsClient<'_, '_, '_>,
    bounds: VariableAccessLimits,
) -> Result<
    (
        OpenIec61850ArenaBatchResult,
        [OpenIec61850ArenaAccessResult; MEMBERS],
    ),
    i32,
> {
    let id = client
        .response_invoke_id::<Infallible>()
        .map_err(|_| FAILED)?;
    let payload = client
        .runner()
        .received_payload()
        .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
    let mut meta = OpenIec61850ArenaBatchResult {
        invoke_id: id,
        ..Default::default()
    };
    let mut out = [OpenIec61850ArenaAccessResult::default(); MEMBERS];
    match client.pending_operation(id) {
        Some(MmsOperation::Read { expected_count })
            if expected_count.is_none_or(|count| count <= MEMBERS) =>
        {
            let (_, values) =
                decode_read_response_borrowed_with_limits(payload, bounds).map_err(|_| FAILED)?;
            if expected_count.is_some_and(|count| values.len() != count) {
                return Err(FAILED);
            }
            meta.count = values.len();
            for (r, v) in out.iter_mut().zip(values.iter()) {
                r.invoke_id = id;
                match v {
                    BorrowedAccessResult::Failure(e) => {
                        r.failed = 1;
                        r.access_error = e;
                    }
                    BorrowedAccessResult::Success(v) => {
                        r.value = describe(v, bounds.data).ok_or(FAILED)?;
                        meta.bytes = meta.bytes.checked_add(r.value.length).ok_or(FAILED)?;
                    }
                }
            }
        }
        Some(MmsOperation::Write {
            expected_count: count,
        }) if count <= MEMBERS => {
            let (_, values) =
                decode_write_response_borrowed_with_limits(payload, bounds).map_err(|_| FAILED)?;
            if values.len() != count {
                return Err(FAILED);
            }
            meta.count = count;
            for (r, v) in out.iter_mut().zip(values.iter()) {
                r.invoke_id = id;
                if let WriteResult::Failure(e) = v {
                    r.failed = 1;
                    r.access_error = e;
                }
            }
        }
        _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
    }
    Ok((meta, out))
}

/// Publish a complete correlated batch into application memory. Capacity refusal changes
/// only required extents in `out`; members, bytes, invocation and retained PDU stay intact.
/// # Safety
/// Initialized exclusive arena. All writable extents are valid, aligned where required,
/// mutually disjoint and disjoint from the arena. Zero capacities permit NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_batch(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    results: *mut OpenIec61850ArenaAccessResult,
    result_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaBatchResult,
) -> i32 {
    let Some(result_bytes) =
        result_capacity.checked_mul(mem::size_of::<OpenIec61850ArenaAccessResult>())
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let meta_size = mem::size_of::<OpenIec61850ArenaBatchResult>();
    if !output(arena, length, out)
        || !valid_byte_range(bytes, byte_capacity)
        || !valid_byte_range(results.cast(), result_bytes)
        || (result_capacity != 0
            && !(results as usize).is_multiple_of(mem::align_of::<OpenIec61850ArenaAccessResult>()))
        || ranges_overlap(arena.cast(), length, results.cast(), result_bytes)
        || ranges_overlap(arena.cast(), length, bytes, byte_capacity)
        || ranges_overlap(results.cast(), result_bytes, bytes, byte_capacity)
        || ranges_overlap(out.cast(), meta_size, bytes, byte_capacity)
        || ranges_overlap(out.cast(), meta_size, results.cast(), result_bytes)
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
    let mut bounds = limits(s);
    bounds.max_items = MEMBERS;
    let (meta, mut planned) = match plan_batch(&s.runner, bounds) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if meta.count > result_capacity || meta.bytes > byte_capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            variables: bounds,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    if let BorrowedMmsResponseValue::Read(values) = response.value {
        let mut offset = 0;
        for (r, v) in planned.iter_mut().zip(values.iter()) {
            if let BorrowedAccessResult::Success(v) = v {
                let n = r.value.length;
                let dest = if n == 0 {
                    &mut []
                } else {
                    unsafe { slice::from_raw_parts_mut(bytes.add(offset), n) }
                };
                if copy_value(v, bounds.data, dest).is_err() {
                    s.terminal = FAILED;
                    return FAILED;
                }
                if n != 0 {
                    r.value.bytes = unsafe { bytes.add(offset) };
                }
                offset += n;
            }
        }
    }
    unsafe {
        if meta.count != 0 {
            ptr::copy_nonoverlapping(planned.as_ptr(), results, meta.count);
        }
        out.write(meta);
    }
    s.awaiting_data = false;
    0
}
