//! Explicit GetNameList pages over the existing typed client; application owns whole scans.
pub(super) mod scan;
use super::super::{
    BorrowedMmsRequest, BorrowedMmsResponseValue, FAILED, Infallible, MmsOperation,
    MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, c_void, checkpoint, input, limits, mem, output, ptr,
    ranges_overlap, state, valid_byte_range,
};
use openiec61850_mms::services::{
    GetNameListRequest, NameListLimits, ObjectClass, ObjectScope,
    decode_get_name_list_response_borrowed_with_limits, encode_get_name_list_request_into,
};
pub use scan::*;

/// One explicitly scoped GetNameList request; markers are opaque identifier octets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaNameQuery {
    /// MMS class 0..13: variable, scattered access, variable list, type, semaphore,
    /// event condition/action/enrollment, journal, domain, program invocation,
    /// operator station, data exchange, access control list.
    pub object_class: u32,
    /// 1 VMD, 2 domain, 3 association scope.
    pub scope: u32,
    /// Domain identifier for scope 2, otherwise NULL/zero.
    pub domain: *const u8,
    /// Domain octet count.
    pub domain_length: usize,
    /// 0 absent, 1 present continuation. No marker ordering is inferred.
    pub has_continue_after: u32,
    /// Marker bytes, otherwise NULL/zero. Inputs are borrowed only during queueing.
    pub continue_after: *const u8,
    /// Marker octet count.
    pub continue_after_length: usize,
}

/// One identifier copied into application memory.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaIdentifier {
    /// Input bytes are borrowed only during queueing; accepted identifier outputs point
    /// only into the supplied application byte buffer.
    pub bytes: *const u8,
    /// Identifier octet count.
    pub length: usize,
}

/// Complete page identity, continuation flag and required extents.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaNamePage {
    /// Original correlated request.
    pub invoke_id: u32,
    /// Peer more-follows flag, 0/1; omitted wire flag defaults to 1.
    pub more_follows: u32,
    /// Required identifier descriptors, bounded by the shared NameListLimits default.
    pub count: usize,
    /// Required concatenated identifier bytes.
    pub bytes: usize,
}

fn object_class(n: u32) -> Option<ObjectClass> {
    Some(match n {
        0 => ObjectClass::NamedVariable,
        1 => ObjectClass::ScatteredAccess,
        2 => ObjectClass::NamedVariableList,
        3 => ObjectClass::NamedType,
        4 => ObjectClass::Semaphore,
        5 => ObjectClass::EventCondition,
        6 => ObjectClass::EventAction,
        7 => ObjectClass::EventEnrollment,
        8 => ObjectClass::Journal,
        9 => ObjectClass::Domain,
        10 => ObjectClass::ProgramInvocation,
        11 => ObjectClass::OperatorStation,
        12 => ObjectClass::DataExchange,
        13 => ObjectClass::AccessControlList,
        _ => return None,
    })
}

pub(super) unsafe fn query<'a>(
    arena: *const c_void,
    length: usize,
    q: OpenIec61850ArenaNameQuery,
    maximum: usize,
) -> Option<GetNameListRequest<'a>> {
    if q.domain_length > maximum || q.continue_after_length > maximum {
        return None;
    }
    if q.scope != 2 && (q.domain_length != 0 || !q.domain.is_null()) {
        return None;
    }
    let object_scope = match q.scope {
        1 => ObjectScope::VmdSpecific,
        2 => {
            ObjectScope::DomainSpecific(unsafe { input(arena, length, q.domain, q.domain_length) }?)
        }
        3 => ObjectScope::AssociationSpecific,
        _ => return None,
    };
    let continue_after = match q.has_continue_after {
        0 if q.continue_after.is_null() && q.continue_after_length == 0 => None,
        1 => Some(unsafe { input(arena, length, q.continue_after, q.continue_after_length) }?),
        _ => return None,
    };
    Some(GetNameListRequest {
        object_class: object_class(q.object_class)?,
        object_scope,
        continue_after,
    })
}

/// Queue one GetNameList page. Preserve query class/scope/domain and pass an explicit
/// last identifier for continuation; application owns page/cycle/total budgets and snapshot policy.
/// # Safety
/// Initialized exclusive arena; query byte extents are readable and disjoint from the
/// region during this call. Input encoding is synchronous and no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_get_names(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    q: OpenIec61850ArenaNameQuery,
) -> i32 {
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
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.names.is_some() || s.models.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = limits(s);
    let Some(request) = (unsafe { query(arena, length, q, bounds.max_identifier_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if encode_get_name_list_request_into(invoke_id, request, s.item).is_err() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            deadline_ms,
            BorrowedMmsRequest::GetNameList(request),
            bounds,
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

fn valid_outputs(
    arena: *const c_void,
    length: usize,
    names: *mut OpenIec61850ArenaIdentifier,
    count: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaNamePage,
) -> bool {
    let Some(n) = count.checked_mul(mem::size_of::<OpenIec61850ArenaIdentifier>()) else {
        return false;
    };
    output(arena, length, out)
        && valid_byte_range(names.cast(), n)
        && valid_byte_range(bytes, capacity)
        && (count == 0
            || (names as usize).is_multiple_of(mem::align_of::<OpenIec61850ArenaIdentifier>()))
        && !ranges_overlap(arena.cast(), length, names.cast(), n)
        && !ranges_overlap(arena.cast(), length, bytes, capacity)
        && !ranges_overlap(names.cast(), n, bytes, capacity)
        && !ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaNamePage>(),
            names.cast(),
            n,
        )
        && !ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaNamePage>(),
            bytes,
            capacity,
        )
}

/// Copy one complete correlated name page. Capacity refusal changes only required
/// metadata; identifier/byte buffers, original invocation and retained page stay intact.
/// This accepts a page, not a whole scan or atomic remote snapshot; peer negatives use take_negative.
/// # Safety
/// Initialized exclusive arena. Writable output extents are aligned as required,
/// mutually disjoint and disjoint from the arena. Zero capacities permit NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_names(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    names: *mut OpenIec61850ArenaIdentifier,
    count_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaNamePage,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        names,
        count_capacity,
        bytes,
        byte_capacity,
        out,
    ) {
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
    if s.names.is_some() || s.models.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(id) = s.runner.response_invoke_id::<Infallible>() else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::GetNameList) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = NameListLimits {
        max_identifier_length: limits(s).max_identifier_length,
        ..NameListLimits::default()
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((_, page)) = decode_get_name_list_response_borrowed_with_limits(payload, bounds) else {
        return FAILED;
    };
    let mut meta = OpenIec61850ArenaNamePage {
        invoke_id: id,
        more_follows: u32::from(page.more_follows),
        count: page.identifiers.len(),
        bytes: 0,
    };
    for name in page.identifiers.iter() {
        let Some(total) = meta.bytes.checked_add(name.len()) else {
            return FAILED;
        };
        meta.bytes = total;
    }
    if meta.count > count_capacity || meta.bytes > byte_capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            names: bounds,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::GetNameList(page) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    let mut offset = 0;
    for (index, name) in page.identifiers.iter().enumerate() {
        let dest = unsafe { bytes.add(offset) };
        unsafe {
            ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
            names.add(index).write(OpenIec61850ArenaIdentifier {
                bytes: dest,
                length: name.len(),
            });
        }
        offset += name.len();
    }
    s.awaiting_data = false;
    unsafe {
        out.write(meta);
    }
    0
}
