//! Explicit-scope named-list Read/Write over the original typed request registry.
use super::{
    BorrowedData, BorrowedDataValues, BorrowedMmsRequest, BorrowedReadRequest,
    BorrowedVariableAccess, BorrowedWriteRequest, Infallible, MEMBERS,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, ObjectName,
    OpenIec61850ArenaValue, array, c_void, input, limits, ptr, state, value,
};
use openiec61850_mms::variable_access::encode_object_name_into;
mod management;
pub use management::*;
mod discovery;
pub use discovery::*;
mod attributes;
pub use attributes::*;

/// Explicit MMS list identity; no scope inference or cross-association list cache.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaListName {
    /// 1 VMD, 2 domain, 3 association scope.
    pub scope: u32,
    /// Domain identifier for scope 2; otherwise NULL/zero.
    pub domain: *const u8,
    /// Domain octets.
    pub domain_length: usize,
    /// List identifier, borrowed only during queue admission.
    pub item: *const u8,
    /// List identifier octets.
    pub item_length: usize,
}

pub(in crate::arena_client::values) unsafe fn name<'a>(
    arena: *const c_void,
    length: usize,
    name: OpenIec61850ArenaListName,
    maximum: usize,
) -> Option<ObjectName<'a>> {
    if name.item_length > maximum || name.domain_length > maximum {
        return None;
    }
    let item = unsafe { input(arena, length, name.item, name.item_length) }?;
    if name.scope != 2 && (name.domain_length != 0 || !name.domain.is_null()) {
        return None;
    }
    match name.scope {
        1 => Some(ObjectName::VmdSpecific(item)),
        2 => Some(ObjectName::DomainSpecific {
            domain_id: unsafe { input(arena, length, name.domain, name.domain_length) }?,
            item_id: item,
        }),
        3 => Some(ObjectName::AssociationSpecific(item)),
        _ => None,
    }
}

/// Read a named list, returning its complete current response through take_batch.
/// The name supplies no member count; at most 16 response members are accepted. No
/// prior directory snapshot or remote list membership is inferred or verified.
/// # Safety
/// Initialized exclusive arena; name byte extents are readable and disjoint from the
/// region during this call. Inputs are encoded synchronously; no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_read_named(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    name: OpenIec61850ArenaListName,
) -> i32 {
    unsafe { queue_named(arena, length, invoke_id, deadline_ms, name, ptr::null(), 0) }
}

/// Write 1..16 ordered values to a named list, returning exactly that many outcomes.
/// A partial remote Write or changed list membership is possible; no replay is performed.
/// # Safety
/// Named-Read requirements apply. Aligned value descriptors and their byte extents are
/// readable and disjoint from the arena. The application owns the remote list contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_write_named(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    name: OpenIec61850ArenaListName,
    values: *const OpenIec61850ArenaValue,
    count: usize,
) -> i32 {
    if values.is_null() || count == 0 || count > MEMBERS {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    unsafe { queue_named(arena, length, invoke_id, deadline_ms, name, values, count) }
}

unsafe fn queue_named(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline: u64,
    list: OpenIec61850ArenaListName,
    values: *const OpenIec61850ArenaValue,
    count: usize,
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
    if deadline > s.deadline || (s.have_clock && deadline <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut bounds = limits(s);
    bounds.max_items = MEMBERS;
    let Some(name) = (unsafe { name(arena, length, list, bounds.max_identifier_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if encode_object_name_into(name, bounds, s.item).is_err() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let variables = BorrowedVariableAccess::VariableListName(name);
    let mut data = [BorrowedData::Boolean(false); MEMBERS];
    let request = if values.is_null() {
        BorrowedMmsRequest::Read(BorrowedReadRequest {
            specification_with_result: false,
            variables,
        })
    } else {
        let Some(values) = (unsafe { array(arena, length, values, count) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        for (dest, source) in data.iter_mut().zip(values) {
            let Some(v) = (unsafe { value(arena, length, *source, bounds.data) }) else {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            };
            *dest = v;
        }
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables,
            values: BorrowedDataValues::from_slice(&data[..count]),
        })
    };
    if s.runner
        .queue::<Infallible>(id, deadline, request, bounds)
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
