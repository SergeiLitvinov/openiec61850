//! Typed named-list lifecycle with atomic copied attributes and explicit single-list deletion.
use super::super::{
    BorrowedMmsRequest, BorrowedMmsResponseValue, BorrowedVariableSpecification, BorrowedVariables,
    FAILED, Infallible, MEMBERS, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, ObjectName, OpenIec61850ArenaMember, VariableAccessLimits,
    array, c_void, checkpoint, input, limits, mem, output, prepare_variables, ptr, ranges_overlap,
    slice, state, valid_byte_range,
};
use super::{OpenIec61850ArenaListName, name};
use openiec61850_mms::variable_access::{
    BorrowedDeleteNamedVariableListRequest, BorrowedNamedVariableList,
    BorrowedNamedVariableListAttributes, BorrowedObjectNames, DeleteScope,
    decode_define_named_variable_list_response, decode_delete_named_variable_list_response,
    decode_get_named_variable_list_attributes_response_borrowed, encode_object_name_into,
};

/// Correlated successful Define or Delete outcome. Peer negatives use take_negative.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaListStatus {
    /// Original invocation.
    pub invoke_id: u32,
    /// 1 defined, 2 deleted.
    pub kind: u32,
    /// Exact peer counter for Delete; zero for Define.
    pub matched: u32,
    /// Exact peer counter for Delete; zero for Define.
    pub deleted: u32,
}

/// One copied MMS variable name and optional complete AlternateAccess field.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaListVariable {
    /// Exact MMS name; all byte pointers refer to the supplied output buffer.
    pub name: OpenIec61850ArenaListName,
    /// Complete AlternateAccess TLV, or NULL when absent.
    pub alternate_access: *const u8,
    /// Selection TLV byte count.
    pub alternate_access_length: usize,
}
const EMPTY: OpenIec61850ArenaListVariable = OpenIec61850ArenaListVariable {
    name: OpenIec61850ArenaListName {
        scope: 0,
        domain: ptr::null(),
        domain_length: 0,
        item: ptr::null(),
        item_length: 0,
    },
    alternate_access: ptr::null(),
    alternate_access_length: 0,
};

/// Complete named-list attribute publication requirements and identity.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaListAttributes {
    /// Original invocation.
    pub invoke_id: u32,
    /// Peer deletable flag, 0/1.
    pub deletable: u32,
    /// Required variable descriptors.
    pub count: usize,
    /// Required combined name/selection byte storage.
    pub bytes: usize,
}

/// Explicit Delete scope and names; wider scopes must be selected deliberately.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaListDeleteQuery {
    /// 0 specific names, 1 association lists, 2 domain lists, 3 VMD lists.
    pub scope: u32,
    /// 1..16 explicit names for scope 0; otherwise NULL/zero.
    pub names: *const OpenIec61850ArenaListName,
    /// Explicit name count.
    pub count: usize,
    /// Domain bytes for scope 2; otherwise NULL/zero.
    pub domain: *const u8,
    /// Domain octet count.
    pub domain_length: usize,
}

/// Delete explicit names or an explicitly selected wider scope. Results use take_list_status.
/// Remote completion can be uncertain after local stop; no replay or reconciliation is automatic.
/// # Safety
/// Initialized exclusive arena; aligned names and byte extents are readable and disjoint
/// from the entire region during synchronous admission. No input pointer is retained; no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_delete_lists(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    q: OpenIec61850ArenaListDeleteQuery,
) -> i32 {
    let scope = match q.scope {
        0 => DeleteScope::Specific,
        1 => DeleteScope::Association,
        2 => DeleteScope::Domain,
        3 => DeleteScope::Vmd,
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    if (q.scope == 0 && (q.count == 0 || q.count > MEMBERS))
        || (q.scope != 0 && (q.count != 0 || !q.names.is_null()))
        || (q.scope != 2 && (q.domain_length != 0 || !q.domain.is_null()))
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
    if s.terminal != 0 {
        return s.terminal;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let mut bounds = limits(s);
    bounds.max_items = MEMBERS;
    if q.domain_length > bounds.max_identifier_length {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let domain = if q.scope == 2 {
        let Some(bytes) = (unsafe { input(arena, length, q.domain, q.domain_length) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        Some(bytes)
    } else {
        None
    };
    let mut names = [ObjectName::VmdSpecific(b""); MEMBERS];
    if q.scope == 0 {
        let Some(source) = (unsafe { array(arena, length, q.names, q.count) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        for (dest, src) in names.iter_mut().zip(source) {
            let Some(value) = (unsafe { name(arena, length, *src, bounds.max_identifier_length) })
            else {
                return OPENIEC61850_STATUS_INVALID_ARGUMENT;
            };
            *dest = value;
        }
    }
    let request = BorrowedDeleteNamedVariableListRequest {
        scope,
        names: BorrowedObjectNames::from_slice(&names[..q.count]),
        domain,
    };
    if openiec61850_mms::variable_access::encode_delete_named_variable_list_request_into(
        invoke_id, request, bounds, s.item,
    )
    .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            deadline_ms,
            BorrowedMmsRequest::DeleteNamedVariableList(request),
            bounds,
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

/// Define one explicit named list from 1..16 reference/FC/selection members.
/// # Safety
/// Initialized exclusive arena; aligned descriptors and all input byte extents are
/// readable and disjoint from the arena during this call. Inputs are not retained; no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_define_named(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    list: OpenIec61850ArenaListName,
    members: *const OpenIec61850ArenaMember,
    count: usize,
) -> i32 {
    if count == 0 || count > MEMBERS {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(members) = (unsafe { array(arena, length, members, count) }) else {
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
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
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
    let vars = match unsafe { prepare_variables(arena, length, members, bounds, s.item) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let request = BorrowedMmsRequest::DefineNamedVariableList(BorrowedNamedVariableList {
        name,
        variables: BorrowedVariables::from_slice(&vars[..count]),
    });
    if s.runner
        .queue::<Infallible>(invoke_id, deadline_ms, request, bounds)
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

/// Request complete attributes of one explicitly scoped list.
/// # Safety
/// Initialized exclusive arena; name byte extents are readable and disjoint from the
/// region during admission. No pointer is retained and no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_get_named_attributes(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    list: OpenIec61850ArenaListName,
) -> i32 {
    unsafe { queue_management(arena, length, invoke_id, deadline_ms, list, false) }
}

/// Delete exactly one explicitly named list; no domain/all-list deletion or replay.
/// # Safety
/// The get-attributes memory contract applies. Remote completion can be uncertain after
/// a local stop; the application owns reconciliation before another deletion.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_delete_named(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    list: OpenIec61850ArenaListName,
) -> i32 {
    unsafe { queue_management(arena, length, invoke_id, deadline_ms, list, true) }
}

unsafe fn queue_management(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline: u64,
    list: OpenIec61850ArenaListName,
    delete: bool,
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
    let names = [name];
    let request = if delete {
        BorrowedMmsRequest::DeleteNamedVariableList(BorrowedDeleteNamedVariableListRequest {
            scope: DeleteScope::Specific,
            names: BorrowedObjectNames::from_slice(&names),
            domain: None,
        })
    } else {
        BorrowedMmsRequest::GetNamedVariableListAttributes(name)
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

/// Accept one correlated successful Define/Delete result; negative PDUs use take_negative.
/// # Safety
/// Initialized exclusive arena; aligned writable output is disjoint from the entire arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_list_status(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaListStatus,
) -> i32 {
    if !output(arena, length, out) {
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
    let Ok(id) = s.runner.response_invoke_id::<Infallible>() else {
        return FAILED;
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut result = OpenIec61850ArenaListStatus {
        invoke_id: id,
        ..Default::default()
    };
    match s.runner.pending_operation(id) {
        Some(MmsOperation::DefineNamedVariableList) => {
            if decode_define_named_variable_list_response(payload).is_err() {
                return FAILED;
            }
            result.kind = 1;
        }
        Some(MmsOperation::DeleteNamedVariableList) => {
            let Ok((_, counters)) = decode_delete_named_variable_list_response(payload) else {
                return FAILED;
            };
            result.kind = 2;
            result.matched = counters.number_matched;
            result.deleted = counters.number_deleted;
        }
        _ => return OPENIEC61850_STATUS_INVALID_STATE,
    }
    if s.runner
        .accept_response::<Infallible>(now_ms, MmsResponseLimits::default())
        .is_err()
    {
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(result);
    }
    0
}

fn plan_attributes(
    id: u32,
    attrs: BorrowedNamedVariableListAttributes<'_>,
    bounds: VariableAccessLimits,
) -> Result<
    (
        OpenIec61850ArenaListAttributes,
        [OpenIec61850ArenaListVariable; MEMBERS],
    ),
    i32,
> {
    if attrs.variables.len() > MEMBERS {
        return Err(FAILED);
    }
    let mut meta = OpenIec61850ArenaListAttributes {
        invoke_id: id,
        deletable: u32::from(attrs.deletable),
        count: attrs.variables.len(),
        bytes: 0,
    };
    let mut vars = [EMPTY; MEMBERS];
    for (out, v) in vars.iter_mut().zip(attrs.variables.iter()) {
        match v.name {
            ObjectName::VmdSpecific(item) => {
                out.name.scope = 1;
                out.name.item_length = item.len();
            }
            ObjectName::DomainSpecific { domain_id, item_id } => {
                out.name.scope = 2;
                out.name.domain_length = domain_id.len();
                out.name.item_length = item_id.len();
            }
            ObjectName::AssociationSpecific(item) => {
                out.name.scope = 3;
                out.name.item_length = item.len();
            }
        }
        if let Some(access) = v.alternate_access {
            out.alternate_access_length = access.encoded_field_size(bounds).map_err(|_| FAILED)?;
        }
        for n in [
            out.name.domain_length,
            out.name.item_length,
            out.alternate_access_length,
        ] {
            meta.bytes = meta.bytes.checked_add(n).ok_or(FAILED)?;
        }
    }
    Ok((meta, vars))
}

fn valid_outputs(
    arena: *const c_void,
    length: usize,
    vars: *mut OpenIec61850ArenaListVariable,
    count: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaListAttributes,
) -> bool {
    let Some(n) = count.checked_mul(mem::size_of::<OpenIec61850ArenaListVariable>()) else {
        return false;
    };
    output(arena, length, out)
        && valid_byte_range(vars.cast(), n)
        && valid_byte_range(bytes, capacity)
        && (count == 0
            || (vars as usize).is_multiple_of(mem::align_of::<OpenIec61850ArenaListVariable>()))
        && !ranges_overlap(arena.cast(), length, vars.cast(), n)
        && !ranges_overlap(arena.cast(), length, bytes, capacity)
        && !ranges_overlap(vars.cast(), n, bytes, capacity)
        && !ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaListAttributes>(),
            vars.cast(),
            n,
        )
        && !ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaListAttributes>(),
            bytes,
            capacity,
        )
}

unsafe fn copy_part(source: &[u8], bytes: *mut u8, offset: &mut usize) -> *const u8 {
    if source.is_empty() {
        return ptr::null();
    }
    let dest = unsafe { bytes.add(*offset) };
    unsafe {
        ptr::copy_nonoverlapping(source.as_ptr(), dest, source.len());
    }
    *offset += source.len();
    dest
}

unsafe fn copy_variable(
    v: BorrowedVariableSpecification<'_>,
    out: &mut OpenIec61850ArenaListVariable,
    bytes: *mut u8,
    offset: &mut usize,
    bounds: VariableAccessLimits,
) -> Result<(), ()> {
    let (domain, item) = match v.name {
        ObjectName::DomainSpecific { domain_id, item_id } => (domain_id, item_id),
        ObjectName::VmdSpecific(item) | ObjectName::AssociationSpecific(item) => (&[][..], item),
    };
    out.name.domain = unsafe { copy_part(domain, bytes, offset) };
    out.name.item = unsafe { copy_part(item, bytes, offset) };
    if let Some(access) = v.alternate_access {
        let dest = unsafe { bytes.add(*offset) };
        access
            .encode_field_into(bounds, unsafe {
                slice::from_raw_parts_mut(dest, out.alternate_access_length)
            })
            .map_err(|_| ())?;
        out.alternate_access = dest;
        *offset += out.alternate_access_length;
    }
    Ok(())
}

/// Copy complete named-list attributes into application buffers. On capacity refusal
/// only required extents/identity in out change; descriptors, bytes and invocation stay intact.
/// # Safety
/// Initialized exclusive arena. Writable metadata/descriptor/byte extents are valid,
/// aligned as required, mutually disjoint and disjoint from the arena. Zero capacities permit NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_named_attributes(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    vars: *mut OpenIec61850ArenaListVariable,
    count_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaListAttributes,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        vars,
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
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(id) = s.runner.response_invoke_id::<Infallible>() else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::GetNamedVariableListAttributes) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let mut bounds = limits(s);
    bounds.max_items = MEMBERS;
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((_, attrs)) =
        decode_get_named_variable_list_attributes_response_borrowed(payload, bounds)
    else {
        return FAILED;
    };
    let (meta, mut planned) = match plan_attributes(id, attrs, bounds) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if meta.count > count_capacity || meta.bytes > byte_capacity {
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
    let BorrowedMmsResponseValue::NamedVariableListAttributes(attrs) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    let mut offset = 0;
    for (out, v) in planned.iter_mut().zip(attrs.variables.iter()) {
        if unsafe { copy_variable(v, out, bytes, &mut offset, bounds) }.is_err() {
            s.terminal = FAILED;
            return FAILED;
        }
    }
    unsafe {
        if meta.count != 0 {
            ptr::copy_nonoverlapping(planned.as_ptr(), vars, meta.count);
        }
        out.write(meta);
    }
    s.awaiting_data = false;
    0
}
