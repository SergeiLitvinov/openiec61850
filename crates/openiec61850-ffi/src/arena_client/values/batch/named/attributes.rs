//! Status and native flat resolved-type trees over the existing typed client registry.
mod discovery;
use super::super::{
    BorrowedMmsRequest, BorrowedMmsResponseValue, FAILED, Infallible, MmsOperation,
    MmsResponseLimits, OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaMember, VariableAccessLimits, c_void,
    checkpoint, limits, mem, output, prepare_variables, ptr, ranges_overlap, state,
    valid_byte_range,
};
use super::{OpenIec61850ArenaListName, name};
pub use discovery::*;
use openiec61850_mms::{
    services::decode_status_response,
    variable_access::type_description::{
        self as types, BorrowedType, BorrowedTypeDescription, TypeLimits,
    },
};

/// Explicit MMS object identity; the existing scoped-name layout is shared with lists.
pub type OpenIec61850ArenaObjectName = OpenIec61850ArenaListName;

/// Successful Status identity, enums and optional local-detail bit-string requirements.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaStatus {
    /// Original invocation.
    pub invoke_id: u32,
    /// Logical status 0..3, preserving the shared MMS enum.
    pub logical: u32,
    /// Physical status 0..3, preserving the shared MMS enum.
    pub physical: u32,
    /// 0 absent, 1 present local-detail BIT STRING.
    pub has_local_detail: u32,
    /// Unused bits in the final local-detail byte.
    pub unused_bits: u32,
    /// Required raw local-detail bytes, without the unused-bits octet.
    pub bytes: usize,
}

/// One native resolved-type node in preorder; array elements are never expanded.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaTypeNode {
    /// Parent node index; SIZE_MAX for the root.
    pub parent: usize,
    /// MMS type kind: 1 array, 2 structure, 3 boolean, 4 bits, 5 integer, 6 unsigned,
    /// 7 floating, 9 octets, 10 VisibleString, 11 GeneralizedTime, 12 binary time,
    /// 13 BCD, 15 OID, 16 MMSString, 17 provisional UTC. Other kinds are unsupported.
    pub kind: u32,
    /// Direct children: 1 element schema for array, member count for structure, otherwise 0.
    pub children: usize,
    /// Advertised array element count, otherwise zero.
    pub array_count: u32,
    /// Bits/size/precision from the shared type; signed size bounds remain signed.
    /// Floating format width uses bits; binary time uses 4/6 octets; other unused widths are 0.
    pub width: i32,
    /// Floating exponent width, otherwise zero.
    pub exponent_width: u32,
    /// Whether a structure component name is present.
    pub has_name: u32,
    /// Copied component bytes in the supplied application output, otherwise NULL.
    pub name: *const u8,
    /// Component name byte count.
    pub name_length: usize,
}

/// Complete resolved-type publication requirements and variable attributes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaTypeInfo {
    /// Original invocation.
    pub invoke_id: u32,
    /// Peer variable-deletable flag, 0/1.
    pub deletable: u32,
    /// Required preorder node descriptors.
    pub nodes: usize,
    /// Required copied component-name bytes.
    pub bytes: usize,
}

fn type_limits(maximum: usize) -> TypeLimits {
    TypeLimits {
        max_pdu_size: maximum,
        ..TypeLimits::default()
    }
}

/// Queue Status; extended_derivation must be 0/1. No I/O or allocation occurs.
/// # Safety
/// Initialized exclusive arena for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_status(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    extended_derivation: u32,
) -> i32 {
    if extended_derivation > 1 {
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
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            deadline_ms,
            BorrowedMmsRequest::Status(extended_derivation != 0),
            limits(s),
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

/// Queue root variable attributes for one explicit MMS name, with the shared resolved-type profile.
/// # Safety
/// Initialized exclusive arena; name bytes are readable and disjoint from the region
/// during synchronous admission. No pointer is retained and no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_get_variable_attributes(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    object: OpenIec61850ArenaObjectName,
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
    if s.models.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = type_limits(s.maximum_pdu);
    let Some(name) = (unsafe { name(arena, length, object, bounds.max_identifier_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if types::encode_request_into(invoke_id, name, bounds, s.item).is_err() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            deadline_ms,
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name,
                limits: bounds,
            },
            limits(s),
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

/// Queue root type discovery for an IEC reference/FC; AlternateAccess must be absent.
/// # Safety
/// Initialized exclusive arena; reference byte extent is readable and disjoint from
/// the region during admission. No pointer is retained and no I/O occurs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_get_reference_type(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    member: OpenIec61850ArenaMember,
) -> i32 {
    if member.selection != 0 || !member.component.is_null() || member.component_length != 0 {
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
    if s.models.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if s.terminal != 0 {
        return s.terminal;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let vars = match unsafe { prepare_variables(arena, length, &[member], limits(s), s.item) } {
        Ok(v) => v,
        Err(e) => return e,
    };
    let request = BorrowedMmsRequest::GetVariableAccessAttributes {
        name: vars[0].name,
        limits: type_limits(s.maximum_pdu),
    };
    if s.runner
        .queue::<Infallible>(
            invoke_id,
            deadline_ms,
            request,
            VariableAccessLimits::default(),
        )
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}

/// Copy a correlated Status result. Capacity refusal changes only required metadata.
/// # Safety
/// Initialized exclusive arena; writable metadata/byte extents are mutually disjoint
/// and disjoint from the arena. Zero byte capacity permits NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_status(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaStatus,
) -> i32 {
    if !output(arena, length, out)
        || !valid_byte_range(bytes, capacity)
        || ranges_overlap(arena.cast(), length, bytes, capacity)
        || ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaStatus>(),
            bytes,
            capacity,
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
    let Ok(id) = s.runner.response_invoke_id::<Infallible>() else {
        return FAILED;
    };
    if s.runner.pending_operation(id) != Some(MmsOperation::Status) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((_, status)) = decode_status_response(payload) else {
        return FAILED;
    };
    let mut info = OpenIec61850ArenaStatus {
        invoke_id: id,
        logical: status.logical as u32,
        physical: status.physical as u32,
        ..Default::default()
    };
    if let Some(detail) = status.local_detail {
        info.has_local_detail = 1;
        info.unused_bits = u32::from(detail.unused_bits);
        info.bytes = detail.bytes.len();
    }
    if info.bytes > capacity {
        unsafe {
            out.write(info);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s
        .runner
        .accept_response::<Infallible>(now_ms, MmsResponseLimits::default())
    else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::Status(status) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    if let Some(detail) = status.local_detail
        && !detail.bytes.is_empty()
    {
        unsafe {
            ptr::copy_nonoverlapping(detail.bytes.as_ptr(), bytes, detail.bytes.len());
        }
    }
    s.awaiting_data = false;
    unsafe {
        out.write(info);
    }
    0
}

fn node_info(
    node: BorrowedTypeDescription<'_>,
    parent: usize,
    name: Option<&[u8]>,
) -> OpenIec61850ArenaTypeNode {
    let mut out = OpenIec61850ArenaTypeNode {
        parent,
        kind: 0,
        children: 0,
        array_count: 0,
        width: 0,
        exponent_width: 0,
        has_name: u32::from(name.is_some()),
        name: ptr::null(),
        name_length: name.map_or(0, <[u8]>::len),
    };
    match node {
        BorrowedTypeDescription::Array { count, .. } => {
            out.kind = 1;
            out.children = 1;
            out.array_count = count;
        }
        BorrowedTypeDescription::Structure(fields) => {
            out.kind = 2;
            out.children = fields.len();
        }
        BorrowedTypeDescription::Boolean => out.kind = 3,
        BorrowedTypeDescription::BitString(width) => {
            out.kind = 4;
            out.width = width;
        }
        BorrowedTypeDescription::Integer(width) => {
            out.kind = 5;
            out.width = i32::from(width);
        }
        BorrowedTypeDescription::Unsigned(width) => {
            out.kind = 6;
            out.width = i32::from(width);
        }
        BorrowedTypeDescription::FloatingPoint {
            format_width,
            exponent_width,
        } => {
            out.kind = 7;
            out.width = i32::from(format_width);
            out.exponent_width = u32::from(exponent_width);
        }
        BorrowedTypeDescription::OctetString(width) => {
            out.kind = 9;
            out.width = width;
        }
        BorrowedTypeDescription::VisibleString(width) => {
            out.kind = 10;
            out.width = width;
        }
        BorrowedTypeDescription::GeneralizedTime => out.kind = 11,
        BorrowedTypeDescription::BinaryTime(date) => {
            out.kind = 12;
            out.width = if date { 6 } else { 4 };
        }
        BorrowedTypeDescription::Bcd(width) => {
            out.kind = 13;
            out.width = i32::from(width);
        }
        BorrowedTypeDescription::ObjectIdentifier => out.kind = 15,
        BorrowedTypeDescription::MmsString(width) => {
            out.kind = 16;
            out.width = width;
        }
        BorrowedTypeDescription::UtcTime => out.kind = 17,
    }
    out
}

fn walk_type(
    description: BorrowedType<'_>,
    label: Option<&[u8]>,
    parent: usize,
    depth: usize,
    bounds: TypeLimits,
    meta: &mut OpenIec61850ArenaTypeInfo,
    emit: &mut impl FnMut(usize, OpenIec61850ArenaTypeNode, Option<&[u8]>) -> Result<(), i32>,
) -> Result<(), i32> {
    if depth > bounds.max_depth || meta.nodes >= bounds.max_nodes {
        return Err(FAILED);
    }
    let index = meta.nodes;
    meta.nodes += 1;
    meta.bytes = meta
        .bytes
        .checked_add(label.map_or(0, <[u8]>::len))
        .ok_or(FAILED)?;
    let node = description.node();
    emit(index, node_info(node, parent, label), label)?;
    match node {
        BorrowedTypeDescription::Array { element, .. } => {
            walk_type(element, None, index, depth + 1, bounds, meta, emit)?;
        }
        BorrowedTypeDescription::Structure(fields) => {
            for field in fields.iter() {
                walk_type(
                    field.description,
                    field.name,
                    index,
                    depth + 1,
                    bounds,
                    meta,
                    emit,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn valid_outputs(
    arena: *const c_void,
    length: usize,
    nodes: *mut OpenIec61850ArenaTypeNode,
    count: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut OpenIec61850ArenaTypeInfo,
) -> bool {
    let Some(n) = count.checked_mul(mem::size_of::<OpenIec61850ArenaTypeNode>()) else {
        return false;
    };
    output(arena, length, out)
        && valid_byte_range(nodes.cast(), n)
        && valid_byte_range(bytes, capacity)
        && (count == 0
            || (nodes as usize).is_multiple_of(mem::align_of::<OpenIec61850ArenaTypeNode>()))
        && !ranges_overlap(arena.cast(), length, nodes.cast(), n)
        && !ranges_overlap(arena.cast(), length, bytes, capacity)
        && !ranges_overlap(nodes.cast(), n, bytes, capacity)
        && !ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaTypeInfo>(),
            nodes.cast(),
            n,
        )
        && !ranges_overlap(
            out.cast(),
            mem::size_of::<OpenIec61850ArenaTypeInfo>(),
            bytes,
            capacity,
        )
}

unsafe fn copy_tree(
    description: BorrowedType<'_>,
    bounds: TypeLimits,
    nodes: *mut OpenIec61850ArenaTypeNode,
    bytes: *mut u8,
) -> Result<(), i32> {
    let mut copied = OpenIec61850ArenaTypeInfo::default();
    let mut offset = 0;
    let mut emit = |index, mut node: OpenIec61850ArenaTypeNode, label: Option<&[u8]>| {
        if let Some(label) = label
            && !label.is_empty()
        {
            let dest = unsafe { bytes.add(offset) };
            unsafe {
                ptr::copy_nonoverlapping(label.as_ptr(), dest, label.len());
            }
            node.name = dest;
            offset += label.len();
        }
        unsafe {
            nodes.add(index).write(node);
        }
        Ok(())
    };
    walk_type(
        description,
        None,
        usize::MAX,
        1,
        bounds,
        &mut copied,
        &mut emit,
    )
}

/// Publish a complete native preorder schema with copied component names. Capacity
/// refusal changes only required metadata; nodes/bytes, invocation and retained response stay intact.
/// # Safety
/// Initialized exclusive arena. All writable extents are valid, aligned as required,
/// mutually disjoint and disjoint from the arena. Zero capacities permit NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_variable_type(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    nodes: *mut OpenIec61850ArenaTypeNode,
    node_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaTypeInfo,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        nodes,
        node_capacity,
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
    if s.models.is_some() {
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
    if s.runner.pending_operation(id) != Some(MmsOperation::GetVariableAccessAttributes) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = type_limits(s.maximum_pdu);
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((_, attrs)) = types::decode_response_borrowed(payload, bounds) else {
        return FAILED;
    };
    let mut meta = OpenIec61850ArenaTypeInfo {
        invoke_id: id,
        deletable: u32::from(attrs.deletable),
        ..Default::default()
    };
    if walk_type(
        attrs.description,
        None,
        usize::MAX,
        1,
        bounds,
        &mut meta,
        &mut |_, _, _| Ok(()),
    )
    .is_err()
    {
        return FAILED;
    }
    if meta.nodes > node_capacity || meta.bytes > byte_capacity {
        unsafe {
            out.write(meta);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    let Ok(response) = s.runner.accept_response::<Infallible>(
        now_ms,
        MmsResponseLimits {
            types: bounds,
            ..MmsResponseLimits::default()
        },
    ) else {
        return FAILED;
    };
    let BorrowedMmsResponseValue::VariableAccessAttributes(attrs) = response.value else {
        s.terminal = FAILED;
        return FAILED;
    };
    if unsafe { copy_tree(attrs.description, bounds, nodes, bytes) }.is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(meta);
    }
    0
}
