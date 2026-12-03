//! SGCB requests/status over the original caller-region association and shared Rust profile.
mod session;
use super::{
    BorrowedDataValues, BorrowedMmsRequest, BorrowedVariableAccess, BorrowedVariableSpecification,
    BorrowedVariables, BorrowedWriteRequest, FAILED, Infallible, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, c_void, checkpoint,
    decode_read_response_borrowed_with_limits, input, limits, output, state,
};
use openiec61850_mms::{
    caller_ied::settings::{CallerSettingGroupReference, SettingGroupCommand, SettingGroupStatus},
    variable_access::ObjectName,
};
pub use session::*;

/// Validated SGCB readback; optional reservation is explicitly requested, never inferred.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSettingGroupStatus {
    /// Original response ID.
    pub invoke_id: u32,
    /// Nonzero available group count.
    pub number_of_groups: u32,
    /// Nonzero active group within available range.
    pub active_group: u32,
    /// Selected edit group; zero means none.
    pub edit_group: u32,
    /// Peer's CnfEdit value, 0/1; not an acknowledgement of an earlier command.
    pub confirm_edit: u32,
    /// Exact eight-octet IEC UTC including clock quality.
    pub last_activation: [u8; 8],
    /// 0 absent, 1 explicitly read.
    pub has_reservation: u32,
    /// ResvTms when present; otherwise zero.
    pub reservation_seconds: u32,
}
unsafe fn reference<'a>(
    arena: *mut c_void,
    length: usize,
    bytes: *const u8,
    count: usize,
) -> Option<CallerSettingGroupReference<'a>> {
    if count > 259 {
        return None;
    }
    let text = core::str::from_utf8(unsafe { input(arena, length, bytes, count) }?).ok()?;
    CallerSettingGroupReference::new(text).ok()
}
/// Queue one SGCB Read: NumOfSG/ActSG/EditSG/CnfEdit/LActTm and optional ResvTms.
/// Reference is exact LD/LN.SGCB; reservation is 0/1. No cached state or automatic follow-up.
/// # Safety
/// Exclusive live original client region; readable reference extent disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_read_setting_group(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    name: *const u8,
    name_length: usize,
    reservation: u32,
) -> i32 {
    let Some(reference) = (unsafe { reference(arena, length, name, name_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if reservation > 1 {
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
    bounds.max_items = 6;
    let mut variables = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b""),
        alternate_access: None,
    }; 6];
    let Ok(request) = reference.read_request_into(
        reservation == 1,
        bounds.max_identifier_length,
        s.item,
        &mut variables,
    ) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if s.runner
        .queue::<Infallible>(id, deadline_ms, BorrowedMmsRequest::Read(request), bounds)
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
/// Queue one SGCB Write: command 1 Activate, 2 SelectEdit, 3 ConfirmEdit, 4 CancelEdit.
/// Group is nonzero for commands 1/2 and zero for 3/4. No implicit retries or selection release.
/// Accept the single Write through take_access; peer access failures remain explicit.
/// # Safety
/// Exclusive live original client region; readable reference extent disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_command_setting_group(
    arena: *mut c_void,
    length: usize,
    id: u32,
    deadline_ms: u64,
    name: *const u8,
    name_length: usize,
    command: u32,
    group: u32,
) -> i32 {
    let Some(reference) = (unsafe { reference(arena, length, name, name_length) }) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let command = match (command, group) {
        (1, g) if g != 0 => SettingGroupCommand::Activate(g),
        (2, g) if g != 0 => SettingGroupCommand::SelectEdit(g),
        (3, 0) => SettingGroupCommand::ConfirmEdit,
        (4, 0) => SettingGroupCommand::CancelEdit,
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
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
    let bounds = limits(s);
    let Ok((field, value)) = command.borrowed_field() else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(mapped) = reference.field_into(field, bounds.max_identifier_length, s.item) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let variables = [BorrowedVariableSpecification {
        name: mapped.object_name(),
        alternate_access: None,
    }];
    let values = [value];
    let request = BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &variables,
        )),
        values: BorrowedDataValues::from_slice(&values),
    });
    if s.runner
        .queue::<Infallible>(id, deadline_ms, request, bounds)
        .is_ok()
    {
        0
    } else {
        OPENIEC61850_STATUS_INVALID_STATE
    }
}
/// Validate and copy an exact five/six-field SGCB response before retiring its original ID.
/// Invalid type/width/range/access failure retains DATA and ID; take_batch can expose per-field
/// access errors. A successful read is not a transaction or an earlier Write acknowledgement.
/// # Safety
/// Exclusive live client region and aligned writable output disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_setting_group(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaSettingGroupStatus,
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
    let reservation = match s.runner.pending_operation(id) {
        Some(MmsOperation::Read {
            expected_count: Some(5),
        }) => false,
        Some(MmsOperation::Read {
            expected_count: Some(6),
        }) => true,
        _ => return OPENIEC61850_STATUS_INVALID_STATE,
    };
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let mut bounds = limits(s);
    bounds.max_items = 6;
    let Ok((_, values)) = decode_read_response_borrowed_with_limits(payload, bounds) else {
        return FAILED;
    };
    let Ok(status) = SettingGroupStatus::from_borrowed(values, reservation) else {
        return FAILED;
    };
    let result = OpenIec61850ArenaSettingGroupStatus {
        invoke_id: id,
        number_of_groups: status.number_of_groups,
        active_group: status.active_group,
        edit_group: status.edit_group,
        confirm_edit: u32::from(status.confirm_edit),
        last_activation: status.last_activation,
        has_reservation: u32::from(reservation),
        reservation_seconds: status.reservation_seconds.unwrap_or(0),
    };
    if s.runner
        .accept_response::<Infallible>(
            now_ms,
            MmsResponseLimits {
                variables: bounds,
                ..MmsResponseLimits::default()
            },
        )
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
