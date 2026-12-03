//! Exclusive original-client SGCB edits with retained root metadata and shared lifecycle.
mod engineering;
mod snapshot;
use super::super::{
    ArenaState, BorrowedAccessResult, BorrowedDataValues, BorrowedMmsRequest, BorrowedReadRequest,
    BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables, BorrowedWriteRequest,
    CallerDataReference, FAILED, FunctionalConstraint, Infallible, MmsOperation, MmsResponseLimits,
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850ArenaAccessResult, OpenIec61850ArenaMember,
    OpenIec61850ArenaValue, c_void, checkpoint, copy_value,
    decode_read_response_borrowed_with_limits, decode_write_response_borrowed_with_limits,
    describe, input, limits, mem, output, ptr, ranges_overlap, slice, state, valid_byte_range,
    value,
};
use super::{CallerSettingGroupReference, SettingGroupCommand, SettingGroupStatus};
use crate::arena_client::{
    MmsPhase, OpenIec61850ArenaClientConfig, OpenIec61850ArenaClientLayout, layout,
};
pub use engineering::*;
use openiec61850_mms::{
    caller_ied::settings::{
        CallerSettingGroupLifecycle, CallerSettingGroupPhase as P, CallerSettingGroupStep as Step,
    },
    variable_access::{
        BorrowedAlternateAccess, ObjectName, WriteResult,
        type_description::{TypeLimits, decode_response_borrowed},
    },
};
pub use snapshot::*;

/// Fixed target, admitted-write and complete root-schema retention budgets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaSettingSessionConfig {
    /// Nonzero one-based target group.
    pub edit_group: u32,
    /// Explicit ResvTms readback, 0/1.
    pub reservation: u32,
    /// Admitted SE writes, 1..=1048576; refusals/timeouts do not refund.
    pub maximum_writes: usize,
    /// Retained complete root metadata PDU, 1..=client maximum_pdu.
    pub maximum_schema_bytes: usize,
    /// Root metadata depth, 1..=64.
    pub maximum_type_depth: usize,
    /// Root metadata node count, 1..=65536; arrays are not expanded.
    pub maximum_type_nodes: usize,
}
/// Local edit/readback history; no peer ownership, activation or rollback proof.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSettingSessionProgress {
    /// 1 Checking, 2 Selecting, 3 VerifySelection, 4 Editing, 5 Reading, 6 Describing,
    /// 7 Writing, 8 Confirming, 9 VerifyConfirm, 10 Confirmed, 11 Releasing,
    /// 12 VerifyRelease, 13 Complete, 14 Failed.
    pub phase: u32,
    /// One original request pending, 0/1.
    pub has_pending: u32,
    /// Pending original invocation, otherwise zero.
    pub invoke_id: u32,
    /// Fixed nonzero target group.
    pub edit_group: u32,
    /// Admitted SE requests, including subsequently denied or cancelled writes.
    pub writes_admitted: usize,
    /// Select admitted without verified release, 0/1.
    pub selection_possible: u32,
    /// SE admission without acknowledged Confirm/verified Release, 0/1.
    pub staged_possible: u32,
    /// Confirm admitted without definitive positive acknowledgment, 0/1.
    pub confirmation_possible: u32,
    /// Confirm positive acknowledgment accepted, 0/1; never activation proof.
    pub confirmed: u32,
    /// Last validated readback available, 0/1.
    pub has_status: u32,
    /// Last definitive validated status and its original ID; may already be stale remotely.
    pub status: super::OpenIec61850ArenaSettingGroupStatus,
    /// Complete root metadata retained on this original session, 0/1.
    pub has_schema: u32,
    /// Last scalar/value access denial available, 0/1.
    pub has_access_error: u32,
    /// Exact signed access denial when present; otherwise zero.
    pub access_error: i64,
    /// Absolute editing or explicitly admitted Release deadline.
    pub deadline_ms: u64,
}
pub(crate) struct SettingSession {
    pub(crate) lifecycle: CallerSettingGroupLifecycle,
    name: [u8; 259],
    name_length: usize,
    bound: [u8; 259],
    bound_length: usize,
    fc: [u8; 2],
    schema: &'static mut [u8],
    schema_length: usize,
    selection: &'static mut [u8],
    selection_length: usize,
    types: TypeLimits,
    reservation: bool,
    deadline: u64,
    access_error: Option<i64>,
    status_id: u32,
    engineering: Option<engineering::Engineering>,
    engineering_failed: bool,
    snapshot: Option<snapshot::Snapshot>,
}
fn valid(c: OpenIec61850ArenaSettingSessionConfig, pdu: usize) -> bool {
    c.edit_group != 0
        && c.reservation <= 1
        && (1..=1_048_576).contains(&c.maximum_writes)
        && (1..=pdu).contains(&c.maximum_schema_bytes)
        && (1..=64).contains(&c.maximum_type_depth)
        && (1..=65536).contains(&c.maximum_type_nodes)
}
fn progress(e: &SettingSession) -> OpenIec61850ArenaSettingSessionProgress {
    let r = e.lifecycle.recovery();
    let mut result = OpenIec61850ArenaSettingSessionProgress {
        phase: match r.phase {
            P::Checking => 1,
            P::Selecting => 2,
            P::VerifyingSelection => 3,
            P::Editing => 4,
            P::Reading => 5,
            P::Describing => 6,
            P::Writing => 7,
            P::Confirming => 8,
            P::VerifyingConfirmation => 9,
            P::Confirmed => 10,
            P::Releasing => 11,
            P::VerifyingRelease => 12,
            P::Complete => 13,
            P::Failed => 14,
        },
        has_pending: u32::from(r.pending.is_some()),
        invoke_id: r.pending.unwrap_or(0),
        edit_group: r.edit_group,
        writes_admitted: r.writes_admitted,
        selection_possible: u32::from(r.selection_possible),
        staged_possible: u32::from(r.staged_possible),
        confirmation_possible: u32::from(r.confirmation_possible),
        confirmed: u32::from(r.confirmed),
        has_schema: u32::from(
            e.schema_length != 0 && e.snapshot.as_ref().is_none_or(|s| s.published),
        ),
        has_access_error: u32::from(e.access_error.is_some()),
        access_error: e.access_error.unwrap_or(0),
        deadline_ms: e.deadline,
        ..OpenIec61850ArenaSettingSessionProgress::default()
    };
    if let Some(s) = r.status {
        result.has_status = 1;
        result.status = super::OpenIec61850ArenaSettingGroupStatus {
            invoke_id: e.status_id,
            number_of_groups: s.number_of_groups,
            active_group: s.active_group,
            edit_group: s.edit_group,
            confirm_edit: u32::from(s.confirm_edit),
            last_activation: s.last_activation,
            has_reservation: u32::from(s.reservation_seconds.is_some()),
            reservation_seconds: s.reservation_seconds.unwrap_or(0),
        };
    }
    result
}
fn tick(s: &mut ArenaState, now: u64) -> i32 {
    if checkpoint(s, now, 0) != 0 {
        return s.terminal;
    }
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if !engineering::check(e) {
        return FAILED;
    }
    if now >= e.deadline && !matches!(e.lifecycle.recovery().phase, P::Failed | P::Complete) {
        e.lifecycle.fail();
        e.schema_length = 0;
        if let Some(snapshot) = &mut e.snapshot {
            snapshot.published = false;
        }
        return FAILED;
    }
    0
}
fn text(bytes: &[u8]) -> Result<&str, i32> {
    core::str::from_utf8(bytes).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
}
/// Query root-schema and copied-selection storage; filenames are inline in the client state.
/// # Safety
/// Aligned writable layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_layout(
    client: OpenIec61850ArenaClientConfig,
    config: OpenIec61850ArenaSettingSessionConfig,
    out: *mut OpenIec61850ArenaClientLayout,
) -> i32 {
    let Some(mut l) = layout(client) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if !valid(config, client.maximum_pdu) || !output(ptr::null(), 0, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(end) = l
        .bytes
        .checked_add(config.maximum_schema_bytes)
        .and_then(|n| n.checked_add(client.maximum_pdu))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    l.bytes = end;
    unsafe {
        out.write(l);
    }
    0
}
/// Copy SGCB name and bind one idle associated original client without request/I/O.
/// # Safety
/// Exclusive initialized stable enlarged region; readable name disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_begin(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    deadline_ms: u64,
    config: OpenIec61850ArenaSettingSessionConfig,
    name: *const u8,
    name_length: usize,
) -> i32 {
    if unsafe { super::reference(arena, length, name, name_length) }.is_none() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(bytes) = (unsafe { input(arena, length, name, name_length) }) else {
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
        || s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
        || s.runner.phase() != MmsPhase::Associated
        || s.runner.pending_count() != 0
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if !valid(config, s.maximum_pdu) || now_ms >= deadline_ms || deadline_ms > s.deadline {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(end) = s
        .storage_end
        .checked_add(config.maximum_schema_bytes)
        .and_then(|n| n.checked_add(s.maximum_pdu))
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if end > length {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    let framing = s
        .runner
        .acse_mut()
        .presentation_mut()
        .session_mut()
        .cotp_mut()
        .framing_mut();
    if framing.is_ended() || framing.pending_transmit_len() != 0 {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(lifecycle) = CallerSettingGroupLifecycle::new(config.edit_group, config.maximum_writes)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let mut copied = [0; 259];
    copied[..name_length].copy_from_slice(bytes);
    let schema = unsafe {
        slice::from_raw_parts_mut(
            arena.cast::<u8>().add(s.storage_end),
            config.maximum_schema_bytes,
        )
    };
    let selection = unsafe {
        slice::from_raw_parts_mut(
            arena
                .cast::<u8>()
                .add(s.storage_end + config.maximum_schema_bytes),
            s.maximum_pdu,
        )
    };
    s.settings = Some(SettingSession {
        lifecycle,
        name: copied,
        name_length,
        bound: [0; 259],
        bound_length: 0,
        fc: [0; 2],
        schema,
        schema_length: 0,
        selection,
        selection_length: 0,
        types: TypeLimits {
            max_pdu_size: config.maximum_schema_bytes,
            max_depth: config.maximum_type_depth,
            max_nodes: config.maximum_type_nodes,
            ..TypeLimits::default()
        },
        reservation: config.reservation == 1,
        deadline: deadline_ms,
        access_error: None,
        status_id: 0,
        engineering: None,
        engineering_failed: false,
        snapshot: None,
    });
    0
}
/// Queue one startup/post-command status or Select request with an explicit original ID.
/// # Safety
/// Exclusive session; aligned progress disjoint from entire region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_next(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let mut bounds = limits(s);
    bounds.max_items = 6;
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let step = if e.lifecycle.recovery().phase == P::Selecting {
        Step::Select
    } else {
        Step::Status
    };
    if e.lifecycle.preflight::<Infallible>(step).is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(reference) = text(&e.name[..e.name_length])
        .and_then(|n| CallerSettingGroupReference::new(n).map_err(|_| FAILED))
    else {
        return FAILED;
    };
    let mut variables = [BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b""),
        alternate_access: None,
    }; 6];
    let values;
    let request = if step == Step::Select {
        let Ok((field, v)) =
            SettingGroupCommand::SelectEdit(e.lifecycle.recovery().edit_group).borrowed_field()
        else {
            return FAILED;
        };
        let Ok(mapped) = reference.field_into(field, bounds.max_identifier_length, s.item) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        variables[0].name = mapped.object_name();
        values = [v];
        BorrowedMmsRequest::Write(BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables[..1],
            )),
            values: BorrowedDataValues::from_slice(&values),
        })
    } else {
        let Ok(r) = reference.read_request_into(
            e.reservation,
            bounds.max_identifier_length,
            s.item,
            &mut variables,
        ) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        BorrowedMmsRequest::Read(r)
    };
    if s.runner
        .queue::<Infallible>(id, e.deadline, request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if e.lifecycle.admitted::<Infallible>(step, id).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    let current = engineering::check(e);
    unsafe {
        out.write(progress(e));
    }
    if current { 0 } else { FAILED }
}
/// Discover and retain one same-device SG/SE root schema. Root selection must be zero.
/// Queue refusal preserves the old binding; successful admission invalidates it until acceptance.
/// # Safety
/// Exclusive session; member/reference bytes disjoint from entire region, borrowed only here.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_bind(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    member: OpenIec61850ArenaMember,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out)
        || member.reference_length > 259
        || member.selection != 0
        || (member.fc != *b"SG" && member.fc != *b"SE")
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(bytes) = (unsafe { input(arena, length, member.reference, member.reference_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Ok(name) = text(bytes) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = limits(s);
    if unsafe { super::super::batch::selection(arena, length, member, bounds) }.is_err() {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if e.snapshot.is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if e.lifecycle.preflight::<Infallible>(Step::Describe).is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if name.split_once('/').map(|p| p.0)
        != text(&e.name[..e.name_length])
            .ok()
            .and_then(|n| n.split_once('/').map(|p| p.0))
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let fc = if member.fc == *b"SE" {
        FunctionalConstraint::SETTING_EDIT
    } else {
        FunctionalConstraint::SETTING_GROUP
    };
    let Ok(mapped) =
        CallerDataReference::parse_into(name, fc, bounds.max_identifier_length, s.item)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    if s.runner
        .queue::<Infallible>(
            id,
            e.deadline,
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name: mapped.object_name(),
                limits: e.types,
            },
            bounds,
        )
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    e.bound[..bytes.len()].copy_from_slice(bytes);
    e.bound_length = bytes.len();
    e.fc = member.fc;
    e.schema_length = 0;
    if e.lifecycle
        .admitted::<Infallible>(Step::Describe, id)
        .is_err()
    {
        s.terminal = FAILED;
        return FAILED;
    }
    let current = engineering::check(e);
    unsafe {
        out.write(progress(e));
    }
    if current { 0 } else { FAILED }
}
/// Queue a schema-checked bound selected value: operation 1 Read, 2 SE Write. Read uses
/// a zero/default value descriptor. Reference/FC must exactly match retained root provenance.
/// # Safety
/// Exclusive session; member/value byte extents disjoint from region, borrowed only here.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep complete selected-schema preflight and original queue/state commit together."
)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_value(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    operation: u32,
    member: OpenIec61850ArenaMember,
    data: OpenIec61850ArenaValue,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) || !matches!(operation, 1 | 2) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(bytes) = (unsafe { input(arena, length, member.reference, member.reference_length) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    let bounds = limits(s);
    let Ok(selection) = (unsafe { super::super::batch::selection(arena, length, member, bounds) })
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let step = if operation == 1 {
        Step::Read
    } else {
        Step::Stage
    };
    if e.lifecycle.preflight::<Infallible>(step).is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if e.snapshot.as_ref().is_some_and(|s| !s.published) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if e.schema_length == 0
        || member.fc != e.fc
        || bytes != &e.bound[..e.bound_length]
        || operation == 2 && e.fc != *b"SE"
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Ok((_, attributes)) = decode_response_borrowed(&e.schema[..e.schema_length], e.types)
    else {
        return FAILED;
    };
    let v = if operation == 2 {
        let Some(v) = (unsafe { value(arena, length, data, bounds.data) }) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        if attributes
            .description
            .check_selected_value(selection, v, e.types, bounds.data, bounds)
            != Ok(true)
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        Some(v)
    } else {
        if data.kind != 0
            || data.auxiliary != 0
            || data.signed_value != 0
            || data.unsigned_value != 0
            || !data.bytes.is_null()
            || data.length != 0
        {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        }
        None
    };
    let selection_length = if let Some(a) = selection {
        let Ok(n) = a.encode_field_into(bounds, e.selection) else {
            return OPENIEC61850_STATUS_INVALID_ARGUMENT;
        };
        n
    } else {
        0
    };
    let Ok(name) = text(bytes) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let fc = if e.fc == *b"SE" {
        FunctionalConstraint::SETTING_EDIT
    } else {
        FunctionalConstraint::SETTING_GROUP
    };
    let Ok(mapped) =
        CallerDataReference::parse_into(name, fc, bounds.max_identifier_length, s.item)
    else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let variables = [BorrowedVariableSpecification {
        name: mapped.object_name(),
        alternate_access: selection,
    }];
    let variables =
        BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(&variables));
    let values = [v.unwrap_or(openiec61850_mms::data::BorrowedData::Boolean(false))];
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
        .queue::<Infallible>(id, e.deadline, request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    e.selection_length = selection_length;
    if e.lifecycle.admitted::<Infallible>(step, id).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    let current = engineering::check(e);
    unsafe {
        out.write(progress(e));
    }
    if current { 0 } else { FAILED }
}
/// Explicit command 1 Confirm (deadline=0), 2 Release with a new deadline within session.
/// No activation, retry or automatic cleanup; ACK and selection readback remain separate.
/// # Safety
/// Exclusive session; progress aligned and disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_command(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    id: u32,
    command: u32,
    deadline_ms: u64,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) || !matches!(command, 1 | 2) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if command == 1 {
        let status = tick(s, now_ms);
        if status != 0 {
            return status;
        }
    }
    if !engineering::setting_engineering_current(s) {
        return FAILED;
    }
    if command == 1 && deadline_ms != 0
        || command == 2 && (deadline_ms > s.deadline || now_ms >= deadline_ms)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let bounds = limits(s);
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let step = if command == 1 {
        Step::Confirm
    } else {
        Step::Release
    };
    if command == 1 && e.snapshot.as_ref().is_some_and(|s| !s.published) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if e.lifecycle.preflight::<Infallible>(step).is_err() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let deadline = if command == 1 {
        e.deadline
    } else {
        deadline_ms
    };
    let Ok(reference) = text(&e.name[..e.name_length])
        .and_then(|n| CallerSettingGroupReference::new(n).map_err(|_| FAILED))
    else {
        return FAILED;
    };
    let cmd = if command == 1 {
        SettingGroupCommand::ConfirmEdit
    } else {
        SettingGroupCommand::CancelEdit
    };
    let Ok((field, v)) = cmd.borrowed_field() else {
        return FAILED;
    };
    let Ok(mapped) = reference.field_into(field, bounds.max_identifier_length, s.item) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let variables = [BorrowedVariableSpecification {
        name: mapped.object_name(),
        alternate_access: None,
    }];
    let values = [v];
    let request = BorrowedMmsRequest::Write(BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &variables,
        )),
        values: BorrowedDataValues::from_slice(&values),
    });
    if s.runner
        .queue::<Infallible>(id, deadline, request, bounds)
        .is_err()
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    e.deadline = deadline;
    if e.lifecycle.admitted::<Infallible>(step, id).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    let current = engineering::check(e);
    unsafe {
        out.write(progress(e));
    }
    if current { 0 } else { FAILED }
}
/// Accept exact status/scalar Write/root metadata; value Read uses take_value. Shape/ID
/// refusal retains packet/ID; definitive selection/range/access refusal fails with history.
/// Confirmed negatives use client take_negative; no remote effects are rolled back.
/// # Safety
/// Exclusive session; progress aligned and disjoint.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep exact status/write/schema admission before original retirement and recovery commit."
)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_accept(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let mut bounds = limits(s);
    bounds.max_items = 6;
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let r = e.lifecycle.recovery();
    if matches!(r.phase, P::Reading | P::Complete | P::Failed) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Ok(id) = s.runner.response_invoke_id::<Infallible>() else {
        return FAILED;
    };
    if r.pending != Some(id) {
        return FAILED;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if matches!(payload.first(), Some(0xa2 | 0xa4)) {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let mut readback = None;
    let mut write = None;
    let mut metadata_length = 0;
    if r.phase == P::Describing {
        if s.runner.pending_operation(id) != Some(MmsOperation::GetVariableAccessAttributes) {
            return FAILED;
        }
        if decode_response_borrowed(payload, e.types).is_err() || payload.len() > e.schema.len() {
            return FAILED;
        }
        metadata_length = payload.len();
    } else if matches!(
        r.phase,
        P::Checking | P::VerifyingSelection | P::VerifyingConfirmation | P::VerifyingRelease
    ) {
        if s.runner.pending_operation(id)
            != Some(MmsOperation::Read {
                expected_count: Some(if e.reservation { 6 } else { 5 }),
            })
        {
            return FAILED;
        }
        let Ok((_, values)) = decode_read_response_borrowed_with_limits(payload, bounds) else {
            return FAILED;
        };
        let Ok(status) = SettingGroupStatus::from_borrowed(values, e.reservation) else {
            return FAILED;
        };
        readback = Some(status);
    } else {
        if s.runner.pending_operation(id) != Some(MmsOperation::Write { expected_count: 1 }) {
            return FAILED;
        }
        let Ok((_, values)) = decode_write_response_borrowed_with_limits(payload, bounds) else {
            return FAILED;
        };
        if values.iter().len() != 1 {
            return FAILED;
        }
        write = values.iter().next();
    }
    if !engineering::check(e) {
        return FAILED;
    }
    if s.runner
        .accept_response::<Infallible>(
            now_ms,
            MmsResponseLimits {
                variables: bounds,
                types: e.types,
                ..MmsResponseLimits::default()
            },
        )
        .is_err()
    {
        return FAILED;
    }
    let accepted = if metadata_length != 0 {
        let Some(payload) = s.runner.runner().received_payload() else {
            s.terminal = FAILED;
            return FAILED;
        };
        e.schema[..metadata_length].copy_from_slice(payload);
        e.schema_length = metadata_length;
        e.lifecycle.accept_value::<Infallible>(id)
    } else if let Some(status) = readback {
        e.status_id = id;
        e.lifecycle.accept_status::<Infallible>(id, status)
    } else if let Some(w) = write {
        if let WriteResult::Failure(code) = w {
            e.access_error = Some(code);
        }
        e.lifecycle.accept_write::<Infallible>(id, w)
    } else {
        s.terminal = FAILED;
        return FAILED;
    };
    if metadata_length != 0 && accepted.is_ok() {
        snapshot::retain(e);
    }
    s.awaiting_data = false;
    let current = engineering::check(e);
    unsafe {
        out.write(progress(e));
    }
    if accepted.is_ok() && current {
        0
    } else {
        FAILED
    }
}
/// Validate/copy one bound selected SG/SE value before original Read retirement. Capacity
/// retry changes only required metadata; wrong schema leaves DATA/ID for explicit repair.
/// A definitive access denial is copied and stops this session without guessing rollback.
/// # Safety
/// Exclusive session; metadata/blob writable, mutually disjoint and disjoint from entire region.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "Validate complete selected value, outputs, original correlation and capacity before copying/retirement."
)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_take_value(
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
            out.cast(),
            mem::size_of::<OpenIec61850ArenaAccessResult>(),
            bytes,
            capacity,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = tick(s, now_ms);
    if status != 0 {
        return status;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = limits(s);
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let r = e.lifecycle.recovery();
    if r.phase != P::Reading {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let Some(payload) = s.runner.runner().received_payload() else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Ok((id, values)) = decode_read_response_borrowed_with_limits(payload, bounds) else {
        return FAILED;
    };
    if r.pending != Some(id)
        || s.runner.pending_operation(id)
            != Some(MmsOperation::Read {
                expected_count: Some(1),
            })
        || values.iter().len() != 1
    {
        return FAILED;
    }
    let mut result = OpenIec61850ArenaAccessResult {
        invoke_id: id,
        ..OpenIec61850ArenaAccessResult::default()
    };
    let mut copy = None;
    match values.iter().next() {
        Some(BorrowedAccessResult::Success(v)) => {
            let Ok((_, root)) = decode_response_borrowed(&e.schema[..e.schema_length], e.types)
            else {
                return FAILED;
            };
            let selection = if e.selection_length == 0 {
                None
            } else {
                let Ok(selected_access) = BorrowedAlternateAccess::decode_field(
                    &e.selection[..e.selection_length],
                    bounds,
                ) else {
                    return FAILED;
                };
                Some(selected_access)
            };
            if root
                .description
                .check_selected_value(selection, v, e.types, bounds.data, bounds)
                != Ok(true)
            {
                return FAILED;
            }
            let Some(vd) = describe(v, bounds.data) else {
                return FAILED;
            };
            result.value = vd;
            if vd.length > capacity {
                unsafe {
                    out.write(result);
                }
                return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
            }
            copy = Some(v);
        }
        Some(BorrowedAccessResult::Failure(code)) => {
            result.failed = 1;
            result.access_error = code;
        }
        _ => return FAILED,
    }
    if !engineering::check(e) {
        return FAILED;
    }
    // Copy while the complete validated protocol value is held; then retire only its original ID.
    if let Some(v) = copy {
        let target = if result.value.length == 0 {
            &mut []
        } else {
            unsafe { slice::from_raw_parts_mut(bytes, result.value.length) }
        };
        if copy_value(v, bounds.data, target).is_err() {
            return FAILED;
        }
        if result.value.length != 0 {
            result.value.bytes = bytes;
        }
    }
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
    if result.failed != 0 {
        e.access_error = Some(result.access_error);
        if e.lifecycle.negative::<Infallible>(id).is_err() {
            s.terminal = FAILED;
            return FAILED;
        }
    } else if e.lifecycle.accept_value::<Infallible>(id).is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(result);
    }
    0
}
/// Copy recovery/provenance accounting without I/O or implicit cleanup.
/// # Safety
/// Exclusive session; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_inspect(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let current = engineering::check(e);
    unsafe {
        out.write(progress(e));
    }
    if current { 0 } else { FAILED }
}
fn cancel(s: &mut ArenaState) -> i32 {
    let Some(e) = &mut s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    e.lifecycle.fail();
    e.schema_length = 0;
    if let Some(snapshot) = &mut e.snapshot {
        snapshot.published = false;
    }
    if let Some(id) = e.lifecycle.recovery().pending {
        if s.runner.pending_operation(id).is_some() && s.runner.cancel::<Infallible>(id).is_err() {
            return FAILED;
        }
        e.lifecycle.retired(id);
    }
    0
}
/// Cancel only the owned local invocation, retaining possible selection/staging/Confirm.
/// # Safety
/// Exclusive session; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_cancel(
    arena: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let status = cancel(s);
    if status != 0 {
        return status;
    }
    let Some(e) = &s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(e));
    }
    0
}
/// End only without pending/possible effects; abandon=1 acknowledges unresolved peer edits
/// and cancels the owned local request. Reconcile/close externally; no Release, rollback or I/O.
/// # Safety
/// Exclusive session; abandon 0/1; aligned progress disjoint from region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_setting_session_end(
    arena: *mut c_void,
    length: usize,
    abandon: u32,
    out: *mut OpenIec61850ArenaSettingSessionProgress,
) -> i32 {
    if abandon > 1 || !output(arena, length, out) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let Some(e) = &s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    let r = e.lifecycle.recovery();
    if abandon == 0
        && (r.pending.is_some()
            || r.selection_possible
            || r.staged_possible
            || r.confirmation_possible)
    {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    if abandon == 1 {
        let status = cancel(s);
        if status != 0 {
            return status;
        }
    }
    let Some(e) = &s.settings else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    unsafe {
        out.write(progress(e));
    }
    s.settings = None;
    0
}
